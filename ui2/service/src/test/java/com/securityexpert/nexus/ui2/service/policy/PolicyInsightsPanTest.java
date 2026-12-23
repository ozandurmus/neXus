package com.securityexpert.nexus.ui2.service.policy;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.policy.PolicySchedule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import static com.securityexpert.nexus.ui2.policy.PolicySnapshot.*;
import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneTest.NOW;
import static com.securityexpert.nexus.ui2.service.policy.PolicyUnionCoverTest.PAN_ID;
import static com.securityexpert.nexus.ui2.service.policy.PolicyUnionCoverTest.PAN_OBJECTS;
import static com.securityexpert.nexus.ui2.service.policy.PolicyUnionCoverTest.ZA;
import static com.securityexpert.nexus.ui2.service.policy.PolicyUnionCoverTest.ZB;
import static com.securityexpert.nexus.ui2.service.policy.PolicyUnionCoverTest.ZC;
import static com.securityexpert.nexus.ui2.service.policy.PolicyUnionCoverTest.panRule;
import static com.securityexpert.nexus.ui2.service.policy.PolicyUnionCoverTest.panRuleCells;
import static com.securityexpert.nexus.ui2.service.policy.PolicyUnionCoverTest.panSection;
import static com.securityexpert.nexus.ui2.service.policy.PolicyUnionCoverTest.panSnapshot;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.mock;
import org.junit.jupiter.api.Test;
import java.util.*;

/**
 * Policy Insights phase P2 for Palo Alto packages (POLICY_INSIGHTS_DESIGN_2026_11_24.md sections 3.3, 4, 7 and 9): the
 * read-only {@code /insights} list and {@code /insights/{id}} detail answer a Palo Alto device-group package with graded,
 * fail-closed insights; ASA and FortiGate stay {@code supported=false}; the AIView projection hides every planted
 * device-group, zone, rule, profile, log-forwarding and object name and keeps the grades and counts. Synthetic data only
 * (DG-ALPHA-01 style labels, 192.0.2.0/24 and 198.51.100.0/24). Automated validation only: nothing here is
 * real-environment evidence.
 */
class PolicyInsightsPanTest {
    final ObjectMapper mapper = new ObjectMapper();
    final TopologyNamePseudonymizer names = new TopologyNamePseudonymizer(new byte[32]);
    final SubnetPreservingIpMasker ips = new SubnetPreservingIpMasker(new byte[32]);
    final PolicyQueryService query = new PolicyQueryService(mock(TransactionBoundary.class), mapper, names, null, ips);

    /** Profile group and log forwarding readable and equal: the full effect signature is known. */
    static final Map<String, List<String>> PROF_A = Map.of("profile-setting/group", List.of("PROF-ALPHA"), "log-setting", List.of("LOG-FWD-ALPHA"));
    static final List<String> I1_TO_I7 = List.of("I1", "I2", "I3", "I4", "I5", "I7");

    JsonNode json(Object body) { return mapper.valueToTree(body); }
    JsonNode masked(Object body) { return json(PolicyPrivacy.mask(mapper.convertValue(body, Map.class), "", names, ips)); }
    static PolicyInsights.Report report(PolicySnapshot snapshot, Map<String, Integer> windows) {
        return PolicyInsights.analyze(snapshot, PolicyHygiene.analyze(snapshot, 90, NOW, 250000), null, windows, 90);
    }
    static List<PolicyInsights.Insight> of(PolicyInsights.Report report, String type) { return report.insights().stream().filter(i -> i.type().equals(type)).toList(); }
    static List<String> ruleIds(PolicyInsights.Insight insight) { return insight.rules().stream().map(PolicyInsights.RuleRef::ruleId).toList(); }
    static PolicySnapshot withTargets(PolicySnapshot base, List<Target> targets) {
        var m = base.metadata();
        return new PolicySnapshot(new Metadata(m.id(), m.sourceId(), m.sourceName(), m.vendor(), m.containerId(), m.containerName(), m.name(),
            m.collectedAt(), m.artefactRef(), targets), base.sections(), base.objects(), base.failures());
    }
    static PolicySnapshot withObjects(PolicySnapshot base, Map<String, PolicyObject> extra) {
        var objects = new LinkedHashMap<>(base.objects()); objects.putAll(extra);
        return new PolicySnapshot(base.metadata(), base.sections(), objects, base.failures());
    }
    static PolicySnapshot incomplete(PolicySnapshot base) {
        return new PolicySnapshot(base.metadata(), base.sections(), base.objects(), List.of(new CollectionFailure("layer", "COLLECTION_PENDING")));
    }

    /** One device group, pre phase: r2 (one host) is fully covered by r1 (a /31) with the same action and zones. */
    static PolicySnapshot shadowPackage() {
        return panSnapshot(panSection("DG-ALPHA-01", "pre-rulebase",
            panRule("r1", 1, "allow", List.of(ZA), List.of(ZC), "lo", "any", "svc-p1", PROF_A),
            panRule("r2", 2, "allow", List.of(ZA), List.of(ZC), "h0", "any", "svc-p1", PROF_A)));
    }

    @Test void aPaloAltoPackageAnswersTheListAndTheDetail() {
        var snapshot = shadowPackage();
        var body = json(query.insights(snapshot, 0, "", "", 90).body());
        assertEquals("PAN", body.path("vendor").asText());
        assertTrue(body.path("supported").asBoolean());
        assertTrue(body.path("complete").asBoolean());
        assertEquals(2, body.path("counts").path("rules").asInt());
        assertEquals(body.path("total").asInt(), body.path("insights").size());
        for (String block : List.of("unionCover", "partialShadow", "merge", "safeReorder", "byType", "byGrade")) assertTrue(body.has(block), block);
        var i1 = json(query.insights(snapshot, 0, "I1", "", 90).body()).path("insights");
        assertEquals(1, i1.size());
        assertEquals("PROVEN", i1.get(0).path("evidenceGrade").asText());
        assertEquals(PolicyInsights.INSTALL_STATE_NOT_VERIFIED, i1.get(0).path("insightCaveats").get(0).asText());
        assertEquals("r2", i1.get(0).path("rules").get(0).path("ruleId").asText());
        assertEquals("r1", i1.get(0).path("rules").get(1).path("ruleId").asText());

        var detail = json(query.insightDetail(snapshot, i1.get(0).path("insightId").asText(), 90).orElseThrow().body());
        assertEquals(2, detail.path("rules").size());
        assertEquals(List.of("r2", "r1"), List.of(detail.path("rules").get(0).path("id").asText(), detail.path("rules").get(1).path("id").asText()));
        assertEquals(0, detail.path("objects").size(), "no Palo Alto object inventory: the insight's own objects are empty, not guessed");
        assertTrue(detail.path("ruleObjects").size() > 0, "the objects the compared cells name are listed");
        for (JsonNode o : detail.path("ruleObjects")) assertEquals(0, o.path("values").size());
        assertTrue(query.insightDetail(snapshot, "not-an-insight", 90).isEmpty());
    }

    @Test void asaAndFortiGateStayUnsupportedNeverAnEmptyList() {
        for (String vendor : List.of("ASA", "FGT")) {
            var snapshot = PolicyUnionCoverTest.unsupportedVendorSnapshot(vendor);
            var body = json(query.insights(snapshot, 0, "", "", 90).body());
            assertEquals(vendor, body.path("vendor").asText());
            assertFalse(body.path("supported").asBoolean(), vendor);
            assertFalse(body.has("insights"), vendor); assertFalse(body.has("counts"), vendor); assertFalse(body.has("notEvaluable"), vendor);
            assertTrue(query.insightDetail(snapshot, "x", 90).isEmpty(), vendor);
            assertFalse(json(query.proposal(snapshot, 90).body()).path("supported").asBoolean(), vendor);
        }
    }

    @Test void anIncompleteSnapshotGivesNoProvenRuleInsight() {
        var stored = incomplete(panSnapshot(panSection("DG-ALPHA-01", "pre-rulebase",
            panRule("r1", 1, "allow", List.of(ZA), List.of(ZC), "lo", "any", "svc-p1", PROF_A),
            panRule("r2", 2, "allow", List.of(ZA), List.of(ZC), "h0", "any", "svc-p1", PROF_A),
            panRule("r3", 3, "allow", List.of(ZA), List.of(ZC), "hi", "any", "svc-p1", PROF_A),
            panRule("r4", 4, "allow", List.of(ZA), List.of(ZC), "net", "any", "svc-p1", PROF_A))));
        var report = report(stored, Map.of());
        assertFalse(report.complete());
        var i1 = of(report, "I1");
        assertEquals(1, i1.size(), "the full shadow is still listed, with its reason");
        assertEquals(PolicyInsights.NOT_EVALUABLE, i1.get(0).grade());
        assertEquals(List.of(PolicyInsights.SHADOW_INCOMPLETE), i1.get(0).evidence());
        assertEquals(PolicyInsights.NEW_COLLECTION, i1.get(0).needs()); assertEquals(PolicyInsights.PROVEN, i1.get(0).raiseGrade());
        assertTrue(i1.get(0).caveats().isEmpty(), "only a PROVEN insight carries the install-state caveat");
        for (var i : report.insights()) if (I1_TO_I7.contains(i.type())) assertNotEquals(PolicyInsights.PROVEN, i.grade(), i.type() + " " + ruleIds(i));
        assertTrue(report.unionCover().notEvaluable().stream().anyMatch(m -> PolicyUnionCover.INCOMPLETE.equals(m.get("unionReason"))));
        // The same package complete: r4 (the /30) is covered by r1 and r3 together (I3), r2 is the I1.
        var complete = report(new PolicySnapshot(stored.metadata(), stored.sections(), stored.objects()), Map.of());
        assertEquals(PolicyInsights.PROVEN, of(complete, "I1").get(0).grade());
        assertEquals(List.of(PolicyInsights.PROVEN), of(complete, "I3").stream().map(PolicyInsights.Insight::grade).toList());
        // Through the read path: the list says complete=false and carries no PROVEN rule insight either.
        var body = json(query.insights(stored, 0, "", "", 90).body());
        assertFalse(body.path("complete").asBoolean());
        for (JsonNode row : body.path("insights"))
            if (I1_TO_I7.contains(row.path("insightType").asText())) assertNotEquals("PROVEN", row.path("evidenceGrade").asText());
    }

    @Test void anExhaustedWorkBudgetIsNotEvaluableNeverProven() {
        var snapshot = panSnapshot(panSection("DG-ALPHA-01", "pre-rulebase",
            panRule("r1", 1, "allow", List.of(ZA), List.of(ZC), "lo", "any", "svc-p1", PROF_A),
            panRule("r2", 2, "allow", List.of(ZA), List.of(ZC), "hi", "any", "svc-p1", PROF_A),
            panRule("r3", 3, "allow", List.of(ZA), List.of(ZC), "net", "any", "svc-p1", PROF_A)));
        var hygiene = PolicyHygiene.analyze(snapshot, 90, NOW, 250000);
        var full = PolicyInsights.analyze(snapshot, hygiene, null, Map.of(), 90);
        assertEquals(List.of(PolicyInsights.PROVEN), of(full, "I3").stream().map(PolicyInsights.Insight::grade).toList(), "the unlimited pass proves the cover");
        var starved = PolicyUnionCover.analyze(snapshot, hygiene, 1, 1);
        var report = PolicyInsights.analyze(snapshot, hygiene, null, Map.of(), 90, starved);
        var i3 = of(report, "I3");
        assertFalse(i3.isEmpty());
        for (var i : i3) {
            assertEquals(PolicyInsights.NOT_EVALUABLE, i.grade());
            assertEquals(List.of(PolicyInsights.I3_BUDGET), i.evidence());
            assertEquals(PolicyUnionCover.BUDGET, i.counter().get("unionReason"));
        }
        assertEquals(0, report.unionCover().covered());
        assertTrue(report.unionCover().notProven() > 0, "Q8: the budget hit is counted");
        var partial = PolicyPartialShadow.analyze(snapshot, hygiene, starved, 1, 1);
        var i4 = of(PolicyInsights.analyze(snapshot, hygiene, null, Map.of(), 90, starved, partial), "I4");
        for (var i : i4) assertEquals(PolicyInsights.NOT_EVALUABLE, i.grade());
    }

    @Test void noMoveOrMergeCrossesPrePostOrADeviceGroupAndAnAnchorBlocksAMove() {
        // Shared pre / DG pre / DG post. dCross overlaps Shared pre s1 (other section), pAnchor (application-default) sits
        // between pBroad and pBlocked, pSafe* share a known profile group and log setting.
        var stored = panSnapshot(
            panSection("Shared", "pre-rulebase",
                panRule("s1", 1, "allow", List.of(ZA), List.of(ZB), "lo", "any", "svc-p1", Map.of())),
            panSection("DG-ALPHA-01", "pre-rulebase",
                panRule("dCross", 1, "allow", List.of(ZA), List.of(ZB), "net", "any", "svc-p1", Map.of()),
                panRule("dBroad", 2, "allow", List.of(ZC), List.of(ZB), "lo", "any", "svc-p1", Map.of("profile-setting/group", List.of("PROF-ALPHA"))),
                panRule("dSpec", 3, "allow", List.of(ZC), List.of(ZB), "net", "any", "svc-p1", Map.of("profile-setting/group", List.of("PROF-BRAVO")))),
            panSection("DG-ALPHA-01", "post-rulebase",
                panRule("pBroad", 1, "allow", List.of(ZC), List.of(ZB), "lo", "other", "svc-p2", Map.of()),
                panRule("pAnchor", 2, "allow", List.of(ZC), List.of(ZB), "h0", "other", PolicyUnionCoverTest.panAppDefaultRef(), Map.of()),
                panRule("pBlocked", 3, "allow", List.of(ZC), List.of(ZB), "net", "other", "svc-p2", Map.of()),
                panRule("pSafeBroad", 4, "allow", List.of(ZB), List.of(ZC), "lo", "other", "svc-p2", Map.of("profile-setting/group", List.of("PROF-ALPHA"))),
                panRule("pSafeSpec", 5, "allow", List.of(ZB), List.of(ZC), "net", "other", "svc-p2", Map.of("profile-setting/group", List.of("PROF-ALPHA")))));
        var report = report(stored, Map.of());
        Map<String, String> sectionOf = new HashMap<>();
        for (var s : stored.sections()) for (var r : s.rules()) sectionOf.put(r.id(), s.id());
        var i7 = of(report, "I7");
        assertEquals(List.of("dSpec", "pSafeSpec"), i7.stream().map(i -> i.rules().get(0).ruleId()).toList());
        for (var i : i7) {
            assertEquals(PolicyInsights.PROVEN, i.grade());
            String home = sectionOf.get(i.rules().get(0).ruleId());
            for (var ref : i.rules()) assertEquals(home, sectionOf.get(ref.ruleId()), "an I7 move never leaves its section: " + ref.ruleId());
            assertFalse(ruleIds(i).contains("pAnchor"), "an anchor is never crossed");
        }
        // dSpec's profile group differs from dBroad's: verdict-safe, inspection changes; pSafeSpec: the Palo Alto SAFE wording.
        assertEquals(List.of(PolicyInsights.I7_INSPECTION), i7.get(0).evidence());
        assertEquals(PolicyReorder.SAFE_INSPECTION_CHANGES, i7.get(0).counter().get("reorderResult"));
        assertEquals(List.of(PolicyInsights.I7_SAFE_PAN), i7.get(1).evidence());
        assertEquals(PolicyReorder.SAFE, i7.get(1).counter().get("reorderResult"));
        assertFalse(i7.get(1).evidence().get(0).contains("Check Point"));
        assertEquals(1, report.safeReorder().crossesSection(), "the pre/Shared move is refused and counted");
        assertEquals(1, report.safeReorder().anchorBlocked(), "the move across the application rule is refused and counted");
        // I5: nothing merges across a section boundary or with the anchor.
        for (var i : of(report, "I5")) {
            assertEquals(sectionOf.get(i.rules().get(0).ruleId()), sectionOf.get(i.rules().get(1).ruleId()));
            assertFalse(ruleIds(i).contains("pAnchor"));
        }
        // I1-I4: the anchor takes part in no proven cover or overlap.
        for (var i : report.insights())
            if (Set.of("I3", "I4").contains(i.type()) && i.grade().equals(PolicyInsights.PROVEN)) assertFalse(ruleIds(i).contains("pAnchor"), i.type());
    }

    @Test void targetedAndApplicationRulesAreAnchorsForCoverMergeAndMove() {
        // r1 is a targeted rule and r2 an application rule; without them r3+r4 would cover r5 (I3), r4 would merge with
        // its neighbours and r5 would promote above them.
        var stored = panSnapshot(panSection("DG-ALPHA-01", "pre-rulebase",
            panRule("r1", 1, "allow", List.of(ZA), List.of(ZC), "lo", "any", "svc-p1", Map.of("target-selectors", List.of("SERIAL-ALPHA-01"))),
            panRuleCells("r2", 2, true, "allow", "start=no, end=yes", List.of(ZA), List.of(ZC), List.of("hi"), List.of("any"), List.of("svc-p1"),
                List.of(PolicyUnionCoverTest.panContentAppRef()), PROF_A),
            panRule("r5", 3, "allow", List.of(ZA), List.of(ZC), "net", "any", "svc-p1", PROF_A)));
        var report = report(stored, Map.of());
        for (var i : report.insights()) {
            if (!I1_TO_I7.contains(i.type()) || !i.grade().equals(PolicyInsights.PROVEN)) continue;
            if (Set.of("I3", "I5", "I7").contains(i.type())) {
                assertFalse(ruleIds(i).contains("r1"), "a targeted rule is never part of a cover, merge or move: " + i.type());
                assertFalse(ruleIds(i).contains("r2"), "an application rule is never part of a cover, merge or move: " + i.type());
            }
        }
        assertTrue(of(report, "I3").stream().noneMatch(i -> i.grade().equals(PolicyInsights.PROVEN)), "anchors never make a union cover");
        assertTrue(of(report, "I1").isEmpty(), "a targeted or application rule never covers alone");
    }

    @Test void aMergeNeedsAKnownEqualProfileGroupAndCarriesThePaloAltoWording() {
        var known = panSnapshot(panSection("DG-ALPHA-01", "pre-rulebase",
            panRule("a", 1, "allow", List.of(ZA), List.of(ZC), "h0", "any", "svc-p1", PROF_A),
            panRule("b", 2, "allow", List.of(ZA), List.of(ZC), "h2", "any", "svc-p1", PROF_A)));
        var i5 = of(report(known, Map.of()), "I5");
        assertEquals(1, i5.size());
        assertEquals(PolicyInsights.PROVEN, i5.get(0).grade());
        assertEquals(List.of(PolicyInsights.I5_MERGE_PAN), i5.get(0).evidence());
        assertEquals(List.of("a", "b"), ruleIds(i5.get(0)));
        // No profile group collected: the effect signature is UNKNOWN, so the pair is refused (counted), never offered.
        var unknown = panSnapshot(panSection("DG-ALPHA-01", "pre-rulebase",
            panRule("a", 1, "allow", List.of(ZA), List.of(ZC), "h0", "any", "svc-p1", Map.of()),
            panRule("b", 2, "allow", List.of(ZA), List.of(ZC), "h2", "any", "svc-p1", Map.of())));
        var report = report(unknown, Map.of());
        assertTrue(of(report, "I5").isEmpty());
        assertEquals(1, report.merge().differentEffect());
        // The same pair split across pre and post is never a merge.
        var split = panSnapshot(
            panSection("DG-ALPHA-01", "pre-rulebase", panRule("a", 1, "allow", List.of(ZA), List.of(ZC), "h0", "any", "svc-p1", PROF_A)),
            panSection("DG-ALPHA-01", "post-rulebase", panRule("b", 1, "allow", List.of(ZA), List.of(ZC), "h2", "any", "svc-p1", PROF_A)));
        assertTrue(of(report(split, Map.of()), "I5").isEmpty());
    }

    @Test void disabledAndScheduleInsightsReadTheStoredFlagAndScheduleAndAnUncollectedScheduleIsNotEvaluable() {
        String ended = "sched-ended", missing = ref(PAN_ID, "schedule", "SCHED-UNCOLLECTED");
        var stored = withObjects(panSnapshot(panSection("DG-ALPHA-01", "pre-rulebase",
            panRuleCells("off", 1, false, "allow", "start=no, end=yes", List.of(ZA), List.of(ZC), List.of("h0"), List.of("any"), List.of("svc-p1"), List.of("any"), Map.of()),
            panRule("old", 2, "allow", List.of(ZA), List.of(ZC), "h1", "any", "svc-p1", Map.of("schedule", List.of(ended))),
            panRule("gap", 3, "allow", List.of(ZA), List.of(ZC), "h2", "any", "svc-p1", Map.of("schedule", List.of(missing))),
            panRule("stub", 4, "allow", List.of(ZB), List.of(ZC), "h3", "any", "svc-p1", Map.of("schedule", List.of("sched-1"))),
            panRule("plain", 5, "allow", List.of(ZB), List.of(ZC), "h0", "other", "svc-p2", Map.of()))),
            Map.of(ended, new PolicyObject(ended, "OBJ-SCHED-ENDED", "schedule", List.of(), List.of(), "RESOLVED",
                new PolicySchedule("one-time", null, "2026-01-01T00:00", List.of(), "UTC", true))));
        var report = report(stored, Map.of());
        var i8 = of(report, "I8");
        assertEquals(List.of("off"), i8.stream().map(i -> i.rules().get(0).ruleId()).toList());
        assertEquals(PolicyInsights.PROVEN, i8.get(0).grade());
        Map<String, String> i9 = new TreeMap<>();
        for (var i : of(report, "I9")) i9.put(i.rules().get(0).ruleId(), i.grade());
        assertEquals(Map.of("old", PolicyInsights.PROVEN, "gap", PolicyInsights.NOT_EVALUABLE, "stub", PolicyInsights.NOT_EVALUABLE), i9,
            "an uncollected Palo Alto schedule is NOT_EVALUABLE, not 'no schedule'; a rule without a schedule has no I9");
        for (var i : of(report, "I9")) if (i.grade().equals(PolicyInsights.NOT_EVALUABLE)) {
            assertEquals(List.of("Schedule evidence is incomplete."), i.evidence());
            assertEquals(PolicyInsights.NEW_COLLECTION, i.needs());
        }
    }

    static final List<Target> TWO_MEMBERS = List.of(new Target("dev-fw-01", "FW-TANGO-04", "vsys1", "in-sync"), new Target("dev-fw-02", "FW-JULIET-06", "vsys1", "in-sync"));
    static FirewallHits member(String device, Long hits) { return new FirewallHits(device, "vsys1", hits, null, null, null, null, NOW.toString()); }
    static Rule counted(Rule rule, Long hits, List<FirewallHits> members) {
        return rule.withHitCounts(new HitCounts(hits, null, null, "device", NOW.toString(), null, members).withLevel());
    }

    @Test void paloAltoUnusedAnswersCarryNoCheckPointCaveat() {
        var snapshot = withTargets(panSnapshot(panSection("DG-ALPHA-01", "pre-rulebase",
            counted(panRule("all", 1, "allow", List.of(ZA), List.of(ZC), "h0", "any", "svc-p1", Map.of()), 0L,
                List.of(member("dev-fw-01", 0L), member("dev-fw-02", 0L))))), TWO_MEMBERS);
        var body = json(query.insights(snapshot, 0, "I10", "", 90).body());
        assertEquals(1, body.path("total").asInt());
        assertFalse(body.has("cpUnusedCaveat"));
        var detail = json(query.insightDetail(snapshot, body.path("insights").get(0).path("insightId").asText(), 90).orElseThrow().body());
        assertFalse(detail.has("cpUnusedCaveat"));
        var csv = new String(query.insightsCsv(snapshot, "I10", "", 90, false), java.nio.charset.StandardCharsets.UTF_8);
        assertTrue(csv.contains("\"I10\""), csv);
        assertFalse(csv.contains("Check Point") || csv.contains("retention"), csv);
    }

    @Test void zeroHitsNeedEveryTargetAndAMissingTargetIsANamedReasonNeverAZero() {
        var stored = withTargets(panSnapshot(panSection("DG-ALPHA-01", "pre-rulebase",
            counted(panRule("all", 1, "allow", List.of(ZA), List.of(ZC), "h0", "any", "svc-p1", Map.of()), 0L, List.of(member("dev-fw-01", 0L), member("dev-fw-02", 0L))),
            // The aggregate leaves the sum null when one member did not answer (PolicyHitCounts.aggregate).
            counted(panRule("half", 2, "allow", List.of(ZA), List.of(ZC), "h1", "any", "svc-p1", Map.of()), null, List.of(member("dev-fw-01", 0L))),
            counted(panRule("nulled", 3, "allow", List.of(ZA), List.of(ZC), "h2", "any", "svc-p1", Map.of()), 0L, List.of(member("dev-fw-01", 0L), member("dev-fw-02", null))),
            panRule("none", 4, "allow", List.of(ZA), List.of(ZC), "h3", "any", "svc-p1", Map.of()))), TWO_MEMBERS);
        var report = report(stored, Map.of());
        var i10 = of(report, "I10");
        assertEquals(List.of("all"), i10.stream().map(i -> i.rules().get(0).ruleId()).toList(), "a missing target answer is never a zero");
        assertEquals(PolicyInsights.SUPPORTED, i10.get(0).grade(), "zero hits and no last-hit date, as every target of the device group reports them");
        assertEquals("device", i10.get(0).counter().get("hitSource"));
        assertEquals(0L, ((Number) i10.get(0).counter().get("hits")).longValue());
        // A measured window changes nothing: the verdict is the manager's own counter.
        assertEquals(PolicyInsights.SUPPORTED, of(report(stored, Map.of("all", 120)), "I10").get(0).grade());
        assertEquals(3, report.counts().hitsMissing()); assertEquals(1, report.counts().hitsCollected());
        Map<String, Integer> named = new TreeMap<>();
        for (var n : report.notEvaluable()) if (n.insightType().equals("I10")) named.put(n.evidence(), n.rules());
        assertEquals(Map.of(PolicyInsights.HITS_TARGET_MISSING, 2, "Hit counts were not collected or are invalid.", 1), named);
        for (var n : report.notEvaluable()) if (n.insightType().equals("I10")) {
            assertEquals(PolicyInsights.SUPPORTED, n.raiseGrade()); assertEquals(PolicyInsights.NEW_COLLECTION, n.needs());
        }
    }

    @Test void unusedAndDuplicateObjectsAreNotEvaluableWithAReasonWithoutAnObjectInventory() {
        var report = report(shadowPackage(), Map.of());
        assertTrue(of(report, "I11").isEmpty()); assertTrue(of(report, "I12").isEmpty());
        var byType = new LinkedHashMap<String, PolicyInsights.NotEvaluable>();
        report.notEvaluable().forEach(n -> byType.put(n.insightType(), n));
        assertEquals(PolicyInsights.I11_NOT_COLLECTED, byType.get("I11").evidence());
        assertNull(byType.get("I11").rules(), "package-wide, not a rule count");
        assertEquals(PolicyInsights.INDICATED, byType.get("I11").raiseGrade(), "without a vendor report I11 is at most an INDICATED lower bound");
        assertEquals(PolicyInsights.I12_NOT_COMPARABLE, byType.get("I12").evidence());
        assertEquals(PolicyInsights.NEW_COLLECTION, byType.get("I12").needs());
        var body = json(query.insights(shadowPackage(), 0, "", "", 90).body());
        Set<String> types = new TreeSet<>();
        for (JsonNode row : body.path("notEvaluable")) {
            types.add(row.path("insightType").asText());
            assertEquals("NOT_EVALUABLE", row.path("evidenceGrade").asText());
            String evidence = row.path("evidence").get(0).asText();
            assertTrue(PolicyInsights.EVIDENCE.contains(evidence) || PolicyHygiene.EVIDENCE.contains(evidence), evidence);
        }
        // I13: the mocked ledger cannot be read, so it is named as not evaluable and never counted as zero findings.
        assertEquals(Set.of("I10", "I11", "I12", "I13"), types, "the package has no hit counters: its rules are counted under I10 by named reason");
        // Check Point keeps its P1 answer except I13 and I14: the ledger gives no Check Point rule key or cannot be read, so only those two are listed.
        var cp = PolicyHygieneCheckPointScopeTest.cpSnapshot(PolicyHygieneTest.cpSection("s1", null,
            PolicyHygieneCheckPointScopeTest.cp("r1", 1, "Accept", "host", "any")));
        var cpNotEvaluable = json(query.insights(cp, 0, "", "", 90).body()).path("notEvaluable");
        // I14 names the same unreadable ledger for the package's High rule (the host-any-service rule is High).
        assertEquals(2, cpNotEvaluable.size());
        assertEquals("I13", cpNotEvaluable.get(0).path("insightType").asText());
        assertEquals("I14", cpNotEvaluable.get(1).path("insightType").asText());
    }

    // Insight I6 (overly broad) for a Palo Alto package: the stored permissiveness level is exactly High.
    static PolicySnapshot levelsPackage() {
        return panSnapshot(panSection("DG-ALPHA-01", "pre-rulebase",
            panRule("high", 1, "allow", List.of(ZA), List.of(ZC), "h0", "any", "svc-p1", Map.of()), panRule("medium", 2, "allow", List.of(ZA), List.of(ZC), "h1", "any", "svc-p1", Map.of()),
            panRule("low", 3, "allow", List.of(ZA), List.of(ZC), "h2", "h3", "svc-p1", Map.of()), panRule("unknown", 4, "allow", List.of(ZB), List.of(ZC), "h0", "any", "svc-p1", Map.of()),
            panRule("odd", 5, "allow", List.of(ZB), List.of(ZC), "h1", "any", "svc-p1", Map.of()), panRule("absent", 6, "allow", List.of(ZB), List.of(ZC), "h2", "any", "svc-p1", Map.of())));
    }
    @Test void aHighStoredLevelIsOneProvenI6OnPaloAltoAndNoOtherLevelMakesOne() {
        var report = PolicyInsightsTest.reportWith(levelsPackage(), PolicyInsightsTest.LEVELS);
        var i6 = of(report, "I6");
        assertEquals(List.of("high"), i6.stream().map(i -> i.rules().get(0).ruleId()).toList(), "Low, Medium, Unknown, an odd word and a missing map make none");
        assertEquals(PolicyInsights.PROVEN, i6.get(0).grade());
        assertEquals(List.of("Any source", "Any destination", "Large CIDR in service"), i6.get(0).evidence());
        assertEquals(PolicyInsights.SUPPORTED, i6.get(0).raiseGrade()); assertEquals(PolicyInsights.TRAFFIC_LOGS, i6.get(0).needs());
        assertEquals(List.of(PolicyInsights.INSTALL_STATE_NOT_VERIFIED), i6.get(0).caveats());
        assertEquals(1, report.byType().get("I6"));
        var rows = report.notEvaluable().stream().filter(n -> n.insightType().equals("I6")).toList();
        assertEquals(1, rows.size(), "one entry, one count per rule");
        assertEquals(3, rows.get(0).rules());
        assertEquals(PolicyInsights.I6_UNKNOWN, rows.get(0).evidence());
        assertEquals(PolicyInsights.NOT_RESOLVABLE_NEEDS, rows.get(0).needs());
        var order = new ArrayList<>(report.notEvaluable().stream().map(PolicyInsights.NotEvaluable::insightType).toList());
        assertTrue(order.containsAll(List.of("I6", "I11", "I12")), order.toString());
    }
    @Test void aNaturalPaloAltoAnyAnyAnyRuleIsHighAndADisabledOneIsI8Only() {
        var snapshot = panSnapshot(panSection("DG-ALPHA-01", "pre-rulebase",
            panRuleCells("big", 1, true, "allow", "start=no, end=yes", List.of(ZA), List.of(ZC), List.of("any"), List.of("any"), List.of("any"), List.of("any"), PROF_A),
            panRuleCells("off", 2, false, "allow", "start=no, end=yes", List.of(ZB), List.of(ZC), List.of("any"), List.of("any"), List.of("any"), List.of("any"), PROF_A)));
        var hygiene = PolicyHygiene.analyze(snapshot, 90, NOW, 250000);
        assertEquals("High", hygiene.rules().get("big").permissiveness().get("level"));
        var report = PolicyInsights.analyze(snapshot, hygiene, null, Map.of(), 90);
        assertEquals(List.of("big"), of(report, "I6").stream().map(i -> i.rules().get(0).ruleId()).toList());
        assertEquals(hygiene.rules().get("big").permissiveness().get("reasons"), of(report, "I6").get(0).evidence());
        assertEquals(List.of("off"), of(report, "I8").stream().map(i -> i.rules().get(0).ruleId()).toList());
    }
    @Test void i6IsOrderedBetweenI5AndI7AndLeavesThePackageNumbersAndTheMeasurementBlocksAlone() {
        var snapshot = levelsPackage();
        var calm = PolicyInsightsTest.verdict("Low", 0);
        var noBroad = PolicyInsightsTest.reportWith(snapshot, PolicyInsightsTest.verdicts("high", calm, "medium", calm, "low", calm, "unknown", calm, "odd", calm, "absent", calm));
        var broad = PolicyInsightsTest.reportWith(snapshot, PolicyInsightsTest.LEVELS);
        assertEquals(noBroad.counts(), broad.counts());
        assertEquals(noBroad.safeReorder(), broad.safeReorder()); assertEquals(noBroad.merge(), broad.merge());
        assertEquals(noBroad.insights(), broad.insights().stream().filter(i -> !i.type().equals("I6")).toList());
        var types = new ArrayList<>(broad.byType().keySet());
        assertTrue(types.indexOf("I5") < types.indexOf("I6") && types.indexOf("I6") < types.indexOf("I7"), types.toString());
    }
    @Test void anI6ListAndDetailPassTheAiviewProjectionWithTheReasonsKeptAndEveryPlantedNameHidden() {
        var snapshot = withTargets(panSnapshot(panSection("DG-ALPHA-01", "pre-rulebase",
            panRuleCells("big", 1, true, "allow", "start=no, end=yes", List.of(ZA), List.of(ZC), List.of("any"), List.of("any"), List.of("any"), List.of("any"), PROF_A))), TWO_MEMBERS);
        var rawBody = query.insights(snapshot, 0, "I6", "", 90).body();
        var raw = json(rawBody);
        assertEquals(1, raw.path("total").asInt());
        assertTrue(raw.toString().contains("OBJ-RULE-big"), "the raw list carries the planted rule name");
        var body = masked(rawBody);
        for (String planted : PLANTED) assertFalse(body.toString().contains(planted), "list leaks " + planted);
        var row = body.path("insights").get(0);
        assertEquals("I6", row.path("insightType").asText());
        assertEquals(raw.path("insights").get(0).path("evidence"), row.path("evidence"), "closed permissiveness reasons are kept, never 'withheld'");
        assertEquals(PolicyInsights.TRAFFIC_LOGS, row.path("raiseTo").path("insightNeeds").asText());
        assertNotEquals(raw.path("insights").get(0).path("rules").get(0).path("name"), row.path("rules").get(0).path("name"));
        var rawDetail = query.insightDetail(snapshot, row.path("insightId").asText(), 90).orElseThrow().body();
        for (String planted : PLANTED) assertFalse(masked(rawDetail).toString().contains(planted), "detail leaks " + planted);
        // An unassessable rule's not-evaluated row survives the projection as the same closed sentence.
        var unknown = panSnapshot(panSection("DG-ALPHA-01", "pre-rulebase", panRule("u", 1, "allow", List.of(ZA), List.of(ZC), "missing-object", "any", "svc-p1", Map.of())));
        var unknownBody = masked(query.insights(unknown, 0, "", "", 90).body());
        boolean named = false;
        for (JsonNode n : unknownBody.path("notEvaluable")) if (n.path("insightType").asText().equals("I6")) {
            named = true; assertEquals(PolicyInsights.I6_UNKNOWN, n.path("evidence").get(0).asText());
        }
        assertTrue(named, "the unassessable selector is named, not shown as 'not broad'");
        assertEquals(0, unknownBody.path("byType").path("I6").asInt());
    }

    /** A device group with planted names in every name-carrying place: zones, rules, objects, profile, log forwarding, schedule. */
    static PolicySnapshot plantedPackage() {
        var base = panSnapshot(
            panSection("DG-ALPHA-01", "pre-rulebase",
                panRule("r1", 1, "allow", List.of(ZA), List.of(ZC), "lo", "any", "svc-p1", PROF_A),
                panRule("r2", 2, "allow", List.of(ZA), List.of(ZC), "h0", "any", "svc-p1", PROF_A),
                panRule("r3", 3, "allow", List.of(ZB), List.of(ZC), "hi", "other", "svc-p1", Map.of("schedule", List.of("sched-1"))),
                panRuleCells("r4", 4, false, "deny", "start=no, end=yes", List.of(ZB), List.of(ZA), List.of("h3"), List.of("any"), List.of("svc-p2"), List.of("any"), PROF_A)),
            panSection("DG-ALPHA-01", "post-rulebase",
                panRule("p1", 1, "allow", List.of(ZB), List.of(ZC), "lo", "other", "svc-p2", PROF_A),
                panRule("p2", 2, "allow", List.of(ZB), List.of(ZC), "net", "other", "svc-p2", PROF_A)));
        return withTargets(base, TWO_MEMBERS);
    }
    static final List<String> PLANTED = List.of("DG-ALPHA-01", ZA, ZB, ZC, "OBJ-RULE-", "OBJ-TEST-", "OBJ-SCHED-", "PROF-ALPHA", "LOG-FWD-ALPHA",
        "COMMENT-");

    @Test void theAiviewProjectionHidesEveryPlantedPaloAltoNameAndKeepsGradesAndCounts() {
        var snapshot = plantedPackage();
        var rawBody = query.insights(snapshot, 0, "", "", 90).body();
        var raw = json(rawBody);
        // The raw response does carry the planted names (so the masked check below is not vacuous).
        assertTrue(raw.toString().contains("OBJ-RULE-"));
        var body = masked(rawBody);
        for (String planted : PLANTED) assertFalse(body.toString().contains(planted), "list leaks " + planted);
        for (String key : List.of("total", "counts", "byType", "byGrade", "unionCover", "partialShadow", "merge", "safeReorder", "notEvaluable", "complete", "vendor", "supported"))
            assertEquals(raw.path(key), body.path(key), key);
        assertTrue(raw.path("total").asInt() >= 4, "I1, I7, I8 and I9 at least");
        assertEquals(raw.path("insights").size(), body.path("insights").size());
        for (int k = 0; k < raw.path("insights").size(); k++) {
            var r = raw.path("insights").get(k); var m = body.path("insights").get(k);
            for (String key : List.of("insightId", "insightType", "evidenceGrade", "insightScope", "raiseTo", "insightCaveats", "evidence", "objectIds"))
                assertEquals(r.path(key), m.path(key), key);
            assertEquals(r.path("rules").size(), m.path("rules").size());
            for (int j = 0; j < r.path("rules").size(); j++) {
                assertEquals(r.path("rules").get(j).path("ruleId"), m.path("rules").get(j).path("ruleId"));
                assertEquals(r.path("rules").get(j).path("insightRole"), m.path("rules").get(j).path("insightRole"));
                assertNotEquals(r.path("rules").get(j).path("name"), m.path("rules").get(j).path("name"), "rule name is pseudonymised");
            }
        }
        // Every detail: no planted name, the same insight row and the same rule ids.
        for (JsonNode row : raw.path("insights")) {
            var rawDetail = query.insightDetail(snapshot, row.path("insightId").asText(), 90).orElseThrow().body();
            var r = json(rawDetail); var m = masked(rawDetail);
            for (String planted : PLANTED) assertFalse(m.toString().contains(planted), "detail " + row.path("insightType").asText() + " leaks " + planted);
            assertEquals(r.path("insight").path("evidenceGrade"), m.path("insight").path("evidenceGrade"));
            assertEquals(r.path("rules").findValuesAsText("id"), m.path("rules").findValuesAsText("id"));
            assertEquals(r.path("ruleObjects").size(), m.path("ruleObjects").size());
            assertEquals(r.path("complete"), m.path("complete"));
        }
    }

    // ---- Palo Alto I11 / I12 from the stored object inventory (PAN_POLICY_OBJECT_INVENTORY_CONTRACT 4; PANINV-14..21) ----

    static final java.time.Instant RUN = java.time.Instant.parse("2026-11-30T10:00:00Z"), OLDER_RUN = java.time.Instant.parse("2026-11-29T10:00:00Z");
    static final String SH = "scope-shared", DGA = "scope-dg-alpha", DGAC = "scope-dg-alpha-child", DGB = "scope-dg-bravo";
    static PanObjectInsights.Scope scope(String ref, String kind, String parent, int depth, String name, java.time.Instant at, String status) {
        return new PanObjectInsights.Scope(ref, kind, parent, depth, name, at, status);
    }
    static List<PanObjectInsights.Scope> tree() {
        return List.of(scope(SH, "SHARED", null, 0, "Shared", RUN, "RESOLVED"), scope(DGA, "DEVICE_GROUP", SH, 1, "DG-ALPHA", RUN, "RESOLVED"),
            scope(DGAC, "DEVICE_GROUP", DGA, 2, "DG-ALPHA-CHILD", RUN, "RESOLVED"), scope(DGB, "DEVICE_GROUP", SH, 1, "DG-BRAVO", RUN, "RESOLVED"));
    }
    static com.securityexpert.nexus.ui2.policy.PanScopeItem item(String scope, String type, String name, String status, List<String> members, String... values) {
        String family = switch (type) { case "address-group" -> "address"; case "service-group" -> "service"; default -> type; };
        return new com.securityexpert.nexus.ui2.policy.PanScopeItem(ref("mgr-pan", scope, type, name), name, type, family, members, List.of(values), status, null);
    }
    static com.securityexpert.nexus.ui2.policy.PanScopeItem addr(String scope, String name, String netmask) { return item(scope, "address", name, "RESOLVED", List.of(), "ip-netmask: " + netmask); }
    static PanObjectInsights.Refs refs(String... keys) { return new PanObjectInsights.Refs(RUN, true, Set.of(keys)); }
    static Map<String, PanObjectInsights.Refs> everyGroup(PanObjectInsights.Refs a, PanObjectInsights.Refs ac, PanObjectInsights.Refs b) {
        return Map.of(DGA, a, DGAC, ac, DGB, b);
    }
    static Map<String, List<com.securityexpert.nexus.ui2.policy.PanScopeItem>> items(Map<String, List<com.securityexpert.nexus.ui2.policy.PanScopeItem>> some) {
        Map<String, List<com.securityexpert.nexus.ui2.policy.PanScopeItem>> all = new LinkedHashMap<>();
        for (String ref : List.of(SH, DGA, DGAC, DGB)) all.put(ref, some.getOrDefault(ref, List.of()));
        return all;
    }
    static PanObjectInsights.Result evaluate(PanObjectInsights.Source source, String... chain) { return PanObjectInsights.evaluate(source, List.of(chain)); }
    static PolicyInsights.Report reportWith(PolicySnapshot snapshot, PanObjectInsights.Result result) {
        var hygiene = PolicyHygiene.analyze(snapshot, 90, NOW, 250000);
        var union = PolicyUnionCover.analyze(snapshot, hygiene);
        var partial = PolicyPartialShadow.analyze(snapshot, hygiene, union);
        return PolicyInsights.analyze(snapshot, hygiene, null, Map.of(), 90, union, partial, PolicyMerge.analyze(snapshot), PolicyReorder.analyze(snapshot, partial), PolicyInsightsUnusedMemberFacts.Result.NONE, result);
    }
    static Set<String> names(PanObjectInsights.Result result) { var out = new TreeSet<String>(); result.unused().forEach(u -> out.add(u.item().name())); return out; }

    /** PANINV-14: an unreferenced RESOLVED object of DG-ALPHA is an INDICATED lower bound when every scope of V(S) is from one run. */
    @Test void anUnreferencedObjectIsIndicatedWhenEveryScopeThatCouldReferenceItIsFromOneRun() {
        var source = new PanObjectInsights.Source(tree(), items(Map.of(DGA, List.of(addr(DGA, "FW-TANGO-04", "192.0.2.10/32"), addr(DGA, "FW-TANGO-05", "198.51.100.0/24")))),
            everyGroup(refs("address:FW-TANGO-05"), refs(), refs()));
        var result = evaluate(source, SH, DGA);
        assertEquals(Set.of("FW-TANGO-04"), names(result));
        var report = reportWith(shadowPackage(), result);
        var i11 = of(report, "I11");
        assertEquals(1, i11.size());
        assertEquals(PolicyInsights.INDICATED, i11.get(0).grade());
        assertEquals(PolicyInsights.VENDOR_REPORT, i11.get(0).needs(), "the vendor's own unused report would raise it; it is not collected");
        assertEquals(List.of(PolicyDomainIndex.PAN_RULEBASES, PolicyDomainIndex.PAN_OBJECT_TAGS, PolicyDomainIndex.PAN_OUTSIDE_READS), i11.get(0).counter().get("usageReasons"),
            "K7 rulebases, K6 object tags and K8 outside reads are named on every INDICATED object");
        assertEquals("DG-ALPHA", i11.get(0).counter().get("scopeName"));
        assertTrue(report.notEvaluable().stream().noneMatch(n -> n.insightType().equals("I11") || n.insightType().equals("I12")),
            "the package-level NOT_EVALUABLE rows are gone once the chain inventory is RESOLVED");
        assertEquals(1, report.byType().get("I11"));
    }

    /** A stored snapshot of a device group with no inventory row has no known place in the tree: its objects are NOT_EVALUABLE, never unused. */
    @Test void aSnapshotOfAnUninventoriedGroupMakesEveryObjectNotEvaluable() {
        var onlyOne = Map.of(DGA, List.of(addr(DGA, "FW-TANGO-04", "192.0.2.10/32")));
        var groups = new HashMap<>(everyGroup(refs(), refs(), refs()));
        groups.put("dg-uninventoried", refs("address:FW-TANGO-04"));
        var result = evaluate(new PanObjectInsights.Source(tree(), items(onlyOne), groups), SH, DGA);
        assertEquals(Map.of(PanObjectInsights.SCOPE_FAILED, 1), result.notEvaluable());
        assertTrue(result.unused().isEmpty());
    }

    /** PANINV-15: an unreferenced object is NOT_EVALUABLE, counted by its reason, when a scope that could reference it is not current evidence. */
    @Test void anObjectThatCannotBeJudgedIsCountedByItsNamedReason() {
        var onlyOne = Map.of(DGA, List.of(addr(DGA, "FW-TANGO-04", "192.0.2.10/32")));
        var quiet = everyGroup(refs(), refs(), refs());
        // A failed descendant.
        var failed = new ArrayList<>(tree()); failed.set(2, scope(DGAC, "DEVICE_GROUP", DGA, 2, "DG-ALPHA-CHILD", RUN, "COLLECTION_FAILED"));
        assertEquals(Map.of(PanObjectInsights.SCOPE_FAILED, 1), evaluate(new PanObjectInsights.Source(failed, items(onlyOne), quiet), SH, DGA).notEvaluable());
        // A descendant collected in an older run.
        var older = new ArrayList<>(tree()); older.set(2, scope(DGAC, "DEVICE_GROUP", DGA, 2, "DG-ALPHA-CHILD", OLDER_RUN, "RESOLVED"));
        assertEquals(Map.of(PanObjectInsights.SCOPE_OLDER_RUN, 1), evaluate(new PanObjectInsights.Source(older, items(onlyOne), quiet), SH, DGA).notEvaluable());
        // A descendant device group without a stored snapshot, and one whose snapshot has collection failures.
        assertEquals(Map.of(PanObjectInsights.NO_SNAPSHOT, 1), evaluate(new PanObjectInsights.Source(tree(), items(onlyOne), Map.of(DGA, refs(), DGB, refs())), SH, DGA).notEvaluable());
        assertEquals(Map.of(PanObjectInsights.SNAPSHOT_INCOMPLETE, 1), evaluate(new PanObjectInsights.Source(tree(), items(onlyOne),
            everyGroup(refs(), new PanObjectInsights.Refs(RUN, false, Set.of()), refs())), SH, DGA).notEvaluable());
        // A snapshot of an older run than the scope it references.
        assertEquals(Map.of(PanObjectInsights.SCOPE_OLDER_RUN, 1), evaluate(new PanObjectInsights.Source(tree(), items(onlyOne),
            everyGroup(refs(), new PanObjectInsights.Refs(OLDER_RUN, true, Set.of()), refs())), SH, DGA).notEvaluable());
        // Two definitions of one name and type in one scope (S12): both UNKNOWN.
        var ambiguous = Map.of(DGA, List.of(item(DGA, "address", "FW-TANGO-04", "UNKNOWN", List.of()), item(DGA, "address", "FW-TANGO-04", "UNKNOWN", List.of())));
        assertEquals(Map.of(PanObjectInsights.AMBIGUOUS, 2), evaluate(new PanObjectInsights.Source(tree(), items(ambiguous), quiet), SH, DGA).notEvaluable());
        // The same name and type in Shared and in DG-ALPHA: which one applies is UNKNOWN (precedence).
        var shadowed = Map.of(SH, List.of(addr(SH, "FW-TANGO-04", "192.0.2.10/32")), DGA, List.of(addr(DGA, "FW-TANGO-04", "192.0.2.11/32")));
        assertEquals(Map.of(PanObjectInsights.PRECEDENCE, 2), evaluate(new PanObjectInsights.Source(tree(), items(shadowed), quiet), SH, DGA).notEvaluable());
        // A dynamic address group in an ancestor, in the scope or below makes every address object NOT_EVALUABLE; a service is unaffected.
        var dag = item(SH, "address-group", "GRP-DYNAMIC-01", "DYNAMIC", List.of(), "dynamic/filter: 'tag-alpha'");
        var withDag = Map.of(SH, List.of(dag), DGA, List.of(addr(DGA, "FW-TANGO-04", "192.0.2.10/32"), item(DGA, "service", "SVC-TANGO-01", "RESOLVED", List.of(), "protocol/tcp/port: 8443")));
        var dagResult = evaluate(new PanObjectInsights.Source(tree(), items(withDag), quiet), SH, DGA);
        assertEquals(Map.of(PanObjectInsights.DYNAMIC_GROUP, 1, PanObjectInsights.DYNAMIC_OBJECT, 1), dagResult.notEvaluable(), "the group itself is dynamic; the address object may be matched by it");
        assertEquals(Set.of("SVC-TANGO-01"), names(dagResult));
        var dagBelow = Map.of(DGA, List.of(addr(DGA, "FW-TANGO-04", "192.0.2.10/32")), DGAC, List.of(item(DGAC, "address-group", "GRP-DYNAMIC-02", "DYNAMIC", List.of())));
        assertEquals(Map.of(PanObjectInsights.DYNAMIC_GROUP, 1), evaluate(new PanObjectInsights.Source(tree(), items(dagBelow), quiet), SH, DGA).notEvaluable());
        // A dynamic object (external list) is never judged.
        var edl = Map.of(DGA, List.of(item(DGA, "external-list", "EDL-ALPHA-01", "DYNAMIC", List.of(), "type: ip")));
        assertEquals(Map.of(PanObjectInsights.DYNAMIC_OBJECT, 1), evaluate(new PanObjectInsights.Source(tree(), items(edl), quiet), SH, DGA).notEvaluable());
        // Reported by reason with the object count, never as a zero and never as an object-level INDICATED.
        var report = reportWith(shadowPackage(), evaluate(new PanObjectInsights.Source(failed, items(onlyOne), quiet), SH, DGA));
        assertTrue(of(report, "I11").isEmpty());
        var row = report.notEvaluable().stream().filter(n -> n.insightType().equals("I11")).findFirst().orElseThrow();
        assertEquals(PanObjectInsights.SCOPE_FAILED, row.evidence()); assertEquals(1, row.objects()); assertNull(row.rules());
        assertEquals(PolicyInsights.NEW_COLLECTION, row.needs());
        // A chain scope that is not RESOLVED keeps today's two package-level rows.
        var chainFailed = new ArrayList<>(tree()); chainFailed.set(1, scope(DGA, "DEVICE_GROUP", SH, 1, "DG-ALPHA", RUN, "COLLECTION_FAILED"));
        assertNull(evaluate(new PanObjectInsights.Source(chainFailed, items(onlyOne), quiet), SH, DGA));
        var kept = reportWith(shadowPackage(), null).notEvaluable();
        assertEquals(PolicyInsights.I11_NOT_COLLECTED, kept.stream().filter(n -> n.insightType().equals("I11")).findFirst().orElseThrow().evidence());
        assertEquals(PolicyInsights.I12_NOT_COMPARABLE, kept.stream().filter(n -> n.insightType().equals("I12")).findFirst().orElseThrow().evidence());
        // A scope whose stored items cannot be read is the same answer, never "no objects".
        var unreadable = items(Map.of(DGA, List.of(addr(DGA, "FW-TANGO-04", "192.0.2.10/32")))); unreadable.remove(DGAC);
        assertEquals(Map.of(PanObjectInsights.SCOPE_FAILED, 1), evaluate(new PanObjectInsights.Source(tree(), unreadable, quiet), SH, DGA).notEvaluable());
    }

    /** PANINV-16: a reference counts for every definition of the name in the referencing group's chain; a member counts down the tree. */
    @Test void aReferenceCountsForEveryDefinitionOfTheNameInTheChain() {
        var defs = Map.of(SH, List.of(addr(SH, "FW-TANGO-04", "192.0.2.10/32")), DGA, List.of(addr(DGA, "FW-TANGO-04", "192.0.2.11/32"), addr(DGA, "FW-TANGO-06", "192.0.2.12/32")),
            DGAC, List.of(addr(DGAC, "FW-TANGO-07", "192.0.2.13/32")));
        // DG-ALPHA-CHILD uses the name: its chain holds the definition in Shared and the one in DG-ALPHA; both are used.
        var used = evaluate(new PanObjectInsights.Source(tree(), items(defs), everyGroup(refs(), refs("address:FW-TANGO-04"), refs())), SH, DGA);
        assertEquals(Set.of("FW-TANGO-06"), names(used), "both same-name definitions are used, the other object is not");
        assertTrue(used.notEvaluable().isEmpty());
        // A member of a group in Shared marks the same-name definitions in descendants used (R3).
        var groups = new LinkedHashMap<>(defs);
        groups.put(SH, List.of(addr(SH, "FW-TANGO-04", "192.0.2.10/32"), item(SH, "address-group", "GRP-TANGO-01", "RESOLVED", List.of("FW-TANGO-06"))));
        var viaMember = evaluate(new PanObjectInsights.Source(tree(), items(groups), everyGroup(refs(), refs(), refs())), SH, DGA);
        assertFalse(names(viaMember).contains("FW-TANGO-06"), "a member name of a Shared group counts for the descendant's definition");
        assertTrue(names(viaMember).contains("GRP-TANGO-01"), "the group itself is still unreferenced");
    }

    /** PANINV-17: NAT fallback translation, group membership and a profile group name are references; a sibling group's reference is not. */
    @Test void everyCountedReferenceKindAndNoSiblingReference() {
        String fallback = ref("pkg", "address", "NAT-TANGO-01"), plain = ref("pkg", "address", "PLAIN-TANGO-01"), svc = ref("pkg", "service", "SVC-TANGO-01");
        Map<String, PolicyObject> objects = new LinkedHashMap<>();
        objects.put(fallback, new PolicyObject(fallback, "NAT-TANGO-01", "address", List.of(), List.of("ip-netmask: 192.0.2.20"), "RESOLVED"));
        objects.put(svc, new PolicyObject(svc, "SVC-TANGO-01", "service", List.of(), List.of("protocol/tcp/port: 8443"), "RESOLVED"));
        objects.put(plain, new PolicyObject(plain, "any-looking-literal", "unresolved", List.of(), List.of(), "UNRESOLVED"));
        var rule = new Rule("r1", "u1", 1, "RULE-ALPHA-01", false, new Cell(List.of(plain), false), new Cell(List.of(), false), new Cell(List.of(svc), true), new Cell(List.of(), false),
            "allow", "", "", Map.of("translated-source-fallback", List.of(fallback), "profile-setting/group", List.of("PROF-ALPHA-01"), "tag", List.of("TAG-ALPHA-01"), "target-tags", List.of("TAG-ALPHA-02")));
        var meta = new Metadata("pkg", "mgr-pan", "MGR-BRAVO-01", "PAN", DGAC, "DG-ALPHA-CHILD", "POL-ALPHA-01", RUN.toString(), "a1", List.of());
        var keys = PanObjectInsights.references(new PolicySnapshot(meta, List.of(new Section("s1", "Pre NAT rules", "DG-ALPHA-CHILD", null, List.of(rule))), objects));
        assertEquals(Set.of("address:NAT-TANGO-01", "service:SVC-TANGO-01", "profile-group:PROF-ALPHA-01", "tag:TAG-ALPHA-01", "tag:TAG-ALPHA-02"), keys,
            "a disabled rule, a negated cell, a NAT fallback and the plain-name lists count; an unresolved name names nothing");
        var defs = Map.of(DGA, List.of(addr(DGA, "NAT-TANGO-01", "192.0.2.20/32"), item(DGA, "profile-group", "PROF-ALPHA-01", "RESOLVED", List.of(), "virus: AV-ALPHA"),
            addr(DGA, "FW-TANGO-08", "192.0.2.21/32"), addr(DGA, "FW-TANGO-09", "192.0.2.22/32"), item(DGA, "address-group", "GRP-TANGO-02", "RESOLVED", List.of("FW-TANGO-08"))));
        var source = new PanObjectInsights.Source(tree(), items(defs), everyGroup(refs(), new PanObjectInsights.Refs(RUN, true, keys), refs("address:FW-TANGO-09")));
        // DG-BRAVO references FW-TANGO-09, a name that DG-ALPHA defines: DG-BRAVO's chain does not hold DG-ALPHA, so it is not a use.
        assertEquals(Set.of("FW-TANGO-09", "GRP-TANGO-02"), names(evaluate(source, SH, DGA)), "NAT fallback, profile group name and group member are uses");
    }

    /** PANINV-18: duplicates are PROVEN inside one scope only; equal values across scopes, an address next to a group, unfamiliar shapes give none. */
    @Test void duplicatesAreFoundInsideOneScopeOnly() {
        var defs = Map.of(
            SH, List.of(addr(SH, "FW-TANGO-10", "192.0.2.30/32"), item(SH, "address", "FW-TANGO-11", "RESOLVED", List.of(), "fqdn: host-alpha.example.test")),
            DGA, List.of(addr(DGA, "FW-TANGO-12", "192.0.2.30/32"), addr(DGA, "FW-TANGO-13", "192.0.2.30/32"), addr(DGA, "FW-TANGO-14", "198.51.100.0/24"),
                item(DGA, "address", "FW-TANGO-15", "RESOLVED", List.of(), "fqdn: host-alpha.example.test"), item(DGA, "address", "FW-TANGO-16", "RESOLVED", List.of(), "fqdn: host-alpha.example.test"),
                item(DGA, "address-group", "GRP-TANGO-03", "RESOLVED", List.of("FW-TANGO-14")), item(DGA, "address-group", "GRP-TANGO-04", "RESOLVED", List.of("FW-TANGO-14")),
                item(DGA, "address-group", "GRP-TANGO-05", "RESOLVED", List.of("FW-TANGO-10")), item(DGA, "address-group", "GRP-TANGO-06", "RESOLVED", List.of("FW-TANGO-10")),
                item(DGA, "address", "FW-TANGO-17", "DYNAMIC", List.of(), "ip-netmask: 198.51.100.7/32"), addr(DGA, "FW-TANGO-18", "198.51.100.7/32")));
        var result = evaluate(new PanObjectInsights.Source(tree(), items(defs), everyGroup(refs(), refs(), refs())), SH, DGA);
        Set<List<String>> sets = new HashSet<>();
        result.duplicates().forEach(d -> sets.add(d.items().stream().map(com.securityexpert.nexus.ui2.policy.PanScopeItem::name).sorted().toList()));
        assertEquals(Set.of(List.of("FW-TANGO-12", "FW-TANGO-13"), List.of("GRP-TANGO-03", "GRP-TANGO-04"), List.of("GRP-TANGO-05", "GRP-TANGO-06")), sets,
            "FW-TANGO-10 in Shared equals FW-TANGO-12 in DG-ALPHA but never forms a set; FQDN values are an unfamiliar shape; "
                + "a member defined once in Shared still resolves for the groups of DG-ALPHA; a dynamic object and an address never pair with a group");
        // Only members that resolve to exactly one definition count: a member defined in Shared and in DG-ALPHA is UNKNOWN.
        var clash = new LinkedHashMap<>(defs);
        clash.put(SH, List.of(addr(SH, "FW-TANGO-14", "192.0.2.99/32")));
        var unknown = evaluate(new PanObjectInsights.Source(tree(), items(clash), everyGroup(refs(), refs(), refs())), SH, DGA);
        assertTrue(unknown.duplicates().stream().noneMatch(d -> d.items().stream().anyMatch(i -> i.name().equals("GRP-TANGO-03"))), "a member defined in two scopes is UNKNOWN");
        // Reported PROVEN, once per set, with the scope in the counter.
        var i12 = of(reportWith(shadowPackage(), result), "I12");
        assertEquals(3, i12.size());
        assertTrue(i12.stream().allMatch(i -> i.grade().equals(PolicyInsights.PROVEN) && i.counter().get("scopeName").equals("DG-ALPHA")));
        assertEquals(List.of(2, 2, 2), i12.stream().map(i -> ((Number) i.counter().get("objects")).intValue()).toList());
    }

    /** PANINV-19: no Palo Alto I11 is PROVEN; the grade and need vocabularies are unchanged. */
    @Test void noPaloAltoUnusedObjectIsEverProven() {
        var defs = Map.of(DGA, List.of(addr(DGA, "FW-TANGO-04", "192.0.2.10/32"), addr(DGA, "FW-TANGO-05", "192.0.2.11/32")), DGB, List.of(addr(DGB, "FW-TANGO-06", "192.0.2.12/32")));
        var report = reportWith(shadowPackage(), evaluate(new PanObjectInsights.Source(tree(), items(defs), everyGroup(refs(), refs(), refs())), SH, DGA));
        assertFalse(of(report, "I11").isEmpty());
        assertTrue(of(report, "I11").stream().allMatch(i -> i.grade().equals(PolicyInsights.INDICATED) && i.raiseGrade().equals(PolicyInsights.PROVEN) && i.needs().equals(PolicyInsights.VENDOR_REPORT)));
        assertTrue(report.insights().stream().noneMatch(i -> i.type().equals("I11") && i.grade().equals(PolicyInsights.PROVEN)));
        assertEquals(List.of("PROVEN", "SUPPORTED", "INDICATED", "NOT_ESTABLISHED", "NOT_EVALUABLE"), PolicyInsights.GRADES);
        assertEquals(Set.of("NONE", "TRAFFIC_LOGS", "COUNTER_SAMPLES", "NEW_COLLECTION", "VENDOR_REPORT", "NOT_RESOLVABLE"), PolicyInsights.NEEDS);
        assertTrue(of(report, "I11").stream().noneMatch(i -> i.objectIds().contains(ref("mgr-pan", DGB, "address", "FW-TANGO-06"))), "an object of a sibling device group is not in this package's chain");
    }

    /** PANINV-20: an insight id derives from the inventory rows, so one object has one id in every package that lists it. */
    @Test void insightIdsAreScopeDerivedAndEqualAcrossPackages() {
        var defs = Map.of(SH, List.of(addr(SH, "FW-TANGO-04", "192.0.2.10/32")), DGA, List.of(addr(DGA, "FW-TANGO-12", "192.0.2.30/32"), addr(DGA, "FW-TANGO-13", "192.0.2.30/32")));
        var source = new PanObjectInsights.Source(tree(), items(defs), everyGroup(refs(), refs(), refs()));
        var parent = reportWith(shadowPackage(), evaluate(source, SH, DGA));
        var base = shadowPackage();
        var m = base.metadata();
        var childPackage = new PolicySnapshot(new Metadata("pan-snap-02", m.sourceId(), m.sourceName(), m.vendor(), DGAC, "DG-ALPHA-CHILD", m.name(), m.collectedAt(), m.artefactRef(), List.of()),
            base.sections(), base.objects(), base.failures());
        var child = reportWith(childPackage, evaluate(source, SH, DGA, DGAC));
        for (String type : List.of("I11", "I12")) {
            assertEquals(of(parent, type).stream().map(PolicyInsights.Insight::id).collect(java.util.stream.Collectors.toSet()),
                of(child, type).stream().map(PolicyInsights.Insight::id).collect(java.util.stream.Collectors.toSet()), type + " ids match across packages");
            assertFalse(of(parent, type).isEmpty());
        }
        assertEquals(1, of(parent, "I12").size());
        // The Shared object is listed in both packages (Q2: the whole chain), once each.
        assertEquals(1, of(parent, "I11").stream().filter(i -> i.objectIds().contains(ref("mgr-pan", SH, "address", "FW-TANGO-04"))).count());
    }

    /** The list route: the not-evaluated reasons carry their object count, the counts say what they count, and AIView hides the scope names. */
    @Test void theInsightsRouteNamesWhatItCountsAndAIViewMasksTheScopes() {
        var defs = Map.of(DGA, List.of(addr(DGA, "FW-TANGO-04", "192.0.2.10/32"), addr(DGA, "FW-TANGO-12", "192.0.2.30/32"), addr(DGA, "FW-TANGO-13", "192.0.2.30/32")),
            SH, List.of(addr(SH, "FW-TANGO-20", "198.51.100.5/32")));
        var older = new ArrayList<>(tree()); older.set(3, scope(DGB, "DEVICE_GROUP", SH, 1, "DG-BRAVO", OLDER_RUN, "RESOLVED"));
        var result = evaluate(new PanObjectInsights.Source(tree(), items(Map.of(DGA, defs.get(DGA))), everyGroup(refs(), refs(), refs())), SH, DGA);
        var withGap = evaluate(new PanObjectInsights.Source(older, items(defs), everyGroup(refs(), refs(), refs())), SH, DGA);
        query.panObjectsReader = snapshot -> result;
        var body = json(query.insights(shadowPackage(), 0, "", "", 90).body());
        assertEquals(PolicyInsights.PAN_OBJECTS_NOTE, body.path("panObjects").path("countsNote").asText());
        assertEquals("Shared", body.path("panObjects").path("scopes").get(0).path("scopeName").asText());
        assertEquals("DG-ALPHA", body.path("panObjects").path("scopes").get(1).path("scopeName").asText());
        assertEquals(RUN.toString(), body.path("panObjects").path("oldestCollectedAt").asText());
        assertEquals(3, body.path("panObjects").path("scopes").get(1).path("objects").asInt());
        for (JsonNode row : body.path("notEvaluable")) assertFalse(row.path("insightType").asText().matches("I1[12]"));
        query.panObjectsReader = snapshot -> withGap;
        var gap = json(query.insights(shadowPackage(), 0, "", "", 90).body());
        JsonNode i11 = null;
        for (JsonNode row : gap.path("notEvaluable")) if (row.path("insightType").asText().equals("I11")) i11 = row;
        assertNotNull(i11);
        assertEquals(PanObjectInsights.SCOPE_OLDER_RUN, i11.path("evidence").get(0).asText());
        assertEquals(1, i11.path("objects").asInt(), "only the Shared object is judged against DG-BRAVO's older run"); assertTrue(i11.path("rules").isNull());
        // The masked answer: closed sentences and counts stay, scope names do not.
        var masked = masked(query.insights(shadowPackage(), 0, "", "", 90).body());
        String text = masked.toString();
        assertEquals(PolicyInsights.PAN_OBJECTS_NOTE, masked.path("panObjects").path("countsNote").asText());
        assertFalse(text.contains("DG-ALPHA") || text.contains("FW-TANGO"), text);
        assertTrue(text.contains(PanObjectInsights.SCOPE_OLDER_RUN) && text.contains("\"Shared\""));
        query.panObjectsReader = snapshot -> withGap;
        JsonNode maskedI11 = null;
        for (JsonNode row : masked(query.insights(shadowPackage(), 0, "", "", 90).body()).path("notEvaluable")) if (row.path("insightType").asText().equals("I11")) maskedI11 = row;
        assertNotNull(maskedI11); assertEquals(1, maskedI11.path("objects").asInt());
        // The detail route names the objects of an insight.
        query.panObjectsReader = snapshot -> result;
        var listed = json(query.insights(shadowPackage(), 0, "I12", "", 90).body());
        String id = listed.path("insights").get(0).path("insightId").asText();
        var detail = json(query.insightDetail(shadowPackage(), id, 90).orElseThrow().body());
        assertEquals(2, detail.path("objects").size());
        assertEquals(Set.of("FW-TANGO-12", "FW-TANGO-13"), Set.of(detail.path("objects").get(0).path("name").asText(), detail.path("objects").get(1).path("name").asText()));
        for (JsonNode o : detail.path("objects")) { assertTrue(o.path("members").isMissingNode(), "raw member names never travel"); assertTrue(o.has("memberCount")); }
        var maskedDetail = masked(query.insightDetail(shadowPackage(), id, 90).orElseThrow().body()).toString();
        assertFalse(maskedDetail.contains("FW-TANGO") || maskedDetail.contains("DG-ALPHA"), maskedDetail);
    }

    private static final java.util.regex.Pattern CSV_CELL = java.util.regex.Pattern.compile("\"((?:[^\"]|\"\")*)\"");
    private static List<String> csvCells(String line) {
        List<String> out = new ArrayList<>();
        var m = CSV_CELL.matcher(line);
        while (m.find()) out.add(m.group(1).replace("\"\"", "\""));
        return out;
    }
    private static List<List<String>> csvRows(byte[] csv) {
        return Arrays.stream(new String(csv, java.nio.charset.StandardCharsets.UTF_8).split("\r\n")).skip(1).map(PolicyInsightsPanTest::csvCells).toList();
    }
    private PanObjectInsights.Result sharedAndGroupObjects() {
        var defs = Map.of(SH, List.of(addr(SH, "FW-TANGO-20", "198.51.100.5/32")),
            DGA, List.of(addr(DGA, "FW-TANGO-04", "192.0.2.10/32"), addr(DGA, "FW-TANGO-12", "192.0.2.30/32"), addr(DGA, "FW-TANGO-13", "192.0.2.30/32")));
        return evaluate(new PanObjectInsights.Source(tree(), items(defs), everyGroup(refs(), refs(), refs())), SH, DGA);
    }
    private static final int TYPE = 1, CAVEATS = 11, SCOPE = 15, COLLECTED = 16;

    /** PANINV-14 / 4.3 on the export: a Palo Alto I11 row names its object scope, the age of that scope's evidence and the where-used gaps; an I12 row names scope and age only. */
    @Test void theCsvNamesTheObjectScopeTheEvidenceAgeAndTheWhereUsedGapsOfAPaloAltoObjectRow() {
        var result = sharedAndGroupObjects();
        query.panObjectsReader = snapshot -> result;
        var rows = csvRows(query.insightsCsv(shadowPackage(), "", "", 90, false));
        var gaps = String.join("; ", PanObjectInsights.USAGE_GAPS);
        var i11 = rows.stream().filter(r -> r.get(TYPE).equals("I11")).toList();
        var i12 = rows.stream().filter(r -> r.get(TYPE).equals("I12")).toList();
        assertEquals(Set.of("Shared", "DG-ALPHA"), i11.stream().map(r -> r.get(SCOPE)).collect(java.util.stream.Collectors.toSet()));
        assertEquals(List.of("DG-ALPHA"), i12.stream().map(r -> r.get(SCOPE)).toList());
        for (var row : i11) {
            assertEquals(RUN.toString(), row.get(COLLECTED));
            assertEquals(gaps, row.get(CAVEATS), "the Caveats cell ends with the K7, K6 and K8 gaps; an I11 row has no other caveat");
        }
        assertEquals(RUN.toString(), i12.get(0).get(COLLECTED));
        assertFalse(i12.get(0).get(CAVEATS).contains(gaps), "the gaps belong to the unused-object row only");
        // Every other row of the package keeps both new cells empty.
        for (var row : rows) if (!row.get(TYPE).matches("I1[12]")) { assertEquals("", row.get(SCOPE)); assertEquals("", row.get(COLLECTED)); }
    }

    @Test void aMaskedCsvNamesTheDeviceGroupByItsMaskedNameAndKeepsTheSharedWord() {
        var result = sharedAndGroupObjects();
        query.panObjectsReader = snapshot -> result;
        var raw = csvRows(query.insightsCsv(shadowPackage(), "", "", 90, false));
        var maskedBytes = query.insightsCsv(shadowPackage(), "", "", 90, true);
        var masked = csvRows(maskedBytes);
        assertEquals(raw.size(), masked.size());
        assertFalse(new String(maskedBytes, java.nio.charset.StandardCharsets.UTF_8).contains("DG-ALPHA"), "the planted device group name never reaches the masked file");
        var maskedGroup = names.maskDomainName("DG-ALPHA");
        assertNotEquals("DG-ALPHA", maskedGroup);
        var scopes = masked.stream().filter(r -> r.get(TYPE).matches("I1[12]")).map(r -> r.get(SCOPE)).collect(java.util.stream.Collectors.toSet());
        assertEquals(Set.of("Shared", maskedGroup), scopes);
        for (var row : masked) if (row.get(TYPE).equals("I11")) {
            assertEquals(RUN.toString(), row.get(COLLECTED));
            assertEquals(String.join("; ", PanObjectInsights.USAGE_GAPS), row.get(CAVEATS), "the gaps are closed-vocabulary words and pass the projection");
        }
    }

    @Test void theObjectScopeWordIsSharedTheGroupNameOrUnknownAndEmptyForOtherRows() {
        assertEquals("Shared", PolicyQueryService.objectScopeWord("I11", Map.of("scopeKind", "SHARED", "scopeName", "Shared")));
        assertEquals("DG-ALPHA", PolicyQueryService.objectScopeWord("I12", Map.of("scopeKind", "DEVICE_GROUP", "scopeName", "DG-ALPHA")));
        assertEquals("UNKNOWN", PolicyQueryService.objectScopeWord("I11", Map.of("scopeKind", "DEVICE_GROUP", "scopeName", " ")));
        assertEquals("UNKNOWN", PolicyQueryService.objectScopeWord("I11", Map.of("scopeKind", "SOMETHING_ELSE")));
        assertEquals("", PolicyQueryService.objectScopeWord("I11", Map.of()), "no scope key, no word");
        assertEquals("", PolicyQueryService.objectScopeWord("I10", Map.of("scopeKind", "SHARED")));
        assertEquals(RUN.toString(), PolicyQueryService.evidenceCollectedWord("I11", Map.of("collectedAt", RUN.toString())));
        assertEquals("", PolicyQueryService.evidenceCollectedWord("I11", Map.of("scopeKind", "SHARED")), "an absent age is empty, never a guessed one");
        assertEquals("", PolicyQueryService.evidenceCollectedWord("I9", Map.of("collectedAt", RUN.toString())));
    }
}
