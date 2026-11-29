package com.securityexpert.nexus.ui2.service.policy;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import static com.securityexpert.nexus.ui2.policy.PolicySnapshot.*;
import static com.securityexpert.nexus.ui2.service.policy.PolicyUnionCoverTest.PAN_ID;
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
import org.junit.jupiter.api.Test;
import java.util.*;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * {@link PolicyProposalView} for Palo Alto packages (POLICY_INSIGHTS_DESIGN_2026_11_24.md section 7 Palo Alto row,
 * section 9 phase P2 "Check Point, then Palo Alto"): an accepted move inside one device group and one phase, refusals
 * across pre/local/post and across device groups, application/targeted anchors, an unreadable profile or log signature
 * that is never labelled "no behaviour change", INCOMPLETE and budget stops, the single-flight cache, and the AIView
 * projection with planted device-group, zone, rule, profile and address names. Synthetic data only (FW-TANGO-04 style
 * labels, 192.0.2.0/24 and 198.51.100.0/24). Automated validation only: nothing here is real-environment evidence.
 */
class PolicyProposalViewPanTest {

    private final ObjectMapper mapper = new ObjectMapper();
    private final TopologyNamePseudonymizer names = new TopologyNamePseudonymizer(new byte[32]);
    private final SubnetPreservingIpMasker ips = new SubnetPreservingIpMasker(new byte[32]);

    /** Profile group, log forwarding and target negate all readable and equal: a SAFE step can be EQUIVALENT. */
    private static final Map<String, List<String>> PROF_A = Map.of("profile-setting/group", List.of("PROF-ALPHA"),
            "log-setting", List.of("LOG-FWD-ALPHA"), "target/negate", List.of("no"));

    private JsonNode json(Object body) {
        return mapper.valueToTree(body);
    }

    private JsonNode masked(Object body) {
        return json(PolicyPrivacy.mask(mapper.convertValue(body, Map.class), "", names, ips));
    }

    private List<String> list(JsonNode node) {
        List<String> out = new ArrayList<>();
        node.forEach(item -> out.add(item.asText()));
        return out;
    }

    /** One device group, pre phase: r2 promotes above r1 across a zone-disjoint deny rule. */
    static PolicySnapshot safeMoveSnapshot() {
        return panSnapshot(panSection("DG-TANGO-01", "pre-rulebase",
                panRule("r1", 1, "allow", List.of(ZA, ZB), List.of(ZC), "lo", "any", "svc-p1", PROF_A),
                panRule("x", 2, "deny", List.of(ZC), List.of(ZC), "any", "any", "svc-p1", Map.of()),
                panRule("r2", 3, "allow", List.of(ZA), List.of(ZC), "net", "any", "svc-p1", PROF_A)));
    }

    /** Every order row keeps its own rules: nothing joins or leaves a section (phase, device group). */
    private void assertNoRuleChangesSection(JsonNode body) {
        for (JsonNode row : body.path("order")) {
            assertEquals(new HashSet<>(list(row.path("before"))), new HashSet<>(list(row.path("after"))),
                    "a rule left or joined section " + row.path("sectionId").asText());
        }
    }

    @Test
    void acceptedMoveInsideOneDeviceGroupAndPhaseReportsBeforeAfterOrderAndTheCheckPointLabels() {
        var stored = safeMoveSnapshot();
        var body = json(new PolicyProposalView().response(stored, 90).body());

        assertEquals("PAN", body.path("vendor").asText());
        assertTrue(body.path("supported").asBoolean());
        assertTrue(body.path("complete").asBoolean());
        assertEquals(PolicyReorder.EQUIVALENT, body.path("packageVerdict").asText());
        assertEquals(PolicyProposal.LABEL_NO_CHANGE, body.path("label").asText());
        assertTrue(PolicyProposalView.LABELS.contains(body.path("label").asText()), "same label vocabulary as Check Point");
        assertEquals(1, body.path("accepted").asInt());
        assertEquals(1, body.path("candidatesTotal").asInt());
        assertTrue(body.path("emptyReason").isNull());
        assertEquals(PolicyProposalView.CAVEAT, body.path("caveat").asText());
        assertEquals(List.of(PolicyInsights.INSTALL_STATE_NOT_VERIFIED), list(body.path("insightCaveats")));
        Set<String> refusalKeys = new LinkedHashSet<>();
        body.path("refused").fieldNames().forEachRemaining(refusalKeys::add);
        assertEquals(new LinkedHashSet<>(PolicyProposal.REFUSALS), refusalKeys);

        assertEquals(1, body.path("steps").size());
        var step = body.path("steps").get(0);
        assertEquals("r2", step.path("subject").path("ruleId").asText());
        assertEquals(3, step.path("subject").path("ruleNumber").asInt());
        assertEquals("OBJ-RULE-r2", step.path("subject").path("ruleName").asText());
        assertEquals("r1", step.path("above").path("ruleId").asText());
        assertEquals(1, step.path("above").path("ruleNumber").asInt());
        assertEquals(PolicyReorder.SAFE, step.path("result").asText());
        assertTrue(step.path("accepted").asBoolean());
        assertEquals(PolicyReorder.EQUIVALENT, step.path("equivalence").asText());
        assertEquals(1, step.path("crossedRules").asInt(), "the zone-disjoint deny rule is crossed");
        assertTrue(step.path("reason").isNull());

        assertEquals(1, body.path("order").size());
        var order = body.path("order").get(0);
        assertEquals(ref(PAN_ID, "DG-TANGO-01", "pre-rulebase"), order.path("sectionId").asText());
        assertEquals(3, order.path("totalRules").asInt());
        assertEquals(List.of("r1", "x", "r2"), list(order.path("before")));
        assertEquals(List.of("r2", "r1", "x"), list(order.path("after")));
        assertNoRuleChangesSection(body);
    }

    @Test
    void noStepCrossesFromPreToPostOrBetweenDeviceGroups() {
        // Shared pre / DG pre / DG post (the engine test's package): dCross overlaps Shared pre s1 and is refused.
        var stored = panSnapshot(
                panSection("Shared", "pre-rulebase",
                        panRule("s1", 1, "allow", List.of(ZA), List.of(ZB), "lo", "any", "svc-p1", Map.of())),
                panSection("DG-TANGO-01", "pre-rulebase",
                        panRule("dCross", 1, "allow", List.of(ZA), List.of(ZB), "net", "any", "svc-p1", Map.of()),
                        panRule("dBroad", 2, "allow", List.of(ZC), List.of(ZB), "lo", "any", "svc-p1", Map.of("profile-setting/group", List.of("PROF-ALPHA"))),
                        panRule("dSpec", 3, "allow", List.of(ZC), List.of(ZB), "net", "any", "svc-p1", Map.of("profile-setting/group", List.of("PROF-BRAVO")))),
                panSection("DG-TANGO-01", "post-rulebase",
                        panRule("pBroad", 1, "allow", List.of(ZC), List.of(ZB), "lo", "other", "svc-p2", Map.of()),
                        panRule("pAnchor", 2, "allow", List.of(ZC), List.of(ZB), "h0", "other", PolicyUnionCoverTest.panAppDefaultRef(), Map.of()),
                        panRule("pBlocked", 3, "allow", List.of(ZC), List.of(ZB), "net", "other", "svc-p2", Map.of()),
                        panRule("pSafeBroad", 4, "allow", List.of(ZB), List.of(ZC), "lo", "other", "svc-p2", Map.of("profile-setting/group", List.of("PROF-ALPHA"))),
                        panRule("pSafeSpec", 5, "allow", List.of(ZB), List.of(ZC), "net", "other", "svc-p2", Map.of("profile-setting/group", List.of("PROF-ALPHA")))));
        var body = json(new PolicyProposalView().response(stored, 90).body());

        assertEquals(List.of(PolicyReorder.CROSSES_SECTION, PolicyReorder.SAFE_INSPECTION_CHANGES,
                PolicyReorder.ANCHOR_BLOCKED, PolicyReorder.SAFE),
                body.path("steps").findValuesAsText("result"));
        var cross = body.path("steps").get(0);
        assertEquals("dCross", cross.path("subject").path("ruleId").asText());
        assertEquals("s1", cross.path("above").path("ruleId").asText(), "the would-be anchor is in Shared pre");
        assertFalse(cross.path("accepted").asBoolean());
        assertTrue(cross.path("equivalence").isNull());
        assertEquals(0, cross.path("crossedRules").asInt());
        assertEquals(1, body.path("refused").path(PolicyReorder.CROSSES_SECTION).asInt());
        assertEquals(1, body.path("refused").path(PolicyReorder.ANCHOR_BLOCKED).asInt());
        assertEquals(2, body.path("accepted").asInt());
        assertEquals(PolicyReorder.CHANGES, body.path("packageVerdict").asText());
        assertEquals(PolicyProposal.LABEL_INSPECTION_CHANGES, body.path("label").asText());
        assertNoRuleChangesSection(body);
        // Shared pre is never in order; the moved rules stay in their own device group and phase.
        Map<String, List<String>> after = new LinkedHashMap<>();
        body.path("order").forEach(row -> after.put(row.path("sectionId").asText(), list(row.path("after"))));
        assertFalse(after.containsKey(ref(PAN_ID, "Shared", "pre-rulebase")));
        assertEquals(List.of("dCross", "dSpec", "dBroad"), after.get(ref(PAN_ID, "DG-TANGO-01", "pre-rulebase")));
        assertEquals(List.of("pBroad", "pAnchor", "pBlocked", "pSafeSpec", "pSafeBroad"),
                after.get(ref(PAN_ID, "DG-TANGO-01", "post-rulebase")));

        // Each boundary alone: Shared/DG pre, pre/local, local/post, DG/Shared post. The step is a refusal, never a move.
        List<PolicySnapshot> boundaries = List.of(
                panSnapshot(
                        panSection("Shared", "pre-rulebase", panRule("r1", 1, "allow", List.of(ZA), List.of(ZB), "lo", "any", "svc-p1", Map.of())),
                        panSection("DG-TANGO-01", "pre-rulebase", panRule("r2", 1, "allow", List.of(ZA), List.of(ZB), "net", "any", "svc-p1", Map.of()))),
                panSnapshot(
                        panSection("DG-TANGO-01", "pre-rulebase", panRule("r1", 1, "allow", List.of(ZA), List.of(ZB), "lo", "any", "svc-p1", Map.of())),
                        panSection("DG-TANGO-01", "rulebase", panRule("r2", 1, "allow", List.of(ZA), List.of(ZB), "net", "any", "svc-p1", Map.of()))),
                panSnapshot(
                        panSection("DG-TANGO-01", "rulebase", panRule("r1", 1, "allow", List.of(ZA), List.of(ZB), "lo", "any", "svc-p1", Map.of())),
                        panSection("DG-TANGO-01", "post-rulebase", panRule("r2", 1, "allow", List.of(ZA), List.of(ZB), "net", "any", "svc-p1", Map.of()))),
                panSnapshot(
                        panSection("DG-TANGO-01", "post-rulebase", panRule("r1", 1, "allow", List.of(ZA), List.of(ZB), "lo", "any", "svc-p1", Map.of())),
                        panSection("Shared", "post-rulebase", panRule("r2", 1, "allow", List.of(ZA), List.of(ZB), "net", "any", "svc-p1", Map.of()))));
        for (PolicySnapshot boundary : boundaries) {
            var b = json(new PolicyProposalView().response(boundary, 90).body());
            assertEquals(1, b.path("steps").size(), boundary.sections().toString());
            var step = b.path("steps").get(0);
            assertEquals("r2", step.path("subject").path("ruleId").asText());
            assertEquals(PolicyReorder.CROSSES_SECTION, step.path("result").asText());
            assertFalse(step.path("accepted").asBoolean());
            assertEquals(0, b.path("accepted").asInt());
            assertEquals(PolicyProposal.NO_MOVES, b.path("packageVerdict").asText());
            assertTrue(b.path("label").isNull());
            assertEquals(0, b.path("order").size(), "no section changed");
        }
    }

    @Test
    void applicationAndTargetedRulesAreAnchorsAndAnUnreadableSignatureIsNeverLabelledNoBehaviourChange() {
        List<Rule> anchors = List.of(
                // Application-default service and a content application: application rules (symbolic proof stops).
                panRule("x", 2, "allow", List.of(ZC), List.of(ZC), "other", "other", PolicyUnionCoverTest.panAppDefaultRef(), Map.of()),
                panRuleCells("x", 2, true, "allow", "start=no, end=yes", List.of(ZC), List.of(ZC),
                        List.of("other"), List.of("other"), List.of("svc-p1"), List.of(PolicyUnionCoverTest.panContentAppRef()), Map.of()),
                // Targeted rules: a target selector, or a negated target.
                panRule("x", 2, "allow", List.of(ZC), List.of(ZC), "other", "other", "svc-p1", Map.of("target-selectors", List.of("SERIAL-ALPHA-01"))),
                panRule("x", 2, "allow", List.of(ZC), List.of(ZC), "other", "other", "svc-p1", Map.of("target/negate", List.of("yes"))));
        for (Rule anchor : anchors) {
            var stored = panSnapshot(panSection("DG-TANGO-01", "pre-rulebase",
                    panRule("r1", 1, "allow", List.of(ZA), List.of(ZB), "lo", "any", "svc-p1", Map.of()),
                    anchor,
                    panRule("r2", 3, "allow", List.of(ZA), List.of(ZB), "net", "any", "svc-p1", Map.of())));
            var body = json(new PolicyProposalView().response(stored, 90).body());
            assertEquals(1, body.path("steps").size(), anchor.toString());
            var step = body.path("steps").get(0);
            assertEquals("r2", step.path("subject").path("ruleId").asText());
            assertEquals(PolicyReorder.ANCHOR_BLOCKED, step.path("result").asText(), anchor.toString());
            assertFalse(step.path("accepted").asBoolean());
            assertEquals(PolicyProposal.NO_MOVES, body.path("packageVerdict").asText());
            assertTrue(body.path("label").isNull());
            assertEquals(0, body.path("order").size(), "the anchor stays where it is: no order changed");
        }

        // An application rule as the subject is never moved (it is no I4 candidate of symbolic proof).
        var appSubject = panSnapshot(panSection("DG-TANGO-01", "pre-rulebase",
                panRule("r1", 1, "allow", List.of(ZA), List.of(ZB), "lo", "any", "svc-p1", Map.of()),
                panRuleCells("r2", 2, true, "allow", "start=no, end=yes", List.of(ZA), List.of(ZB),
                        List.of("net"), List.of("any"), List.of("svc-p1"), List.of(PolicyUnionCoverTest.panContentAppRef()), Map.of())));
        var appBody = json(new PolicyProposalView().response(appSubject, 90).body());
        assertEquals(0, appBody.path("accepted").asInt());
        assertEquals(0, appBody.path("order").size());
        for (JsonNode step : appBody.path("steps")) assertFalse(step.path("accepted").asBoolean());

        // Unreadable log (start=UNKNOWN) or profiles absent on both rules: the step may be verdict-safe, but its effect
        // signature is not proven equal, so it is SAFE_INSPECTION_CHANGES and never "no behaviour change".
        List<PolicySnapshot> unreadable = List.of(
                panSnapshot(panSection("DG-TANGO-01", "pre-rulebase",
                        panRule("r1", 1, "allow", List.of(ZA), List.of(ZC), "lo", "any", "svc-p1", PROF_A),
                        PolicyReorderTest.withLog(panRule("r2", 2, "allow", List.of(ZA), List.of(ZC), "net", "any", "svc-p1", PROF_A), "start=UNKNOWN, end=yes"))),
                panSnapshot(panSection("DG-TANGO-01", "pre-rulebase",
                        panRule("r1", 1, "allow", List.of(ZA), List.of(ZC), "lo", "any", "svc-p1", Map.of()),
                        panRule("r2", 2, "allow", List.of(ZA), List.of(ZC), "net", "any", "svc-p1", Map.of()))));
        for (PolicySnapshot stored : unreadable) {
            var body = json(new PolicyProposalView().response(stored, 90).body());
            var step = body.path("steps").get(0);
            assertEquals(PolicyReorder.SAFE_INSPECTION_CHANGES, step.path("result").asText());
            assertEquals(PolicyReorder.CHANGES, step.path("equivalence").asText());
            assertTrue(step.path("inspectionChanges").asBoolean());
            assertEquals(PolicyReorder.CHANGES, body.path("packageVerdict").asText());
            assertEquals(PolicyProposal.LABEL_INSPECTION_CHANGES, body.path("label").asText());
            assertNotEquals(PolicyProposal.LABEL_NO_CHANGE, body.path("label").asText());
        }
    }

    @Test
    void collectionFailuresAnswerIncompleteAndABudgetStopIsNotProvenWithNoLabel() {
        var complete = safeMoveSnapshot();
        var incomplete = new PolicySnapshot(complete.metadata(), complete.sections(), complete.objects(),
                List.of(new CollectionFailure("dg-tango-01", "COLLECTION_FAILED")));
        var body = json(new PolicyProposalView().response(incomplete, 90).body());
        assertTrue(body.path("supported").asBoolean());
        assertFalse(body.path("complete").asBoolean());
        assertEquals(PolicyProposal.INCOMPLETE, body.path("emptyReason").asText());
        assertEquals(PolicyProposalMerges.INCOMPLETE, body.path("mergesEmptyReason").asText());
        assertEquals(PolicyProposal.NO_MOVES, body.path("packageVerdict").asText());
        assertTrue(body.path("label").isNull());
        assertEquals(0, body.path("candidatesTotal").asInt());
        assertEquals(0, body.path("steps").size());
        assertEquals(0, body.path("order").size());

        var stopped = json(PolicyProposalView.compute(complete, PolicyProposalView.MAX_SUBJECTS,
                PolicyProposalView.MAX_ORDER_RULES, 0, 0).fields());
        assertTrue(stopped.path("budgetStopped").asBoolean());
        assertEquals(PolicyReorder.NOT_PROVEN, stopped.path("packageVerdict").asText());
        assertTrue(stopped.path("label").isNull());
        assertEquals(0, stopped.path("accepted").asInt());
        assertEquals(1, stopped.path("refused").path(PolicyReorder.NOT_PROVEN).asInt());
        var step = stopped.path("steps").get(0);
        assertFalse(step.path("accepted").asBoolean());
        assertEquals(PolicyReorder.NOT_PROVEN, step.path("result").asText());
        assertEquals(PolicyProposal.BUDGET, step.path("reason").asText());
        assertEquals(PolicyReorder.NOT_PROVEN, step.path("equivalence").asText());
        assertEquals(0, stopped.path("order").size());
        // The budget reason is a closed word that survives the AIView projection.
        assertEquals(PolicyProposal.BUDGET, masked(stopped).path("steps").get(0).path("reason").asText());
    }

    @Test
    void singleFlightCacheServesAPaloAltoSnapshotAndUnsupportedVendorsLeaveItEmpty() {
        var view = new PolicyProposalView();
        var calls = new AtomicInteger();
        view.setComputer(snapshot -> {
            calls.incrementAndGet();
            return PolicyProposalView.compute(snapshot);
        });
        var stored = safeMoveSnapshot();
        var first = view.response(stored, 90).body();
        var second = view.response(stored, 30).body();
        assertEquals(1, calls.get(), "the same Palo Alto snapshot instance is computed once");
        assertEquals(1, view.cacheSize());
        assertSame(first.get("steps"), second.get("steps"));
        assertEquals(30, second.get("days"));

        var refusing = new PolicyProposalView();
        refusing.setComputer(snapshot -> { throw new AssertionError("unsupported vendor started a proposal"); });
        for (String vendor : List.of("ASA", "FGT")) {
            var body = json(refusing.response(PolicyUnionCoverTest.unsupportedVendorSnapshot(vendor), 90).body());
            assertEquals(vendor, body.path("vendor").asText());
            assertFalse(body.path("supported").asBoolean());
            assertFalse(body.has("steps"));
            assertFalse(body.has("order"));
            assertFalse(body.has("merges"));
        }
        assertEquals(0, refusing.cacheSize(), "an unsupported vendor never populates the proposal cache");
        assertFalse(PolicyProposalView.supported(PolicyUnionCoverTest.unsupportedVendorSnapshot("ASA")));
        assertTrue(PolicyProposalView.supported(stored));
    }

    @Test
    void aiviewProjectionMasksPaloAltoDeviceGroupZoneRuleAndAddressNames() {
        String plantedDeviceGroup = "dg-x7q3-cardholder";
        String plantedParentGroup = "dg-x7q3-emea";
        String plantedZoneTrust = "zone-x7q3-trust";
        String plantedZoneDmz = "zone-x7q3-dmz";
        String plantedZoneOut = "zone-x7q3-untrust";
        String plantedBroad = "allow-x7q3-branches";
        String plantedSpecific = "allow-x7q3-payments";
        String plantedDeny = "deny-x7q3-lateral";
        String plantedAddrLo = "addr-x7q3-pos-lane";
        String plantedAddrNet = "addr-x7q3-pos-net";
        String plantedProfile = "prof-x7q3-strict";
        String plantedLog = "logfwd-x7q3-siem";
        String plantedPanorama = "pano-x7q3-01";
        String plantedPolicy = "pol-x7q3-prod";
        String plantedComment = "approved by adm.ops for 192.0.2.77";

        Map<String, PolicyObject> objects = new LinkedHashMap<>(PolicyUnionCoverTest.PAN_OBJECTS);
        objects.put("a-lo", new PolicyObject("a-lo", plantedAddrLo, "address", List.of(), List.of("ip-netmask: 192.0.2.64/29"), "RESOLVED"));
        objects.put("a-net", new PolicyObject("a-net", plantedAddrNet, "address", List.of(), List.of("ip-netmask: 192.0.2.64/28"), "RESOLVED"));
        Map<String, List<String>> prof = Map.of("profile-setting/group", List.of(plantedProfile),
                "log-setting", List.of(plantedLog), "target/negate", List.of("no"));
        // Production-shaped references: section and rule ids are the mapper's hashed refs, never a name.
        String preId = ref(PAN_ID, plantedDeviceGroup, "pre-rulebase");
        String postId = ref(PAN_ID, plantedParentGroup, "post-rulebase");
        Rule broad = named(panRule(ref(preId, "uuid-1"), 1, "allow", List.of(plantedZoneTrust, plantedZoneDmz), List.of(plantedZoneOut), "a-lo", "any", "svc-p1", prof), plantedBroad, plantedComment);
        Rule deny = named(panRule(ref(preId, "uuid-2"), 2, "deny", List.of(plantedZoneOut), List.of(plantedZoneOut), "any", "any", "svc-p1", Map.of()), plantedDeny, plantedComment);
        Rule specific = named(panRule(ref(preId, "uuid-3"), 3, "allow", List.of(plantedZoneTrust), List.of(plantedZoneOut), "a-net", "any", "svc-p1", prof), plantedSpecific, plantedComment);
        Rule post = named(panRule(ref(postId, "uuid-4"), 1, "allow", List.of(plantedZoneTrust), List.of(plantedZoneOut), "a-net", "other", "svc-p2", prof), plantedBroad + "-post", plantedComment);
        var meta = new Metadata(PAN_ID, "mgr-pan", plantedPanorama, "PAN", "dg-1", plantedDeviceGroup, plantedPolicy,
                "2026-11-29T09:00:00Z", null, List.of());
        var stored = new PolicySnapshot(meta, List.of(
                new Section(preId, "Pre rules", plantedDeviceGroup, null, List.of(broad, deny, specific)),
                new Section(postId, "Post rules", plantedParentGroup, null, List.of(post))), objects);

        var raw = json(new PolicyProposalView().response(stored, 90).body());
        assertTrue(raw.path("supported").asBoolean());
        assertEquals(1, raw.path("accepted").asInt(), "the planted package yields one accepted move");
        var projected = masked(new PolicyProposalView().response(stored, 90).body());
        String text = projected.toString();
        for (String planted : List.of(plantedDeviceGroup, plantedParentGroup, plantedZoneTrust, plantedZoneDmz, plantedZoneOut,
                plantedBroad, plantedSpecific, plantedDeny, plantedAddrLo, plantedAddrNet, plantedProfile, plantedLog,
                plantedPanorama, plantedPolicy, "x7q3", "adm.ops", "192.0.2.77", "192.0.2.64")) {
            assertFalse(text.contains(planted), "planted value leaked: " + planted);
        }
        var step = projected.path("steps").get(0);
        assertEquals(names.maskPolicyName("rule", plantedSpecific), step.path("subject").path("ruleName").asText());
        assertEquals(names.maskPolicyName("rule", plantedBroad), step.path("above").path("ruleName").asText());
        assertEquals(PolicyReorder.SAFE, step.path("result").asText());
        assertEquals("PAN", projected.path("vendor").asText());
        assertEquals(PolicyProposal.LABEL_NO_CHANGE, projected.path("label").asText());
        assertEquals(PolicyReorder.EQUIVALENT, projected.path("packageVerdict").asText());
        assertEquals(PolicyProposalView.CAVEAT, projected.path("caveat").asText());
        assertEquals(PolicyInsights.INSTALL_STATE_NOT_VERIFIED, projected.path("insightCaveats").get(0).asText());
        assertEquals(preId, projected.path("order").get(0).path("sectionId").asText());
        assertEquals(List.of(specific.id(), broad.id(), deny.id()), list(projected.path("order").get(0).path("after")));

        // A tampered body that plants names under every key the proposal carries: nothing survives the projection.
        Map<String, Object> tampered = new LinkedHashMap<>();
        tampered.put("order", List.of(Map.of("sectionId", preId, "sectionName", plantedDeviceGroup, "source", plantedParentGroup,
                "zones", List.of(plantedZoneTrust), "before", List.of(broad.id()), "after", List.of(broad.id()), "more", plantedZoneDmz)));
        tampered.put("steps", List.of(Map.of(
                "subject", Map.of("ruleId", specific.id(), "ruleName", plantedSpecific, "ruleNumber", 3),
                "above", Map.of("ruleId", broad.id(), "ruleName", plantedBroad, "ruleNumber", 1),
                "result", plantedZoneTrust, "reason", plantedDeviceGroup, "accepted", false,
                "equivalence", plantedZoneDmz, "crossedRules", 0, "inspectionChanges", false)));
        tampered.put("merges", List.of(Map.of(
                "surviving", Map.of("ruleId", broad.id(), "ruleName", plantedBroad, "ruleNumber", 1, "from", plantedZoneTrust),
                "merged", Map.of("ruleId", specific.id(), "ruleName", plantedSpecific, "ruleNumber", 3),
                "differingCell", plantedZoneOut, "result", plantedDeviceGroup, "reason", plantedParentGroup,
                "accepted", true, "equivalence", plantedZoneDmz, "deviceGroup", plantedDeviceGroup)));
        tampered.put("refused", Map.of(plantedDeviceGroup, 1, PolicyReorder.CROSSES_SECTION, 2));
        tampered.put("emptyReason", plantedZoneOut);
        var safe = masked(tampered);
        String safeText = safe.toString();
        for (String planted : List.of(plantedDeviceGroup, plantedParentGroup, plantedZoneTrust, plantedZoneDmz, plantedZoneOut,
                plantedBroad, plantedSpecific, "x7q3")) {
            assertFalse(safeText.contains(planted), "tampered value leaked: " + planted);
        }
        var order = safe.path("order").get(0);
        assertFalse(order.has("sectionName"));
        assertFalse(order.has("source"));
        assertFalse(order.has("zones"));
        assertTrue(order.path("more").isNull());
        assertEquals("UNKNOWN", safe.path("steps").get(0).path("result").asText());
        assertEquals("UNKNOWN", safe.path("steps").get(0).path("reason").asText());
        assertEquals(PolicyReorder.NOT_PROVEN, safe.path("steps").get(0).path("equivalence").asText());
        var merge = safe.path("merges").get(0);
        assertFalse(merge.has("deviceGroup"));
        assertFalse(merge.path("surviving").has("from"));
        assertEquals("UNKNOWN", merge.path("differingCell").asText());
        assertEquals("UNKNOWN", merge.path("result").asText());
        assertEquals(2, safe.path("refused").path(PolicyReorder.CROSSES_SECTION).asInt());
        assertFalse(safe.path("refused").has(plantedDeviceGroup));
        assertEquals("UNKNOWN", safe.path("emptyReason").asText());
    }

    private static Rule named(Rule rule, String name, String comment) {
        return new Rule(rule.id(), rule.uuid(), rule.number(), name, rule.enabled(), rule.source(), rule.destination(),
                rule.service(), rule.application(), rule.action(), rule.log(), comment, rule.extras());
    }
}
