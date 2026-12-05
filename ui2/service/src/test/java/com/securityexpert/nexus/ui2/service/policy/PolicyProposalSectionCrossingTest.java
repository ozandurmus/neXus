package com.securityexpert.nexus.ui2.service.policy;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import static com.securityexpert.nexus.ui2.policy.PolicySnapshot.*;
import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneCheckPointScopeTest.*;
import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneTest.NOW;
import static org.junit.jupiter.api.Assertions.*;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import org.junit.jupiter.api.Test;
import java.util.*;
import static org.mockito.Mockito.*;

/**
 * The operator's explicit choice to cross a Check Point section (decision record Q9, design section 7): off by default and
 * then exactly as before; on, a move whose broad rule sits in another section of the same layer is proven by the same
 * equivalence proof as a same-section move and carries the sections it leaves and enters; a layer, a Palo Alto phase or
 * device group and another vendor are never crossed whatever the flag says. Documentation addresses and synthetic section
 * titles (SEC-ALPHA ...) only.
 */
class PolicyProposalSectionCrossingTest {
    private final ObjectMapper mapper = new ObjectMapper();
    private final TopologyNamePseudonymizer names = new TopologyNamePseudonymizer(new byte[32]);
    private final SubnetPreservingIpMasker ips = new SubnetPreservingIpMasker(new byte[32]);

    static Section sec(String id, String title, Rule... rules) { return new Section(id, title, "CP access layer", null, List.of(rules)); }
    static PolicyReorder.Result reorder(PolicySnapshot snapshot, boolean across) {
        var hygiene = PolicyHygiene.analyze(snapshot, 90, NOW, 250000);
        return PolicyReorder.analyze(snapshot, PolicyPartialShadow.analyze(snapshot, hygiene, PolicyUnionCover.analyze(snapshot, hygiene)), across);
    }
    /** Everything of a step but the sections it crosses: what "the same proof" compares. */
    static List<String> proofOf(PolicyProposal.Result result) {
        return result.steps().stream().map(s -> s.subject() + ">" + s.above() + ":" + s.result() + ":" + s.accepted() + ":" + s.equivalence()
            + ":" + s.crossedRules() + ":" + s.inspectionChanges()).toList();
    }
    /** The two-section split of A (one big section) and the same rules in one section. */
    static PolicySnapshot twoSections() {
        return PolicyProposalTest.snapshot(sec("s1", "SEC-ALPHA", cp("r1", 1, "Accept", "lo", "any")),
            sec("s2", "SEC-BRAVO", cp("r2", 2, "Accept", "net", "any"), cp("r3", 3, "Drop", "other", "any")));
    }

    @Test void byDefaultTheMoveAcrossASectionIsRefusedExactlyAsBefore() {
        var stored = twoSections();
        var plain = PolicyProposal.allOfferedMoves(stored);
        var explicitOff = PolicyProposal.allOfferedMoves(stored, PolicyProposal.TOTAL_WORK, PolicyProposal.RULE_WORK, false);
        assertEquals(List.of(PolicyReorder.CROSSES_SECTION), PolicyProposalTest.results(plain));
        assertEquals(plain.steps(), explicitOff.steps());
        assertEquals(plain.refused(), explicitOff.refused());
        assertSame(stored, plain.snapshot());
        assertFalse(plain.steps().get(0).crossesSection());
        var engine = reorder(stored, false);
        assertEquals(1, engine.crossesSection());
        assertEquals(engine.moves(), reorder(stored, false).moves());
        assertNull(engine.moves().get("r2").fromSection());
    }

    @Test void onACheckPointSectionCrossIsOfferedWithItsSectionsAndKeepsTheLayerProven() {
        var stored = twoSections();
        var engine = reorder(stored, true);
        var move = engine.moves().get("r2");
        assertEquals(PolicyReorder.SAFE, move.result());
        assertTrue(move.crossesSection());
        assertEquals("s2", move.fromSection());
        assertEquals("s1", move.intoSection());
        assertEquals(0, engine.crossesSection());
        var result = PolicyProposal.allOfferedMoves(stored, PolicyProposal.TOTAL_WORK, PolicyProposal.RULE_WORK, true);
        assertEquals(List.of(PolicyReorder.SAFE), PolicyProposalTest.results(result));
        var step = result.steps().get(0);
        assertTrue(step.accepted()); assertTrue(step.crossesSection());
        assertEquals("s2", step.fromSection()); assertEquals("s1", step.intoSection());
        assertEquals(PolicyReorder.EQUIVALENT, result.packageVerdict());
        assertEquals(PolicyProposal.LABEL_NO_CHANGE, result.label());
        var after = result.snapshot();
        assertEquals(List.of("r2", "r1"), after.sections().get(0).rules().stream().map(Rule::id).toList());
        assertEquals(List.of("r3"), after.sections().get(1).rules().stream().map(Rule::id).toList());
        assertEquals(List.of(1, 2, 3), PolicyProposalTest.numbers(after), "slot numbers by position");
        var scope = new PolicyNormalization.EvaluationScope<List<Object>>(after.metadata(), ArrayList::new);
        for (var section : after.sections()) scope.advance(section);
        assertFalse(scope.unproven, "the layer is still one proven evaluation order");
        // The stored snapshot is untouched.
        assertEquals(List.of("r2", "r3"), stored.sections().get(1).rules().stream().map(Rule::id).toList());
        assertEquals(List.of(1, 2, 3), PolicyProposalTest.numbers(stored));
    }

    @Test void theCrossingMoveIsProvenByTheSameProofAsTheSameSectionMove() {
        // Stacking fixtures: refusal for a different verdict effect in between, and a release by an earlier move.
        for (var pair : List.of(
                List.of(PolicyProposalTest.stackedRefusal(), PolicyProposalTest.snapshot(
                    sec("s1", "SEC-ALPHA", cp("bA", 1, "Accept", "lo-a", "fw-tango-04"), cp("x", 2, "Drop", "hi-b", "targets")),
                    sec("s2", "SEC-BRAVO", cp("bB", 3, "Accept", "hi-b", "fw-tango-04"), cp("sA", 4, "Accept", "lo", "fw-tango-04")),
                    sec("s3", "SEC-CHARLIE", PolicyProposalTest.multi(cp("sB", 5, "Accept", "lo-b", "fw-tango-04"), "lo-b", "hi")))),
                List.of(PolicyProposalTest.stackedRelease(), PolicyProposalTest.snapshot(
                    sec("s1", "SEC-ALPHA", cp("bX", 1, "Drop", "hi-b", "targets"), cp("bb", 2, "Accept", "lo", "fw-tango-04")),
                    sec("s2", "SEC-BRAVO", cp("x", 3, "Drop", "hi", "targets")),
                    sec("s3", "SEC-CHARLIE", cp("sB", 4, "Accept", "net", "fw-tango-04")))))) {
            var one = pair.get(0); var split = pair.get(1);
            var aloneOne = reorder(one, false); var aloneSplit = reorder(split, true);
            assertEquals(aloneOne.moves().keySet(), aloneSplit.moves().keySet());
            for (var id : aloneOne.moves().keySet()) {
                var a = aloneOne.moves().get(id); var b = aloneSplit.moves().get(id);
                assertEquals(a.result(), b.result(), id);
                assertEquals(a.equivalence(), b.equivalence(), id);
                assertEquals(a.crossed().size(), b.crossed().size(), id);
                assertEquals(a.above().rule().id(), b.above().rule().id(), id);
                assertEquals(a.changedRules(), b.changedRules(), id);
            }
            var stackedOne = PolicyProposal.allOfferedMoves(one);
            var stackedSplit = PolicyProposal.allOfferedMoves(split, PolicyProposal.TOTAL_WORK, PolicyProposal.RULE_WORK, true);
            assertEquals(proofOf(stackedOne), proofOf(stackedSplit));
            assertEquals(stackedOne.packageVerdict(), stackedSplit.packageVerdict());
            assertEquals(stackedOne.label(), stackedSplit.label());
            assertEquals(PolicyProposalTest.order(stackedOne.snapshot()), PolicyProposalTest.order(stackedSplit.snapshot()));
            assertEquals(PolicyProposalTest.numbers(stackedOne.snapshot()), PolicyProposalTest.numbers(stackedSplit.snapshot()));
            // The scope-local passes equal the whole-snapshot reference for this input as well.
            var reference = PolicyProposal.propose(split, null, PolicyProposal.TOTAL_WORK, PolicyProposal.RULE_WORK, false, new PolicyProposal.Stats(), true);
            assertEquals(reference.steps(), stackedSplit.steps());
            assertEquals(PolicyProposalTest.order(reference.snapshot()), PolicyProposalTest.order(stackedSplit.snapshot()));
        }
    }

    @Test void anAnchorOrAnUnreadRuleInsideTheStretchStillBlocksACrossingMove() {
        var anchored = PolicyProposalTest.snapshot(sec("s1", "SEC-ALPHA", cp("r1", 1, "Accept", "lo", "any")),
            sec("s2", "SEC-BRAVO", PolicyUnionCoverTest.timed(cp("x", 2, "Accept", "other", "any"))),
            sec("s3", "SEC-CHARLIE", cp("r2", 3, "Accept", "net", "any")));
        assertEquals(PolicyReorder.ANCHOR_BLOCKED, reorder(anchored, true).moves().get("r2").result());
        assertEquals(List.of(PolicyReorder.ANCHOR_BLOCKED), PolicyProposalTest.results(PolicyProposal.allOfferedMoves(anchored, PolicyProposal.TOTAL_WORK, PolicyProposal.RULE_WORK, true)));
        assertEquals(PolicyReorder.ANCHOR_BLOCKED, reorder(anchored, false).moves().get("r2").result(), "an anchor is read before the section, as before");
        var stored = twoSections();
        var windowed = PolicyProposal.allOfferedMoves(stored, PolicyProposal.TOTAL_WORK, 0, true);
        assertTrue(windowed.budgetStopped());
        assertEquals(0, windowed.accepted());
        assertEquals(PolicyReorder.NOT_PROVEN, PolicyProposalTest.results(windowed).get(0));
    }

    @Test void aLayerIsNeverCrossed() {
        // An inline layer entered from the first section sits between B and r: the Apply Layer rule is an anchor.
        var inline = PolicyProposalTest.snapshot(
            sec("s1", "SEC-ALPHA", cp("r1", 1, "Accept", "lo", "any"), applyLayer("al", 2, "other", "LAYER-INLINE")),
            new Section("s2", "SEC-INLINE", "CP access layer", "al", List.of(inLayer(cp("i1", 1, "Accept", "lo", "any"), "LAYER-INLINE"))),
            sec("s3", "SEC-CHARLIE", cp("r2", 3, "Accept", "net", "any")));
        var inlineResult = PolicyProposal.allOfferedMoves(inline, PolicyProposal.TOTAL_WORK, PolicyProposal.RULE_WORK, true);
        for (var step : inlineResult.steps()) assertFalse(step.accepted() && step.crossesSection(), step.toString());
        // Two ordered layers are two evaluation scopes: no candidate pair at all, whatever the flag says.
        var layers = PolicyProposalTest.snapshot(sec("s1", "SEC-ALPHA", cp("r1", 1, "Accept", "lo", "any")),
            sec("s2", "SEC-BRAVO", inLayer(cp("r2", 2, "Accept", "net", "any"), "LAYER-BRAVO")));
        for (boolean across : List.of(false, true)) {
            var result = PolicyProposal.allOfferedMoves(layers, PolicyProposal.TOTAL_WORK, PolicyProposal.RULE_WORK, across);
            assertTrue(result.steps().stream().noneMatch(PolicyProposal.Step::accepted), "across=" + across);
            assertEquals(0, result.accepted());
        }
    }

    @Test void aPaloAltoPhaseOrDeviceGroupAndAnotherVendorAreNeverCrossedWhateverTheFlagSays() {
        String za = PolicyUnionCoverTest.ZA, zb = PolicyUnionCoverTest.ZB;
        var stored = PolicyUnionCoverTest.panSnapshot(
            PolicyUnionCoverTest.panSection("Shared", "pre-rulebase",
                PolicyUnionCoverTest.panRule("s1", 1, "allow", List.of(za), List.of(zb), "lo", "any", "svc-p1", Map.of())),
            PolicyUnionCoverTest.panSection("DG-TANGO-01", "pre-rulebase",
                PolicyUnionCoverTest.panRule("dCross", 1, "allow", List.of(za), List.of(zb), "net", "any", "svc-p1", Map.of())),
            PolicyUnionCoverTest.panSection("DG-TANGO-01", "post-rulebase",
                PolicyUnionCoverTest.panRule("pBroad", 1, "allow", List.of(za), List.of(zb), "lo", "other", "svc-p2", Map.of()),
                PolicyUnionCoverTest.panRule("pSpec", 2, "allow", List.of(za), List.of(zb), "net", "other", "svc-p2", Map.of())));
        var off = PolicyProposal.allOfferedMoves(stored);
        var on = PolicyProposal.allOfferedMoves(stored, PolicyProposal.TOTAL_WORK, PolicyProposal.RULE_WORK, true);
        assertEquals(off.steps(), on.steps());
        var words = PolicyProposalTest.results(on);
        assertEquals(PolicyReorder.CROSSES_SECTION, words.get(0), "the pre/post and device-group crossings stay refused");
        assertTrue(PolicyReorder.OFFERED.contains(words.get(1)), "a same-section move is offered as before");
        assertTrue(on.steps().stream().noneMatch(PolicyProposal.Step::crossesSection));
        assertEquals(1, on.refused().get(PolicyReorder.CROSSES_SECTION));
        assertEquals(PolicyReorderPanCheck.moves(stored, false), PolicyReorderPanCheck.moves(stored, true));
        for (String vendor : List.of("ASA", "FGT")) {
            var unsup = PolicyUnionCoverTest.unsupportedVendorSnapshot(vendor);
            var result = PolicyProposal.propose(unsup, List.of("r2"), PolicyProposal.TOTAL_WORK, PolicyProposal.RULE_WORK, true);
            assertEquals(PolicyProposal.UNSUPPORTED_VENDOR, result.emptyReason(), vendor);
            assertTrue(result.steps().isEmpty());
            assertEquals(0, reorder(unsup, true).evaluated(), vendor);
        }
    }

    /** What the engine says about a Palo Alto snapshot in each mode. */
    static final class PolicyReorderPanCheck {
        static Map<String, String> moves(PolicySnapshot snapshot, boolean across) {
            Map<String, String> out = new TreeMap<>();
            reorder(snapshot, across).moves().forEach((id, m) -> out.put(id, m.result() + ":" + m.fromSection()));
            return out;
        }
    }

    @Test void theViewEchoesTheModeLabelsTheCrossingStepAndKeepsTheDefaultRowsAsBefore() {
        var view = new PolicyProposalView();
        var stored = twoSections();
        var plain = mapper.valueToTree(view.response(stored, 90).body());
        assertFalse(plain.path("acrossSections").asBoolean());
        assertTrue(plain.has("acrossSections"));
        assertEquals(PolicyReorder.CROSSES_SECTION, plain.path("steps").get(0).path("result").asText());
        assertFalse(plain.path("steps").get(0).has("crossesSection"), "a default row is as before");
        assertEquals(1, plain.path("refused").path(PolicyReorder.CROSSES_SECTION).asInt());
        var across = mapper.valueToTree(view.response(stored, 90, true).body());
        assertTrue(across.path("acrossSections").asBoolean());
        assertEquals(0, across.path("refused").path(PolicyReorder.CROSSES_SECTION).asInt(), "the count that remained refused in this mode");
        var step = across.path("steps").get(0);
        assertEquals("SAFE", step.path("result").asText());
        assertTrue(step.path("crossesSection").asBoolean());
        assertEquals("s2", step.path("leavesSection").path("sectionId").asText());
        assertEquals("SEC-BRAVO", step.path("leavesSection").path("sectionName").asText());
        assertEquals("s1", step.path("entersSection").path("sectionId").asText());
        assertEquals("SEC-ALPHA", step.path("entersSection").path("sectionName").asText());
        // The window of the lengthened section still shows its new first rule and every old one.
        var order = across.path("order");
        assertEquals(2, order.size());
        assertEquals(List.of("r2", "r1"), mapper.convertValue(order.get(0).path("after"), List.class));
        assertEquals(List.of("r3"), mapper.convertValue(order.get(1).path("after"), List.class));
        // The two modes are separate cache entries: the default answer is unchanged by asking for the other.
        assertEquals(plain, mapper.valueToTree(view.response(stored, 90).body()));
        assertEquals(across, mapper.valueToTree(view.response(stored, 90, true).body()));
        assertEquals(2, view.cacheSize());
        // Another vendor: no analysis, no crossing, the mode is not echoed for an unsupported package.
        var unsup = mapper.valueToTree(view.response(PolicyUnionCoverTest.unsupportedVendorSnapshot("ASA"), 90, true).body());
        assertFalse(unsup.path("supported").asBoolean());
    }

    @Test void theAiviewProjectionMasksTheSectionTitlesAndKeepsTheClosedMarkers() {
        var view = new PolicyProposalView();
        var body = mapper.convertValue(view.response(twoSections(), 90, true).body(), Map.class);
        JsonNode projected = mapper.valueToTree(PolicyPrivacy.mask(body, "", names, ips));
        var text = projected.toString();
        assertFalse(text.contains("SEC-ALPHA") || text.contains("SEC-BRAVO"), "no raw section title survives: " + text);
        var step = projected.path("steps").get(0);
        assertTrue(step.path("crossesSection").asBoolean());
        assertTrue(projected.path("acrossSections").asBoolean());
        assertEquals("s2", step.path("leavesSection").path("sectionId").asText());
        assertFalse(step.path("leavesSection").path("sectionName").asText().isBlank());
        assertEquals(names.maskPolicyName("section", "SEC-BRAVO"), step.path("leavesSection").path("sectionName").asText());
        assertNotEquals(step.path("leavesSection").path("sectionName").asText(), step.path("entersSection").path("sectionName").asText());
    }

    @Test void theRouteTakesAcrossSectionsAsOneClosedWordAndAnswersWhichModeItComputed() {
        var stored = twoSections();
        var view = new PolicyProposalView();
        var mocked = mock(PolicyQueryService.class);
        when(mocked.find("p1")).thenReturn(Optional.of(stored));
        when(mocked.proposal(stored, 90)).thenAnswer(inv -> view.response(stored, 90));
        when(mocked.proposal(stored, 90, true)).thenAnswer(inv -> view.response(stored, 90, true));
        var controller = new PolicyController(mocked);
        var off = controller.proposal("p1", 90, "false");
        assertEquals(200, off.getStatusCode().value());
        var offBody = mapper.valueToTree(((PolicyResponse) off.getBody()).body());
        assertFalse(offBody.path("acrossSections").asBoolean());
        assertEquals(PolicyReorder.CROSSES_SECTION, offBody.path("steps").get(0).path("result").asText());
        assertEquals(offBody, mapper.valueToTree(((PolicyResponse) controller.proposal("p1", 90).getBody()).body()), "no parameter is the default");
        var on = controller.proposal("p1", 90, "true");
        assertEquals(200, on.getStatusCode().value());
        var onBody = mapper.valueToTree(((PolicyResponse) on.getBody()).body());
        assertTrue(onBody.path("acrossSections").asBoolean());
        assertEquals("SAFE", onBody.path("steps").get(0).path("result").asText());
        for (String bad : List.of("", "yes", "TRUE", "1", "True ", "false,true"))
            assertEquals(400, controller.proposal("p1", 90, bad).getStatusCode().value(), "[" + bad + "]");
        assertEquals(400, controller.proposal("p1", 0, "true").getStatusCode().value());
        assertEquals(404, controller.proposal("missing", 90, "true").getStatusCode().value());
        verify(mocked, never()).proposal(any(), anyInt(), eq(false));
    }
}
