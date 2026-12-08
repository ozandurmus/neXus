package com.securityexpert.nexus.ui2.service.policy;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.identity.AuthzDecisionRepository;
import com.securityexpert.nexus.ui2.persistence.identity.SessionRecord;
import com.securityexpert.nexus.ui2.persistence.identity.SessionRepository;
import com.securityexpert.nexus.ui2.persistence.identity.SessionState;
import com.securityexpert.nexus.ui2.platform.AuthzOutcome;
import com.securityexpert.nexus.ui2.platform.RoleToken;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import static com.securityexpert.nexus.ui2.policy.PolicySnapshot.*;
import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneCheckPointScopeTest.cp;
import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneTest.cpSection;
import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneTest.object;
import com.securityexpert.nexus.ui2.service.privacy.PrivacyMaskingResponseBodyAdvice;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;
import com.securityexpert.nexus.ui2.service.security.GateChain;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;
import com.securityexpert.nexus.ui2.service.security.RbacEvaluator;
import com.securityexpert.nexus.ui2.service.security.SessionHasher;
import com.securityexpert.nexus.ui2.service.security.routes.ModuleRoutes;
import jakarta.servlet.http.Cookie;
import static org.junit.jupiter.api.Assertions.*;
import org.junit.jupiter.api.Test;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anySet;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import java.time.Instant;
import java.util.*;

/**
 * Policy Insights Part R, lane R-3 (POLICY_INSIGHTS_ACTIONABLE_DESIGN_2026_12_07.md section 2.3 item 2, section 4.1 row R-3):
 * stateless interactive subset reorder and merge preview ({@code POST /api/v2/policy/policies/{id}/proposals/preview}).
 *
 * <p>Covers differential subset behaviour (unticking move A changes move B's verdict in both directions, changes
 * {@code packageVerdict} / {@code label}, and unlocks or blocks merges), {@code mergeSurvivingRuleIds} subset and chain
 * filtering, {@link PolicyProposalView#MAX_PREVIEW_SUBJECTS} truncation ({@code "+N more not tried"}), per-step
 * {@code crossedProof} and {@code moreCrossed}, {@code acrossSections}, stateless execution (zero cache side effects),
 * deterministic operation-count scale budget at 10,000 rules (no wall-clock bounds), controller input validation,
 * {@link PolicyBulkhead} gating, and {@code replay_viewer} ({@code aiview}) masking with zero raw input echo.
 * Synthetic pseudonyms (FW-TANGO-04) and RFC 5737 documentation addresses (192.0.2.x, 198.51.100.x) only.</p>
 */
class PolicyProposalSubsetPreviewTest {

    private final ObjectMapper mapper = new ObjectMapper();
    private final TopologyNamePseudonymizer names = new TopologyNamePseudonymizer(new byte[32]);
    private final SubnetPreservingIpMasker ips = new SubnetPreservingIpMasker(new byte[32]);

    private JsonNode json(Object body) {
        return mapper.valueToTree(body);
    }

    private JsonNode masked(Object body) {
        return json(PolicyPrivacy.mask(mapper.convertValue(body, Map.class), "", names, ips));
    }

    @Test
    void differentialSubsetUntickingMoveAChangesMoveBsVerdictInBothDirections() {
        var view = new PolicyProposalView();

        // Direction 1 (stackedRefusal): when both sA and sB are ticked, sA moves above x (Drop) and causes sB to be refused
        // (UNSAFE_DIFFERENT_EFFECT); unticking sA flips sB's verdict to SAFE (accepted, EQUIVALENT) and updates Before/After.
        var refusalStored = PolicyProposalTest.stackedRefusal();
        var bothRefusal = json(view.preview(refusalStored, List.of("sA", "sB"), List.of(), false, 180).body());
        assertEquals(2, bothRefusal.path("tried").asInt());
        assertEquals(1, bothRefusal.path("accepted").asInt());
        assertEquals("SAFE", bothRefusal.path("steps").get(0).path("result").asText());
        assertEquals("UNSAFE_DIFFERENT_EFFECT", bothRefusal.path("steps").get(1).path("result").asText());
        assertFalse(bothRefusal.path("steps").get(1).path("accepted").asBoolean());
        assertEquals(1, bothRefusal.path("refused").path("UNSAFE_DIFFERENT_EFFECT").asInt());
        assertEquals(List.of("sA", "bA", "x", "bB", "sB"),
                mapper.convertValue(bothRefusal.path("order").get(0).path("after"), List.class));

        var untickedFirst = json(view.preview(refusalStored, List.of("sB"), List.of(), false, 180).body());
        assertEquals(1, untickedFirst.path("candidatesTotal").asInt());
        assertEquals(1, untickedFirst.path("tried").asInt());
        assertEquals(1, untickedFirst.path("accepted").asInt());
        assertEquals("SAFE", untickedFirst.path("steps").get(0).path("result").asText(),
                "unticking move sA flips move sB from UNSAFE_DIFFERENT_EFFECT to SAFE");
        assertTrue(untickedFirst.path("steps").get(0).path("accepted").asBoolean());
        assertEquals(0, untickedFirst.path("refused").path("UNSAFE_DIFFERENT_EFFECT").asInt());
        assertEquals("EQUIVALENT", untickedFirst.path("packageVerdict").asText());
        assertEquals(PolicyProposal.LABEL_NO_CHANGE, untickedFirst.path("label").asText());
        // sB crosses sA (same verdict effect) when sA stays in place: per-step crossedProof records it.
        assertEquals(1, untickedFirst.path("steps").get(0).path("crossedRules").asInt());
        assertEquals(1, untickedFirst.path("steps").get(0).path("crossedProof").size());
        assertEquals("sA", untickedFirst.path("steps").get(0).path("crossedProof").get(0).path("ruleId").asText());
        assertEquals(PolicyReorder.SAME_VERDICT,
                untickedFirst.path("steps").get(0).path("crossedProof").get(0).path("crossedReason").asText());
        assertEquals(List.of("bA", "x", "sB", "bB", "sA"),
                mapper.convertValue(untickedFirst.path("order").get(0).path("after"), List.class));

        // Direction 2 (stackedRelease): when both x and sB are ticked, x moves above bX and unlocks sB (both SAFE);
        // unticking x flips sB's verdict from SAFE to UNSAFE_DIFFERENT_EFFECT and packageVerdict from EQUIVALENT to NO_MOVES.
        var releaseStored = PolicyProposalTest.stackedRelease();
        var bothRelease = json(view.preview(releaseStored, List.of("x", "sB"), List.of(), false, 180).body());
        assertEquals(2, bothRelease.path("accepted").asInt());
        assertEquals("SAFE", bothRelease.path("steps").get(0).path("result").asText());
        assertEquals("SAFE", bothRelease.path("steps").get(1).path("result").asText());
        assertEquals("EQUIVALENT", bothRelease.path("packageVerdict").asText());
        assertEquals(PolicyProposal.LABEL_NO_CHANGE, bothRelease.path("label").asText());
        assertEquals(List.of("x", "bX", "sB", "bb"),
                mapper.convertValue(bothRelease.path("order").get(0).path("after"), List.class));

        var untickedBlocker = json(view.preview(releaseStored, List.of("sB"), List.of(), false, 180).body());
        assertEquals(0, untickedBlocker.path("accepted").asInt());
        assertEquals("UNSAFE_DIFFERENT_EFFECT", untickedBlocker.path("steps").get(0).path("result").asText(),
                "unticking move x causes move sB to cross x and be refused");
        assertEquals(PolicyProposal.NO_MOVES, untickedBlocker.path("packageVerdict").asText());
        assertTrue(untickedBlocker.path("label").isNull());
        assertTrue(untickedBlocker.path("order").isEmpty());

        assertEquals(0, view.cacheSize(), "stateless preview never populates the snapshot proposal cache");
    }

    @Test
    void differentialSubsetUntickingInspectionMoveRestoresNoBehaviourChangeLabelAndFiltersMerges() {
        var view = new PolicyProposalView();

        // Package with one SAFE move (r2 -> above r1), one SAFE_INSPECTION_CHANGES move (r4 -> above r3),
        // and a 3-rule adjacent merge chain (m1, m2, m3).
        var stored = PolicyProposalMergesTest.snapshot(cpSection("s1", null,
                cp("r1", 10, "Accept", "lo", "fw-tango-04"),
                cp("r2", 20, "Accept", "net", "fw-tango-04"),
                cp("r3", 30, "Accept", "lo", "fw-juliet-06"),
                PolicyReorderTest.withLog(cp("r4", 40, "Accept", "net", "fw-juliet-06"), "None"),
                PolicyMergeTest.ruleWithCells("m1", 50, "Accept", "lo-a", "other", "svc-http", "any"),
                PolicyMergeTest.ruleWithCells("m2", 60, "Accept", "lo-b", "other", "svc-http", "any"),
                PolicyMergeTest.ruleWithCells("m3", 70, "Accept", "hi-a", "other", "svc-http", "any")));

        // Both moves + both merges ticked: packageVerdict is CHANGES ("verdict-safe, inspection changes"), 2 merges accepted.
        var fullSubset = json(view.preview(stored, List.of("r2", "r4"), List.of("m1", "m2"), false, 90).body());
        assertEquals("CHANGES", fullSubset.path("packageVerdict").asText());
        assertEquals(PolicyProposal.LABEL_INSPECTION_CHANGES, fullSubset.path("label").asText());
        assertTrue(fullSubset.path("inspectionChanges").asBoolean());
        assertEquals(2, fullSubset.path("accepted").asInt());
        assertEquals(2, fullSubset.path("mergesAccepted").asInt());
        assertEquals(List.of("r2", "r1", "r4", "r3", "m1"),
                mapper.convertValue(fullSubset.path("order").get(0).path("after"), List.class));

        // Unticking r4 (inspection-changing move) and m2 (second merge in chain):
        // packageVerdict becomes EQUIVALENT ("no behaviour change"), only r2 moves and only m2 folds into m1 (m3 stays).
        var safeSubset = json(view.preview(stored, List.of("r2"), List.of("m1"), false, 90).body());
        assertEquals("EQUIVALENT", safeSubset.path("packageVerdict").asText());
        assertEquals(PolicyProposal.LABEL_NO_CHANGE, safeSubset.path("label").asText());
        assertFalse(safeSubset.path("inspectionChanges").asBoolean());
        assertEquals(1, safeSubset.path("accepted").asInt());
        assertEquals(1, safeSubset.path("mergesAccepted").asInt());
        assertEquals(List.of("r2", "r1", "r3", "r4", "m1", "m3"),
                mapper.convertValue(safeSubset.path("order").get(0).path("after"), List.class));

        // Unticking m1 while keeping m2: only (m2, m3) merges, leaving m1 separate.
        var tailMergeOnly = json(view.preview(stored, List.of(), List.of("m2"), false, 90).body());
        assertEquals("EQUIVALENT", tailMergeOnly.path("packageVerdict").asText());
        assertEquals(PolicyProposal.LABEL_NO_CHANGE, tailMergeOnly.path("label").asText());
        assertEquals(0, tailMergeOnly.path("accepted").asInt());
        assertEquals(1, tailMergeOnly.path("mergesAccepted").asInt());
        assertEquals("m2", tailMergeOnly.path("merges").get(0).path("surviving").path("ruleId").asText());
        assertEquals("m3", tailMergeOnly.path("merges").get(0).path("merged").path("ruleId").asText());
        assertEquals(List.of("r1", "r2", "r3", "r4", "m1", "m2"),
                mapper.convertValue(tailMergeOnly.path("order").get(0).path("after"), List.class));

        // Post-move unlocked merge: unticking move `spec` breaks merge `m1 <- m2` because `spec` stays between them.
        var postMoveMerge = PolicyProposalMergesTest.snapshot(cpSection("s1", null,
                PolicyMergeTest.ruleWithCells("broad", 1, "Accept", "lo", "lo", "svc-https", "any"),
                PolicyMergeTest.ruleWithCells("m1", 2, "Accept", "hi-a", "other", "svc-http", "any"),
                PolicyMergeTest.ruleWithCells("spec", 3, "Accept", "lo-a", "net", "svc-https", "any"),
                PolicyMergeTest.ruleWithCells("m2", 4, "Accept", "hi-b", "other", "svc-http", "any")));
        var withMove = json(view.preview(postMoveMerge, List.of("spec"), List.of("m1"), false, 90).body());
        assertEquals(1, withMove.path("accepted").asInt());
        assertEquals(1, withMove.path("mergesAccepted").asInt());
        assertEquals("EQUIVALENT", withMove.path("packageVerdict").asText());

        var withoutMove = json(view.preview(postMoveMerge, List.of(), List.of("m1"), false, 90).body());
        assertEquals(0, withoutMove.path("accepted").asInt());
        assertEquals(0, withoutMove.path("mergesAccepted").asInt());
        assertEquals(1, withoutMove.path("mergesRefused").path(PolicyMerge.DIFFERS_IN_SEVERAL_CELLS).asInt());
        assertEquals(PolicyProposal.NO_MOVES, withoutMove.path("packageVerdict").asText());
    }

    @Test
    void randomizedSubsetPreviewOraclePreservesPacketSemanticsForCheckPointAndPaloAlto() {
        var view = new PolicyProposalView();
        Random random = new Random(2026120803L);
        Set<PolicyUnionCoverTest.PanPacket> panUniverse = new HashSet<>(PolicyUnionCoverTest.panRulePackets(
                PolicyUnionCoverTest.panRule("u1", 1, "allow", List.of("any"), List.of("any"), "any", "any", "any", Map.of()),
                PolicyUnionCoverTest.PAN_WORLD_EXT, PolicyUnionCoverTest.PAN_WORLD_EXT));
        panUniverse.addAll(PolicyUnionCoverTest.panRulePackets(
                PolicyUnionCoverTest.panRule("u2", 1, "allow", List.of("any"), List.of("any"), "other", "other", "any", Map.of()),
                PolicyUnionCoverTest.PAN_WORLD_EXT, PolicyUnionCoverTest.PAN_WORLD_EXT));

        int nonEmptySubsets = 0;
        for (int trial = 0; trial < 80; trial++) {
            var realized = PolicyUnionCoverTest.panRealize(
                    PolicyUnionCoverTest.randomPanRulebase(random, trial % 2 == 0, trial % 3 != 0));
            var stored = realized.snapshot();
            var items = realized.items();
            var fullMoves = PolicyProposal.allOfferedMoves(stored);
            List<String> moveSub = new ArrayList<>();
            for (var step : fullMoves.steps()) {
                if (random.nextBoolean()) moveSub.add(step.subject());
            }
            var postFull = PolicyProposal.propose(stored, moveSub);
            List<String> mergeSub = new ArrayList<>();
            for (var c : PolicyProposalMerges.candidatesOf(postFull.snapshot())) {
                if (random.nextBoolean()) mergeSub.add(c.surviving());
            }

            var preview = json(view.preview(stored, moveSub, mergeSub, false, 180).body());
            assertTrue(preview.path("supported").asBoolean());
            assertEquals("PAN", preview.path("vendor").asText());
            assertEquals(moveSub.size(), preview.path("candidatesTotal").asInt());

            int acceptedTotal = preview.path("accepted").asInt() + preview.path("mergesAccepted").asInt();
            if (acceptedTotal == 0) continue;
            nonEmptySubsets++;

            var computed = PolicyProposalView.computePreview(stored, moveSub, mergeSub, false);
            assertEquals(preview.path("packageVerdict").asText(), computed.fields().get("packageVerdict"));

            // Reconstruct the exact combined snapshot and verify every packet's verdict (and full signature when EQUIVALENT + no-change).
            var refMoves = PolicyProposal.proposeReference(stored, moveSub, PolicyProposal.TOTAL_WORK, PolicyProposal.RULE_WORK);
            var refMerges = PolicyProposalMerges.propose(refMoves,
                    mergeSub.stream().map(id -> {
                        String next = nextEnabledInSection(refMoves.snapshot(), id);
                        return new PolicyProposalMerges.Candidate(id, next);
                    }).toList());
            var combined = PolicyProposalMerges.combine(refMoves, refMerges);
            assertEquals(combined.packageVerdict(), preview.path("packageVerdict").asText());

            Map<String, PolicyUnionCoverTest.PanSynthetic> byId = new HashMap<>();
            Map<String, Set<PolicyUnionCoverTest.PanPacket>> origPts = new HashMap<>();
            for (var item : items) {
                byId.put(item.rule().id(), item);
                origPts.put(item.rule().id(), PolicyUnionCoverTest.panRulePackets(
                        item.rule(), PolicyUnionCoverTest.PAN_WORLD_EXT, PolicyUnionCoverTest.PAN_WORLD_EXT));
            }
            Map<String, Set<PolicyUnionCoverTest.PanPacket>> afterPts = new HashMap<>();
            List<PolicyUnionCoverTest.PanSynthetic> afterItems = combined.snapshot().sections().stream()
                    .flatMap(s -> s.rules().stream())
                    .map(r -> {
                        var orig = byId.get(r.id());
                        afterPts.put(r.id(), PolicyUnionCoverTest.panRulePackets(
                                r, PolicyUnionCoverTest.PAN_WORLD_EXT, PolicyUnionCoverTest.PAN_WORLD_EXT));
                        return new PolicyUnionCoverTest.PanSynthetic(r, orig.kind(), orig.sectionIndex());
                    })
                    .toList();
            boolean fullEq = PolicyReorder.EQUIVALENT.equals(combined.packageVerdict())
                    && !combined.inspectionChanges();
            for (boolean anchorsMatch : new boolean[]{false, true}) {
                for (var pkt : panUniverse) {
                    Rule beforeDec = PolicyMergeTest.panFirstMatch(items, pkt, anchorsMatch, origPts);
                    Rule afterDec = PolicyMergeTest.panFirstMatch(afterItems, pkt, anchorsMatch, afterPts);
                    if (beforeDec == null && afterDec == null) continue;
                    assertNotNull(beforeDec);
                    assertNotNull(afterDec);
                    if (beforeDec.id().equals(afterDec.id())) {
                        assertEquals(beforeDec.action(), afterDec.action());
                        assertEquals(beforeDec.log(), afterDec.log());
                        assertEquals(beforeDec.extras(), afterDec.extras());
                        continue;
                    }
                    assertTrue(PolicyEffectSignature.sameVerdict(beforeDec, afterDec), "verdict changed in trial " + trial);
                    if (fullEq) {
                        assertTrue(PolicyEffectSignature.sameFull("PAN", beforeDec, afterDec), "effect changed in trial " + trial);
                    }
                }
            }
        }
        assertTrue(nonEmptySubsets >= 10, "non-empty randomized PAN subset previews exercised: " + nonEmptySubsets);

        // Check Point randomized subset parity against whole-snapshot reference + merge pass:
        int cpExercised = 0;
        for (int seed = 1; seed <= 60; seed++) {
            var candidateSnap = SyntheticPolicies.random(seed * 97L + 13, 28);
            if (!"CP".equals(candidateSnap.metadata().vendor()) || !candidateSnap.failures().isEmpty()) continue;
            var fullCp = PolicyProposal.allOfferedMoves(candidateSnap);
            List<String> cpMoves = new ArrayList<>();
            for (var step : fullCp.steps()) {
                if (random.nextBoolean()) cpMoves.add(step.subject());
            }
            var postCp = PolicyProposal.propose(candidateSnap, cpMoves);
            List<String> cpMerges = new ArrayList<>();
            for (var c : PolicyProposalMerges.candidatesOf(postCp.snapshot())) {
                if (random.nextBoolean()) cpMerges.add(c.surviving());
            }
            var previewCp = json(view.preview(candidateSnap, cpMoves, cpMerges, false, 180).body());
            var refCpMoves = PolicyProposal.proposeReference(candidateSnap, cpMoves, PolicyProposal.TOTAL_WORK, PolicyProposal.RULE_WORK);
            var refCpMerges = PolicyProposalMerges.propose(refCpMoves,
                    cpMerges.stream().map(id -> new PolicyProposalMerges.Candidate(id, nextEnabledInSection(refCpMoves.snapshot(), id))).toList());
            var refCpCombined = PolicyProposalMerges.combine(refCpMoves, refCpMerges);
            assertEquals(refCpCombined.packageVerdict(), previewCp.path("packageVerdict").asText());
            assertEquals(refCpCombined.acceptedMoves(), previewCp.path("accepted").asInt());
            assertEquals(refCpCombined.acceptedMerges(), previewCp.path("mergesAccepted").asInt());
            cpExercised++;
        }
        assertTrue(cpExercised >= 15, "randomized CP subset previews exercised: " + cpExercised);
    }

    private static String nextEnabledInSection(PolicySnapshot snapshot, String survivingId) {
        for (Section s : snapshot.sections()) {
            String prev = null;
            for (Rule r : s.rules()) {
                if (Boolean.FALSE.equals(r.enabled())) continue;
                if (survivingId.equals(prev)) return r.id();
                prev = r.id();
            }
        }
        return null;
    }

    @Test
    void capsPreviewAtMaxPreviewSubjectsOneHundredWithTruncatedTrueAndMoreNotTriedNote() {
        assertEquals(100, PolicyProposalView.MAX_PREVIEW_SUBJECTS);
        int extra = 7;
        int totalPairs = PolicyProposalView.MAX_PREVIEW_SUBJECTS + extra;
        Map<String, PolicyObject> objects = new HashMap<>();
        objects.put("any", object("any", "any"));
        objects.put("sub-host", object("sub-host", "address", "ip-netmask: 192.0.2.1/32"));
        objects.put("sub-net", object("sub-net", "address", "ip-netmask: 192.0.2.0/30"));
        List<Rule> rules = new ArrayList<>(totalPairs * 2);
        List<String> moveIds = new ArrayList<>(totalPairs);
        int num = 1;
        for (int i = 0; i < totalPairs; i++) {
            String dstObj = "sub-dst-" + i;
            objects.put(dstObj, object(dstObj, "address", "ip-netmask: 198.51.100." + (i + 1) + "/32"));
            rules.add(PolicyMergeTest.ruleWithCells("b-" + i, num++, "Accept", "sub-host", dstObj, "any", "any"));
            String moveId = "m-" + i;
            rules.add(PolicyMergeTest.ruleWithCells(moveId, num++, "Accept", "sub-net", dstObj, "any", "any"));
            moveIds.add(moveId);
        }
        var meta = new Metadata("pol-cap", "src-1", "FW-TANGO-04", "CP", "dom-1", "DOM-ALPHA-01", "PKG-ALPHA-01",
                "2026-12-07T10:00:00Z", null, List.of());
        var stored = new PolicySnapshot(meta, List.of(new Section("s1", "SEC-ALPHA-01", "CP access layer", null, rules)), objects);

        var view = new PolicyProposalView();
        var body = json(view.preview(stored, moveIds, List.of(), false, 180).body());
        assertEquals(100, body.path("maxSubjects").asInt());
        assertEquals(107, body.path("candidatesTotal").asInt());
        assertEquals(100, body.path("tried").asInt());
        assertEquals(7, body.path("notTried").asInt());
        assertTrue(body.path("truncated").asBoolean());
        assertEquals("+7 more not tried", body.path("notTriedNote").asText());
        assertEquals(100, body.path("steps").size());
        assertEquals(100, body.path("accepted").asInt());
        assertEquals("EQUIVALENT", body.path("packageVerdict").asText());
        assertEquals(PolicyProposal.LABEL_NO_CHANGE, body.path("label").asText());

        // Exactly 100 selected: not truncated, notTriedNote is null.
        var exact = json(view.preview(stored, moveIds.subList(0, 100), List.of(), false, 180).body());
        assertEquals(100, exact.path("candidatesTotal").asInt());
        assertEquals(100, exact.path("tried").asInt());
        assertEquals(0, exact.path("notTried").asInt());
        assertFalse(exact.path("truncated").asBoolean());
        assertTrue(exact.path("notTriedNote").isNull());
    }

    @Test
    void scaleBudgetMeasuredStrictlyByDeterministicOperationCountsAtTenThousandRules() {
        // 10,000-rule 5-layer Check Point policy with 22 planted I4/I7 pairs per layer (110 total > MAX_PREVIEW_SUBJECTS = 100).
        // Asserts deterministic operation counts (scope pass counts, fallback counts and Budget work units) rather than wall-clock time.
        var base = SyntheticPolicies.large("CP", 10_000, 7);
        var fiveLayers = splitIntoLayersWithIsolatedPortPairs(base, 5, 22);

        var initialPartial = PolicyPartialShadow.analyze(
                fiveLayers,
                PolicyHygiene.analyze(fiveLayers, 90, Instant.EPOCH, PolicyHygiene.TOTAL_WORK),
                PolicyUnionCover.analyze(fiveLayers, PolicyHygiene.analyze(fiveLayers, 90, Instant.EPOCH, PolicyHygiene.TOTAL_WORK)));
        List<String> allCandidates = new ArrayList<>();
        initialPartial.rules().forEach((id, p) -> {
            if (PolicyPartialShadow.PARTIAL.equals(p.status()) && p.sameAction() && !p.overlapping().isEmpty()) {
                allCandidates.add(id);
            }
        });
        assertTrue(allCandidates.size() > PolicyProposalView.MAX_PREVIEW_SUBJECTS,
                "planted > 100 candidates across 10,000 rules: " + allCandidates.size());

        // 1. Subset restricted to one layer (first 6 planted moves in layer 0): untouched layers run exactly 1 pass each.
        Set<String> layerZeroIds = new HashSet<>();
        for (int s = 0; s < 2; s++) {
            fiveLayers.sections().get(s).rules().forEach(r -> layerZeroIds.add(r.id()));
        }
        List<String> oneLayerSubset = allCandidates.stream().filter(layerZeroIds::contains).limit(6).toList();
        assertEquals(6, oneLayerSubset.size());

        var oneLayerStats = new PolicyProposal.Stats();
        var oneLayerResult = PolicyProposal.propose(
                fiveLayers, oneLayerSubset, PolicyProposal.TOTAL_WORK, PolicyProposal.RULE_WORK, true, oneLayerStats, false);
        assertEquals(6, oneLayerResult.accepted());
        assertFalse(oneLayerResult.budgetStopped());
        assertEquals(5, oneLayerStats.scopes);
        assertEquals(0, oneLayerStats.fallbacks);
        assertEquals(0, oneLayerStats.wholeCandidatePasses + oneLayerStats.wholeReorderPasses);
        for (int g = 1; g < 5; g++) {
            assertEquals(1, oneLayerStats.candidateRuns[g], "untouched layer " + g + " candidate pass count");
            assertEquals(1, oneLayerStats.reorderRuns[g], "untouched layer " + g + " reorder pass count");
        }
        // Only the initial 5 scope passes + (accepted - 1) incremental re-evaluations of layer 0 run (never a redundant post-last pass).
        assertEquals(5 + oneLayerResult.accepted() - 1, Arrays.stream(oneLayerStats.candidateRuns).sum());
        assertEquals(5 + oneLayerResult.accepted() - 1, Arrays.stream(oneLayerStats.reorderRuns).sum());

        // 2. Full >100 subset through PolicyProposalView.preview: caps at 100, consumes bounded operation units, zero fallbacks.
        List<String> firstHundred = allCandidates.subList(0, PolicyProposalView.MAX_PREVIEW_SUBJECTS);
        var hundredStats = new PolicyProposal.Stats();
        var hundredMoves = PolicyProposal.propose(
                fiveLayers, firstHundred, PolicyProposal.TOTAL_WORK, PolicyProposal.RULE_WORK, true, hundredStats, false);
        assertEquals(100, hundredMoves.steps().size());
        assertTrue(hundredMoves.accepted() >= 95, "accepted moves at 10,000-rule scale: " + hundredMoves.accepted());
        assertFalse(hundredMoves.budgetStopped(), "100 moves across 5 layers fit deterministically inside TOTAL_WORK");
        assertEquals(0, hundredStats.fallbacks);
        assertEquals(0, hundredStats.wholeCandidatePasses + hundredStats.wholeReorderPasses);
        assertTrue(Arrays.stream(hundredStats.candidateRuns).sum() <= 5 + hundredMoves.accepted(),
                "total scope candidate passes bounded by 5 + accepted moves");
        assertTrue(Arrays.stream(hundredStats.reorderRuns).sum() <= 5 + hundredMoves.accepted(),
                "total scope reorder passes bounded by 5 + accepted moves");

        var previewBody = json(new PolicyProposalView().preview(fiveLayers, allCandidates, List.of(), false, 180).body());
        assertEquals(100, previewBody.path("tried").asInt());
        assertTrue(previewBody.path("truncated").asBoolean());
        assertEquals("+" + (allCandidates.size() - 100) + " more not tried", previewBody.path("notTriedNote").asText());
        assertFalse(previewBody.path("budgetStopped").asBoolean());
    }

    private static PolicySnapshot splitIntoLayersWithIsolatedPortPairs(PolicySnapshot single, int layers, int pairsPerLayer) {
        var rules = single.sections().get(0).rules();
        var objects = new HashMap<>(single.objects());
        objects.put("pl-host", SyntheticPolicies.object("pl-host", "host", "ipv4-address: 192.0.2.1"));
        objects.put("pl-net", SyntheticPolicies.object("pl-net", "network", "ip-netmask: 192.0.2.0/30"));
        int per = rules.size() / layers;
        List<Section> sections = new ArrayList<>();
        int pair = 0;
        for (int layer = 0; layer < layers; layer++) {
            int from = layer * per;
            int to = layer == layers - 1 ? rules.size() : from + per;
            int cut = from + (to - from) / 2;
            Map<Integer, Rule> planted = new HashMap<>();
            for (int j = 0; j < pairsPerLayer; j++, pair++) {
                String dstId = "pl-dst-" + pair;
                String svcId = "pl-svc-" + pair;
                objects.put(dstId, SyntheticPolicies.object(dstId, "host", "ipv4-address: 198.51.100." + (pair + 1)));
                objects.put(svcId, SyntheticPolicies.object(svcId, "service-tcp", "protocol: tcp", "port: " + (20_000 + pair)));
                int narrow = cut + 20 + j * 7;
                int broad = narrow + 400;
                Rule narrowSlot = rules.get(narrow);
                Rule broadSlot = rules.get(broad);
                planted.put(narrow, new Rule(narrowSlot.id(), narrowSlot.uuid(), narrowSlot.number(), narrowSlot.name(), true,
                        new Cell(List.of("pl-host"), false), new Cell(List.of(dstId), false), new Cell(List.of(svcId), false),
                        narrowSlot.application(), "Accept", narrowSlot.log(), narrowSlot.comment(), narrowSlot.extras()));
                planted.put(broad, new Rule(broadSlot.id(), broadSlot.uuid(), broadSlot.number(), broadSlot.name(), true,
                        new Cell(List.of("pl-net"), false), new Cell(List.of(dstId), false), new Cell(List.of(svcId), false),
                        broadSlot.application(), "Accept", broadSlot.log(), broadSlot.comment(), broadSlot.extras()));
            }
            for (int part = 0; part < 2; part++) {
                List<Rule> own = new ArrayList<>();
                for (int i = part == 0 ? from : cut; i < (part == 0 ? cut : to); i++) {
                    Rule r = planted.getOrDefault(i, rules.get(i));
                    var extras = new HashMap<>(r.extras());
                    extras.put("layer-name", List.of("LAYER-" + layer));
                    own.add(new Rule(r.id(), r.uuid(), r.number(), r.name(), r.enabled(), r.source(), r.destination(),
                            r.service(), r.application(), r.action(), r.log(), r.comment(), extras));
                }
                sections.add(new Section("sec-" + layer + "-" + part, "OBJ-SECTION-" + layer + part, "CP access layer", null, own));
            }
        }
        return new PolicySnapshot(single.metadata(), sections, objects);
    }

    @Test
    void crossedProofCapsAtTenWithMoreCrossedAndSupportsCheckPointAcrossSections() {
        // 12 disjoint rules between broad rule b and subject s -> crossedRules = 12, crossedProof size = 10, moreCrossed = 2.
        Map<String, PolicyObject> objects = new HashMap<>();
        objects.put("any", object("any", "any"));
        objects.put("lo-a", object("lo-a", "address", "ip-netmask: 192.0.2.0/26"));
        objects.put("lo-all", object("lo-all", "address", "ip-netmask: 192.0.2.0/24"));
        List<Rule> s1Rules = new ArrayList<>();
        s1Rules.add(PolicyMergeTest.ruleWithCells("b", 1, "Accept", "lo-a", "any", "any", "any"));
        for (int i = 0; i < 12; i++) {
            String dObj = "disj-" + i;
            objects.put(dObj, object(dObj, "address", "ip-netmask: 198.51.100." + (i + 1) + "/32"));
            s1Rules.add(PolicyMergeTest.ruleWithCells("c-" + i, i + 2, "Drop", dObj, "any", "any", "any"));
        }
        List<Rule> s2Rules = List.of(PolicyMergeTest.ruleWithCells("s-cross", 20, "Accept", "lo-all", "any", "any", "any"));
        var meta = new Metadata("pol-cross", "src-1", "FW-TANGO-04", "CP", "dom-1", "DOM-ALPHA-01", "PKG-ALPHA-01",
                "2026-12-07T10:00:00Z", null, List.of());
        var stored = new PolicySnapshot(meta, List.of(
                new Section("sec-1", "SEC-ALPHA-01", "CP access layer", null, s1Rules),
                new Section("sec-2", "SEC-BRAVO-02", "CP access layer", null, s2Rules)), objects);

        var view = new PolicyProposalView();
        var defaultMode = json(view.preview(stored, List.of("s-cross"), List.of(), false, 90).body());
        assertEquals(0, defaultMode.path("accepted").asInt());
        assertEquals(PolicyReorder.CROSSES_SECTION, defaultMode.path("steps").get(0).path("result").asText());

        var acrossMode = json(view.preview(stored, List.of("s-cross"), List.of(), true, 90).body());
        assertTrue(acrossMode.path("acrossSections").asBoolean());
        assertEquals(1, acrossMode.path("accepted").asInt());
        var step = acrossMode.path("steps").get(0);
        assertTrue(step.path("crossesSection").asBoolean());
        assertEquals(12, step.path("crossedRules").asInt());
        assertEquals(PolicyProposalView.MAX_CROSSED_PROOF, step.path("crossedProof").size());
        assertEquals(2, step.path("moreCrossed").asInt());
        assertEquals(PolicyReorder.DISJOINT, step.path("crossedProof").get(0).path("crossedReason").asText());
    }

    @Test
    void controllerValidatesInputEnforcesBulkheadAndReplayViewerGetsMaskedProjectionWithZeroInputEcho() throws Exception {
        Map<String, PolicyObject> objects = Map.of(
                "any", object("any", "any"),
                "o-lo", object("o-lo", "address", "ip-netmask: 192.0.2.0/26"),
                "o-mid", object("o-mid", "address", "ip-netmask: 198.51.100.10/32"),
                "o-net", object("o-net", "address", "ip-netmask: 192.0.2.0/24"));
        String rawRuleBroad = "raw-broad-rule-secret";
        String rawRuleCrossed = "raw-crossed-rule-secret";
        String rawRuleSubject = "raw-subject-rule-secret";
        String rawSection = "raw-section-secret";
        String rawPolicy = "raw-policy-secret";
        String rawDomain = "raw-domain-secret";
        String rawHostnameInput = "raw-caller-echo-host";

        var r1 = PolicyMergeTest.ruleWithCells("id-1", 1, "Accept", "o-lo", "any", "any", "any");
        r1 = new Rule(r1.id(), r1.uuid(), r1.number(), rawRuleBroad, true, r1.source(), r1.destination(), r1.service(),
                r1.application(), r1.action(), r1.log(), "raw-comment-secret", r1.extras());
        var r2 = PolicyMergeTest.ruleWithCells("id-2", 2, "Drop", "o-mid", "any", "any", "any");
        r2 = new Rule(r2.id(), r2.uuid(), r2.number(), rawRuleCrossed, true, r2.source(), r2.destination(), r2.service(),
                r2.application(), r2.action(), r2.log(), "raw-comment-secret", r2.extras());
        var r3 = PolicyMergeTest.ruleWithCells("id-3", 3, "Accept", "o-net", "any", "any", "any");
        r3 = new Rule(r3.id(), r3.uuid(), r3.number(), rawRuleSubject, true, r3.source(), r3.destination(), r3.service(),
                r3.application(), r3.action(), r3.log(), "raw-comment-secret", r3.extras());
        var meta = new Metadata("pol-1", "src-1", "raw-mgr-host", "CP", "dom-1", rawDomain, rawPolicy,
                "2026-12-07T10:00:00Z", null, List.of());
        var stored = new PolicySnapshot(meta,
                List.of(new Section("sec-1", rawSection, "CP access layer", null, List.of(r1, r2, r3))), objects);

        var query = mock(PolicyQueryService.class);
        var realView = new PolicyProposalView();
        when(query.find("pol-1")).thenReturn(Optional.of(stored));
        when(query.find("missing")).thenReturn(Optional.empty());
        when(query.proposalPreview(eq(stored), any(), any(), any(Boolean.class), any(Integer.class)))
                .thenAnswer(inv -> realView.preview(stored, inv.getArgument(1), inv.getArgument(2),
                        inv.getArgument(3), inv.getArgument(4)));

        var controller = new PolicyController(query);

        // Input validation (400) & unknown policy (404)
        assertEquals(400, controller.proposalPreview("pol-1", null).getStatusCode().value());
        assertEquals(400, controller.proposalPreview("", Map.of()).getStatusCode().value());
        assertEquals(400, controller.proposalPreview("pol-1", Map.of("unknownKey", List.of())).getStatusCode().value());
        assertEquals(400, controller.proposalPreview("pol-1", Map.of("days", 0)).getStatusCode().value());
        assertEquals(400, controller.proposalPreview("pol-1", Map.of("days", 36501)).getStatusCode().value());
        assertEquals(400, controller.proposalPreview("pol-1", Map.of("days", "90")).getStatusCode().value());
        assertEquals(400, controller.proposalPreview("pol-1", Map.of("acrossSections", "true")).getStatusCode().value());
        assertEquals(400, controller.proposalPreview("pol-1", Map.of("moveRuleIds", "id-3")).getStatusCode().value());
        assertEquals(400, controller.proposalPreview("pol-1", Map.of("moveRuleIds", List.of(""))).getStatusCode().value());
        assertEquals(400, controller.proposalPreview("pol-1", Map.of("mergeSurvivingRuleIds", List.of("a\nb"))).getStatusCode().value());
        assertEquals(404, controller.proposalPreview("missing", Map.of("moveRuleIds", List.of("id-3"))).getStatusCode().value());

        // Saturated PolicyBulkhead returns 503 SERVICE_UNAVAILABLE without invoking the query service.
        var saturated = new PolicyBulkhead(1, 0L);
        try (var ignored = saturated.tryEnter()) {
            var busyMock = mock(PolicyQueryService.class);
            assertEquals(503, new PolicyController(busyMock, saturated)
                    .proposalPreview("pol-1", Map.of("moveRuleIds", List.of("id-3"))).getStatusCode().value());
            verify(busyMock, org.mockito.Mockito.never()).find(any());
        }

        // Full MockMvc GateChain + PrivacyMaskingResponseBodyAdvice verification for replay_viewer (aiview):
        var sessions = mock(SessionRepository.class);
        var rbac = mock(RbacEvaluator.class);
        var audit = mock(AuthzDecisionRepository.class);
        var gate = new GateChain(sessions, new ActionRegistry(), rbac, audit);
        var mvc = MockMvcBuilders.standaloneSetup(controller)
                .setControllerAdvice(new PrivacyMaskingResponseBodyAdvice(ips, names))
                .addInterceptors(new GateChainInterceptor(gate, ModuleRoutes.ACTION_ID_BY_ROUTE))
                .build();

        String cookie = "synthetic-aiview-preview";
        String actor = "synthetic-aiview-actor";
        Instant now = Instant.now();
        var session = new SessionRecord(SessionHasher.hash(cookie), actor, "synthetic-csrf", SessionState.ACTIVE,
                now, now, now.plusSeconds(3600), now.plusSeconds(7200), Optional.empty(), Optional.empty(), Optional.empty());
        when(sessions.findBySessionId(eq(session.sessionId()), any(Instant.class))).thenReturn(Optional.of(session));
        when(rbac.evaluateAny(eq(actor), anySet(), any())).thenReturn(
                new RbacEvaluator.Decision(AuthzOutcome.PERMITTED, Optional.of("test"), Optional.empty(), Optional.empty()));
        when(rbac.evaluate(eq(actor), eq(Optional.of(RoleToken.REPLAY_VIEWER)), any())).thenReturn(
                new RbacEvaluator.Decision(AuthzOutcome.PERMITTED, Optional.of("test"), Optional.empty(), Optional.empty()));

        String path = "/api/v2/policy/policies/pol-1/proposals/preview";
        String reqJson = mapper.writeValueAsString(Map.of(
                "moveRuleIds", List.of("id-3", rawHostnameInput),
                "mergeSurvivingRuleIds", List.of(rawHostnameInput),
                "acrossSections", false,
                "days", 180));

        // Missing CSRF is refused (401)
        mvc.perform(post(path).servletPath(path).cookie(new Cookie("ui2_session", cookie))
                .contentType("application/json").content(reqJson))
                .andExpect(status().isUnauthorized());

        var mvcResult = mvc.perform(post(path).servletPath(path).cookie(new Cookie("ui2_session", cookie))
                .header("X-CSRF-Token", "synthetic-csrf")
                .header("Origin", "https://example.invalid")
                .contentType("application/json").content(reqJson))
                .andExpect(status().isOk())
                .andExpect(header().string("Cache-Control", "no-store"))
                .andExpect(header().string("X-Nexus-Masked", "true"))
                .andReturn();

        String responseBody = mvcResult.getResponse().getContentAsString();
        for (String raw : List.of(rawRuleBroad, rawRuleCrossed, rawRuleSubject, rawSection, rawPolicy, rawDomain,
                rawHostnameInput, "raw-comment-secret", "raw-mgr-host", "192.0.2.0", "198.51.100.10")) {
            assertFalse(responseBody.contains(raw), "raw value survived in replay_viewer preview response: " + raw);
        }

        JsonNode maskedTree = mapper.readTree(responseBody);
        assertEquals("EQUIVALENT", maskedTree.path("packageVerdict").asText());
        assertEquals(names.maskPolicyName("rule", rawRuleSubject),
                maskedTree.path("steps").get(0).path("subject").path("ruleName").asText());
        assertEquals(names.maskPolicyName("rule", rawRuleCrossed),
                maskedTree.path("steps").get(0).path("crossedProof").get(0).path("ruleName").asText());
        assertEquals("UNKNOWN", maskedTree.path("steps").get(1).path("subject").path("ruleId").asText(),
                "unknown caller-supplied rule id resolves to UNKNOWN, never echoed");

        // Tampered crossedProof entries are scrubbed by PolicyPrivacy.maskCrossedProof.
        Map<String, Object> tampered = Map.of("crossedProof", List.of(Map.of(
                "ruleId", "id-2",
                "ruleName", rawRuleCrossed,
                "ruleNumber", 2,
                "crossedReason", rawSection,
                "inspectionChanges", false,
                "extraField", rawPolicy)));
        JsonNode safeProof = masked(tampered).path("crossedProof").get(0);
        assertEquals("UNKNOWN", safeProof.path("crossedReason").asText());
        assertFalse(safeProof.has("extraField"));
        assertFalse(safeProof.toString().contains(rawRuleCrossed));
    }
}
