package com.securityexpert.nexus.ui2.service.policy;

import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneTest.cpSection;
import static com.securityexpert.nexus.ui2.service.policy.PolicyMergeTest.ruleWithCells;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.HitCounts;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Metadata;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;

/**
 * Policy Insights cleanup workflows, delivery step 9 (design 2026-12-18 sections 6.3 to 6.9 and 16): the three-stage
 * consolidation run over stored synthetic collections. Nothing contacts a device; every "change" is a later synthetic snapshot.
 */
class PolicyCleanupRunStep9Test {
    private static final Instant START = PolicyHygieneTest.NOW;
    private static final String ACTOR = "actor-admin";

    private final InMemoryPolicyProposalRepository ledger = new InMemoryPolicyProposalRepository();
    private final InMemoryPolicyCleanupRunRepository runs = new InMemoryPolicyCleanupRunRepository();
    private PolicySnapshot current;
    private final PolicyProposalService proposals = new PolicyProposalService(ledger, id -> Optional.ofNullable(current),
            Clock.fixed(START.plus(Duration.ofHours(1)), ZoneOffset.UTC));
    private final PolicyCleanupRunService service = new PolicyCleanupRunService(runs, proposals, ledger, evidence(),
            () -> new PolicyScheduleSettingsService.Cleanup(7, true, 90), Clock.fixed(START.plus(Duration.ofHours(1)), ZoneOffset.UTC));

    private PolicyCleanupRunService.Evidence evidence() {
        return new PolicyCleanupRunService.Evidence() {
            @Override
            public Optional<PolicySnapshot> find(String policyId) {
                return Optional.ofNullable(current);
            }

            @Override
            public PolicyInsights.Report insights(PolicySnapshot snapshot, int days) {
                throw new AssertionError("a consolidation run does not read the insights");
            }

            @Override
            public Map<String, String> logWords(String policyId, List<String> ruleIds) {
                return Map.of();
            }

            @Override
            public int unusedDays() {
                return 90;
            }

            @Override
            public int expiringHorizonDays() {
                return 14;
            }
        };
    }

    private static PolicySnapshot collected(int days, Rule... rules) {
        PolicySnapshot base = PolicyConsolidationTest.snapshot(cpSection("s1", null, rules));
        Metadata m = base.metadata();
        return new PolicySnapshot(new Metadata(m.id(), m.sourceId(), m.sourceName(), m.vendor(), m.containerId(), m.containerName(),
                m.name(), START.plus(Duration.ofDays(days)).toString(), m.artefactRef(), m.targets()), base.sections(),
                base.objects(), base.failures());
    }

    private static Rule rule(String id, int number, String service, boolean enabled, long hits) {
        Rule r = ruleWithCells(id, number, "Accept", "lo", "other", service, "any");
        return new Rule(r.id(), r.uuid(), r.number(), "OBJ-RULE-" + id, enabled, r.source(), r.destination(), r.service(),
                r.application(), r.action(), r.log(), "CHG-" + id, r.extras(),
                new HitCounts(hits, null, null, "mds", START.toString(), hits == 0 ? "zero" : null, List.of()));
    }

    private static Rule merged(int number, String... services) {
        Rule r = ruleWithCells("r-new", number, "Accept", "lo", "other", services[0], "any");
        return new Rule(r.id(), r.uuid(), number, "OBJ-RULE-NEW", true, r.source(), r.destination(),
                new PolicySnapshot.Cell(List.of(services), false), r.application(), r.action(), r.log(), "CHG", r.extras(), null);
    }

    private static Rule[] members(int first, boolean enabled, long hits) {
        return new Rule[] { rule("r1", first, "svc-http", enabled, hits), rule("r2", first + 1, "svc-https", enabled, 0),
                rule("r3", first + 2, "svc-alt", enabled, 0) };
    }

    private static Rule[] withNew(boolean enabled, long hits) {
        Rule[] old = members(2, enabled, hits);
        return new Rule[] { merged(1, "svc-http", "svc-https", "svc-alt"), old[0], old[1], old[2] };
    }

    private void observe() {
        proposals.observeCompletedCollections();
        service.observeAll();
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> run(PolicyProposalService.Answer answer) {
        assertTrue(answer.isOk(), () -> String.valueOf(answer.refusal()));
        return (Map<String, Object>) answer.body().get("cleanupRun");
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> list(Map<String, Object> run, String key) {
        return (List<Map<String, Object>>) run.get(key);
    }

    private String start() {
        return (String) run(service.create(ACTOR, current.metadata().id(), Map.of("flow", "CONSOLIDATION"))).get("runId");
    }

    private Map<String, Object> tick(String runId, Object... extra) {
        Map<String, Object> group = new java.util.LinkedHashMap<>();
        group.put("groupId", list(run(service.get(runId)), "groups").get(0).get("groupId"));
        for (int i = 0; i < extra.length; i += 2) group.put((String) extra[i], extra[i + 1]);
        return Map.of("stage", 1, "groups", List.of(group));
    }

    private String lastProposal(String runId) {
        return runs.find(runId).orElseThrow().steps().stream().filter(s -> "ACTION".equals(s.kind()))
                .reduce((first, second) -> second).orElseThrow().proposalId();
    }

    @SuppressWarnings("unchecked")
    private List<Map<String, Object>> items(String runId) {
        return (List<Map<String, Object>>) proposals.get(lastProposal(runId)).body().get("items");
    }

    @Test
    void theThreeStagesRunToVerifiedDeletionAndStageThreeIsPreparedByItself() {
        current = collected(0, members(1, true, 5));
        String runId = start();
        var listed = run(service.get(runId));
        assertEquals(null, listed.get("thresholdDays"));
        assertEquals(3, list(listed, "groups").get(0).get("groupSize"));
        run(service.approveStage(ACTOR, runId, tick(runId)));
        assertEquals(List.of("MERGE_RULES", "MERGE_RULES", "MERGE_RULES"),
                items(runId).stream().map(i -> i.get("optionKind")).toList());
        assertTrue(items(runId).stream().allMatch(i -> i.get("mergeShape") == null), "no pair shape for a group");

        current = collected(1, withNew(true, 5));
        observe();
        assertTrue(items(runId).stream().allMatch(i -> "MERGE_OBSERVED".equals(i.get("itemObservation"))));
        assertEquals("WAITING_PERIOD", run(service.get(runId)).get("phase"));

        current = collected(9, withNew(true, 5));
        var ready = run(service.get(runId));
        assertEquals("GATE_READY", ready.get("phase"));
        assertEquals(2, ready.get("gateStage"));
        run(service.approveStage(ACTOR, runId, Map.of("stage", 2)));
        assertEquals(List.of("DISABLE_RULE", "DISABLE_RULE", "DISABLE_RULE"),
                items(runId).stream().map(i -> i.get("optionKind")).toList());

        current = collected(10, withNew(false, 5));
        observe();
        assertEquals("STAGE_APPROVED", run(service.get(runId)).get("runState"));
        assertEquals(3, run(service.get(runId)).get("gateStage"));
        assertEquals("WAITING_PERIOD", run(service.get(runId)).get("phase"));

        current = collected(18, withNew(false, 5));
        observe();
        assertEquals(List.of("DELETE_RULE", "DELETE_RULE", "DELETE_RULE"),
                items(runId).stream().map(i -> i.get("optionKind")).toList(), "stage 3 is prepared without a new selection");
        Map<String, Object> block = service.reportBlock(lastProposal(runId)).orElseThrow();
        assertEquals(3, block.get("stage"));
        @SuppressWarnings("unchecked")
        var group = ((List<Map<String, Object>>) block.get("groups")).get(0);
        assertEquals("CREATED_OBSERVED", group.get("newRuleObservation"));
        assertEquals(3, ((List<?>) group.get("members")).size(), "the definitions stay for the rollback");

        current = collected(19, merged(1, "svc-http", "svc-https", "svc-alt"));
        observe();
        assertEquals("CLOSED_COMPLETE", run(service.get(runId)).get("runState"));
    }

    @Test
    void aNewHitOnOneMemberHoldsTheWholeGroup() {
        current = collected(0, members(1, true, 5));
        String runId = start();
        run(service.approveStage(ACTOR, runId, tick(runId)));
        current = collected(1, withNew(true, 5));
        observe();
        current = collected(9, withNew(true, 6));
        var gate = list(run(service.get(runId)), "gate");
        assertEquals(List.of("HOLD", "HOLD", "HOLD"), gate.stream().map(g -> g.get("result")).toList());
        assertEquals("NEW_HITS", gate.get(0).get("reason"));
        assertEquals("GROUP_HELD", gate.get(1).get("reason"));
        assertEquals("NOTHING_TO_APPROVE", service.approveStage(ACTOR, runId, Map.of("stage", 2)).refusal().code());
        run(service.approveStage(ACTOR, runId, Map.of("stage", 2, "overrides",
                List.of(Map.of("itemId", gate.get(0).get("itemId"), "reason", "checked with the rule owner")))));
        assertEquals(3, items(runId).size());
    }

    @Test
    void theNewRuleIsMatchedByContentAndPositionFailClosed() {
        current = collected(0, members(1, true, 0));
        String runId = start();
        run(service.approveStage(ACTOR, runId, tick(runId)));
        current = collected(9, members(1, true, 0));
        assertEquals("MERGED_RULE_NOT_OBSERVED", list(run(service.get(runId)), "gate").get(0).get("reason"));
        Rule[] old = members(1, true, 0);
        current = collected(10, old[0], old[1], old[2], merged(4, "svc-http", "svc-https", "svc-alt"));
        assertEquals("MERGED_RULE_DRIFTED", list(run(service.get(runId)), "gate").get(0).get("reason"), "below the members");
        current = collected(11, merged(1, "svc-http", "svc-https"), old[0], old[1], old[2]);
        assertEquals("MERGED_RULE_DRIFTED", list(run(service.get(runId)), "gate").get(0).get("reason"), "not the union");
    }

    @Test
    void aDroppedMemberIsLeftOutAndATooSmallGroupIsNotOffered() {
        current = collected(0, members(1, true, 0));
        String runId = start();
        assertEquals("CANDIDATE_NOT_OFFERED",
                service.approveStage(ACTOR, runId, tick(runId, "dropRuleIds", List.of("r2", "r3"))).refusal().code());
        run(service.approveStage(ACTOR, runId, tick(runId, "dropRuleIds", List.of("r3"), "name", "OBJ-RULE-CHOSEN")));
        assertEquals(List.of("r1", "r2"), items(runId).stream().map(i -> i.get("ruleId")).toList());
        @SuppressWarnings("unchecked")
        var group = ((List<Map<String, Object>>) service.reportBlock(lastProposal(runId)).orElseThrow().get("groups")).get(0);
        assertEquals("OBJ-RULE-CHOSEN", group.get("mergedRuleName"));
        assertEquals(2, group.get("groupSize"));
    }

    @Test
    void theAiviewProjectionWithholdsNamesAndText() {
        current = collected(0, members(1, true, 0));
        String runId = start();
        var names = new TopologyNamePseudonymizer(new byte[32]);
        String masked = String.valueOf(PolicyCleanupRunPrivacy.mask(run(service.get(runId)), "cleanupRun", names));
        assertFalse(masked.contains("OBJ-RULE-r1"));
        assertFalse(masked.contains("CHG-r1"));
        assertTrue(masked.contains("groupSize=3"));
        assertTrue(masked.contains("differingCell=service"));
        assertFalse(masked.contains("Withheld"), masked);
    }
}
