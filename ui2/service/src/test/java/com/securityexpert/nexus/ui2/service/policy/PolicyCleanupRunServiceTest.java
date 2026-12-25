package com.securityexpert.nexus.ui2.service.policy;

import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneCheckPointScopeTest.cp;
import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneCheckPointScopeTest.cpSnapshot;
import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneTest.cpSection;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.HitCounts;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Metadata;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule;

/**
 * Policy Insights cleanup workflows, delivery step 7 (design 2026-12-18 sections 3, 3.4 and 16): the unused-rule run (disable,
 * wait, delete) and the long-disabled run (one delete stage) end to end over stored synthetic collections. Nothing contacts a
 * device; every "change" is a later synthetic snapshot.
 */
class PolicyCleanupRunServiceTest {
    private static final Instant START = PolicyHygieneTest.NOW;
    private static final String ACTOR = "actor-admin";

    private final InMemoryPolicyProposalRepository ledger = new InMemoryPolicyProposalRepository();
    private final InMemoryPolicyCleanupRunRepository runs = new InMemoryPolicyCleanupRunRepository();
    private PolicySnapshot current;
    private final Map<String, PolicyInsights.DisabledFact> disabledFacts = new HashMap<>();
    private PolicyScheduleSettingsService.Cleanup settings = new PolicyScheduleSettingsService.Cleanup(7, true, 90);
    private final PolicyProposalService proposals = new PolicyProposalService(ledger, id -> Optional.ofNullable(current),
            Clock.fixed(START.plus(Duration.ofHours(1)), ZoneOffset.UTC));
    private final PolicyCleanupRunService service = new PolicyCleanupRunService(runs, proposals, ledger, evidence(), () -> settings,
            Clock.fixed(START.plus(Duration.ofHours(1)), ZoneOffset.UTC));

    private PolicyCleanupRunService.Evidence evidence() {
        return new PolicyCleanupRunService.Evidence() {
            @Override
            public Optional<PolicySnapshot> find(String policyId) {
                return Optional.ofNullable(current);
            }

            @Override
            public PolicyInsights.Report insights(PolicySnapshot snapshot, int days) {
                var hygiene = PolicyHygiene.analyze(snapshot, 90, PolicyHygieneTest.NOW, 250000);
                var union = PolicyUnionCover.analyze(snapshot, hygiene);
                var partial = PolicyPartialShadow.analyze(snapshot, hygiene, union);
                String observedFrom = START.minus(Duration.ofDays(200)).toString();
                Map<String, String> started = new HashMap<>();
                snapshot.sections().forEach(s -> s.rules().forEach(r -> started.put(r.id(), observedFrom)));
                return PolicyInsights.analyze(snapshot, hygiene, null, Map.of(), 90, union, partial, PolicyMerge.analyze(snapshot),
                        PolicyReorder.analyze(snapshot, partial), PolicyInsightsUnusedMemberFacts.Result.NONE, null, disabledFacts,
                        PolicyInsightsObservedNarrowerFacts.Result.NONE,
                        new PolicyObservationFacts.Result(true, true, observedFrom, started));
            }

            @Override
            public Map<String, String> logWords(String policyId, List<String> ruleIds) {
                return Map.of("r-logged", "SEEN_IN_LOGS");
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

    private static Rule withHits(Rule rule, Long hits, String lastHit) {
        return rule.withHitCounts(new HitCounts(hits, null, lastHit, "mds", START.toString(), hits != null && hits == 0 ? "zero" : null, List.of()));
    }

    private static Rule enabled(Rule r, boolean enabled) {
        return new Rule(r.id(), r.uuid(), r.number(), r.name(), enabled, r.source(), r.destination(), r.service(), r.application(),
                r.action(), r.log(), r.comment(), r.extras(), r.hitCounts());
    }

    private static Rule unused(String id, int number) {
        return withHits(cp(id, number, "Accept", "host", "any"), 0L, null);
    }

    private static Rule busy() {
        return withHits(cp("r-busy", 9, "Accept", "net", "any"), 40L, START.minus(Duration.ofDays(1)).toString());
    }

    /** A complete collection {@code days} after the first one. */
    private static PolicySnapshot collected(int days, Rule... rules) {
        PolicySnapshot base = cpSnapshot(cpSection("s1", null, rules));
        Metadata m = base.metadata();
        return new PolicySnapshot(new Metadata(m.id(), m.sourceId(), m.sourceName(), m.vendor(), m.containerId(), m.containerName(),
                m.name(), START.plus(Duration.ofDays(days)).toString(), m.artefactRef(), m.targets()), base.sections(), base.objects());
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

    private String start(String flow) {
        return (String) run(service.create(ACTOR, current.metadata().id(), Map.of("flow", flow))).get("runId");
    }

    private Map<String, Object> approveFirst(String runId, String option, String... ruleIds) {
        List<Object> selections = java.util.Arrays.stream(ruleIds)
                .<Object>map(id -> Map.of("ruleId", id, "option", option)).toList();
        return run(service.approveStage(ACTOR, runId, Map.of("stage", 1, "selections", selections)));
    }

    @Test
    void anUnusedRuleIsDisabledThenGatedThenDeletedAndTheRunCloses() {
        current = collected(0, unused("r-idle", 1), unused("r-logged", 2), busy());
        String runId = start("UNUSED");
        var candidates = list(run(service.get(runId)), "candidates");
        assertEquals(List.of("r-idle", "r-logged"), candidates.stream().map(c -> c.get("ruleId")).toList());
        assertEquals(false, candidates.get(0).get("preselected"), "a rule with no hit recorded is never pre-selected (PO 2026-12-23)");
        assertTrue(((List<?>) candidates.get(0).get("warnings")).contains("NO_HIT_RECORDED"));
        assertEquals(false, candidates.get(1).get("preselected"), "a rule seen in traffic logs is warned about, not pre-selected");
        assertEquals("DISABLE_RULE", candidates.get(0).get("defaultOption"));

        assertEquals("WAITING_OBSERVATION", approveFirst(runId, "DISABLE_RULE", "r-idle").get("phase"));

        current = collected(1, enabled(unused("r-idle", 1), false), unused("r-logged", 2), busy());
        observe();
        var waiting = run(service.get(runId));
        assertEquals("WAITING_PERIOD", waiting.get("phase"));
        assertEquals("WAITING_PERIOD", list(waiting, "gate").get(0).get("reason"));

        current = collected(9, enabled(unused("r-idle", 1), false), unused("r-logged", 2), busy());
        var ready = run(service.get(runId));
        assertEquals("GATE_READY", ready.get("phase"));
        assertEquals("PASS", list(ready, "gate").get(0).get("result"));

        run(service.approveStage(ACTOR, runId, Map.of("stage", 2)));
        assertFalse(service.approveStage(ACTOR, runId, Map.of("stage", 2)).isOk(), "a stage is approved once");

        current = collected(10, unused("r-logged", 2), busy());
        observe();
        assertEquals("CLOSED_COMPLETE", run(service.get(runId)).get("runState"));
        assertEquals("Final report", service.reportBlock(lastProposal(runId)).orElseThrow().get("label"));
    }

    @Test
    void aRuleWithAnOldLastHitIsPreSelectedAndSaysWhyItIsOffered() {
        String last = START.minus(Duration.ofDays(400)).toString();
        current = collected(0, unused("r-nohit", 1), withHits(cp("r-old", 2, "Accept", "net", "any"), 3L, last), busy());
        var candidates = list(run(service.get(start("UNUSED"))), "candidates");
        assertEquals(List.of("r-nohit", "r-old"), candidates.stream().map(c -> c.get("ruleId")).toList());
        assertEquals(false, candidates.get(0).get("preselected"));
        assertEquals(true, candidates.get(1).get("preselected"));
        assertEquals("VENDOR_LAST_HIT", candidates.get(1).get("unusedBasis"));
        assertEquals(last, candidates.get(1).get("lastHit"));
        assertFalse(((List<?>) candidates.get(1).get("warnings")).contains("NO_HIT_RECORDED"));
    }

    @Test
    void aRuleChangedTenDaysAgoIsMarkedAndNotPreSelected() {
        String last = START.minus(Duration.ofDays(400)).toString();
        Rule changed = PolicyHygieneTest.edit(cp("r-new", 1, "Accept", "net", "any"), PolicyHygieneTest.cell("net"),
                Map.of("last-modified", List.of(START.minus(Duration.ofDays(10)).toString())));
        current = collected(0, withHits(changed, 3L, last), busy());
        var candidate = list(run(service.get(start("UNUSED"))), "candidates").get(0);
        assertEquals("r-new", candidate.get("ruleId"));
        assertEquals("CHANGED_30", candidate.get("recentMark"));
        assertEquals(false, candidate.get("preselected"), "a rule changed within 90 days is not a removal candidate yet");
        assertTrue(((List<?>) candidate.get("warnings")).contains("RECENTLY_ADDED_OR_CHANGED"));
    }

    private String lastProposal(String runId) {
        return runs.find(runId).orElseThrow().steps().stream().filter(s -> "ACTION".equals(s.kind()))
                .reduce((first, second) -> second).orElseThrow().proposalId();
    }

    @Test
    void aNewHitHoldsTheRuleUntilItIsOverriddenWithAReason() {
        current = collected(0, unused("r-idle", 1), busy());
        String runId = start("UNUSED");
        approveFirst(runId, "DISABLE_RULE", "r-idle");
        current = collected(1, enabled(unused("r-idle", 1), false), busy());
        observe();
        Rule hit = enabled(withHits(cp("r-idle", 1, "Accept", "host", "any"), 3L, START.plus(Duration.ofDays(5)).toString()), false);
        current = collected(9, hit, busy());
        var gate = list(run(service.get(runId)), "gate").get(0);
        assertEquals("HOLD", gate.get("result"));
        assertEquals("NEW_HITS", gate.get("reason"));
        assertEquals("NOTHING_TO_APPROVE", service.approveStage(ACTOR, runId, Map.of("stage", 2)).refusal().code());
        assertEquals("OVERRIDE_REASON_REQUIRED", service.approveStage(ACTOR, runId,
                Map.of("stage", 2, "overrides", List.of(Map.of("itemId", gate.get("itemId"), "reason", "short")))).refusal().code());
        run(service.approveStage(ACTOR, runId, Map.of("stage", 2, "overrides",
                List.of(Map.of("itemId", gate.get("itemId"), "reason", "confirmed with the rule owner")))));
        Map<String, Object> block = service.reportBlock(lastProposal(runId)).orElseThrow();
        assertEquals(1, block.get("overridden"));
        assertEquals("Report.2", block.get("label"));
        assertEquals(PolicyCleanupRunService.W0_STATEMENT, block.get("statement"));
    }

    @Test
    void theThresholdFloorTheFeatureSwitchAndUnknownRulesAreRefused() {
        current = collected(0, unused("r-idle", 1), busy());
        String policy = current.metadata().id();
        assertEquals("THRESHOLD_BELOW_MINIMUM",
                service.create(ACTOR, policy, Map.of("flow", "UNUSED", "thresholdDays", 30)).refusal().code());
        settings = new PolicyScheduleSettingsService.Cleanup(7, false, 90);
        assertEquals("FLOW_DISABLED", service.create(ACTOR, policy, Map.of("flow", "LONG_DISABLED")).refusal().code());
        String runId = start("UNUSED");
        assertEquals("CANDIDATE_NOT_OFFERED", service.approveStage(ACTOR, runId,
                Map.of("stage", 1, "selections", List.of(Map.of("ruleId", "r-busy", "option", "DISABLE_RULE")))).refusal().code());
        assertEquals("CLOSE_REASON_REQUIRED", service.close(ACTOR, runId, Map.of()).refusal().code());
        assertEquals("CANCELLED", run(service.close(ACTOR, runId, Map.of("reason", "started for the wrong policy"))).get("runState"));
    }

    @Test
    void longDisabledRulesAreOfferedByObservedAgeAndDeletedInOneStage() {
        current = collected(0, enabled(unused("r-old", 1), false), enabled(unused("r-young", 2), false),
                enabled(unused("r-first", 3), false), enabled(unused("r-none", 4), false), busy());
        fact("r-old", "OBSERVED", 120L);
        fact("r-young", "OBSERVED", 30L);
        fact("r-first", "FIRST_COLLECTION", null);
        fact("r-none", "UNKNOWN", null);
        String runId = start("LONG_DISABLED");
        var run = run(service.get(runId));
        var candidates = list(run, "candidates");
        assertEquals(List.of("r-old", "r-first"), candidates.stream().map(c -> c.get("ruleId")).toList());
        assertEquals(true, candidates.get(0).get("preselected"));
        assertEquals(false, candidates.get(1).get("preselected"));
        Map<String, Object> excluded = new LinkedHashMap<>();
        excluded.put("YOUNGER_THAN_THRESHOLD", 1);
        excluded.put("DISABLED_SINCE_UNKNOWN", 1);
        assertEquals(excluded, run.get("excluded"));

        approveFirst(runId, "DELETE_RULE", "r-old");
        current = collected(1, enabled(unused("r-young", 2), false), busy());
        observe();
        assertEquals("CLOSED_COMPLETE", run(service.get(runId)).get("runState"));
    }

    private void fact(String ruleId, String state, Long days) {
        disabledFacts.put(ruleId, new PolicyInsights.DisabledFact(state, days == null ? null : START.minus(Duration.ofDays(days)).toString(),
                days, null, null, "UNKNOWN", null, null));
    }
}
