package com.securityexpert.nexus.ui2.service.policy;

import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneCheckPointScopeTest.cp;
import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneCheckPointScopeTest.cpObjects;
import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneCheckPointScopeTest.cpSnapshot;
import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneTest.cpSection;
import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneTest.edit;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.policy.PolicySchedule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Cell;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.HitCounts;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Metadata;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.PolicyObject;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule;

/**
 * Policy Insights cleanup workflows, delivery step 8 (design 2026-12-18 sections 5, 9 and 16): the timed-rule run and the
 * shadowed-rule run over stored synthetic collections. Nothing contacts a device; every "change" is a later synthetic snapshot.
 */
class PolicyCleanupRunStep8Test {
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
                var hygiene = PolicyHygiene.analyze(snapshot, 90, START, 250000);
                var union = PolicyUnionCover.analyze(snapshot, hygiene);
                var partial = PolicyPartialShadow.analyze(snapshot, hygiene, union);
                return PolicyInsights.analyze(snapshot, hygiene, null, Map.of(), 90, union, partial);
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

    private static Rule withHits(Rule rule, long hits, String lastHit) {
        return rule.withHitCounts(new HitCounts(hits, null, lastHit, "mds", START.toString(), hits == 0 ? "zero" : null, List.of()));
    }

    private static Rule enabled(Rule r, boolean enabled) {
        return new Rule(r.id(), r.uuid(), r.number(), r.name(), enabled, r.source(), r.destination(), r.service(), r.application(),
                r.action(), r.log(), r.comment(), r.extras(), r.hitCounts());
    }

    private static Rule numbered(Rule r, int number) {
        return new Rule(r.id(), r.uuid(), number, r.name(), r.enabled(), r.source(), r.destination(), r.service(), r.application(),
                r.action(), r.log(), r.comment(), r.extras(), r.hitCounts());
    }

    private static PolicySnapshot collected(int days, Map<String, PolicyObject> objects, Rule... rules) {
        PolicySnapshot base = cpSnapshot(cpSection("s1", null, rules));
        Metadata m = base.metadata();
        return new PolicySnapshot(new Metadata(m.id(), m.sourceId(), m.sourceName(), m.vendor(), m.containerId(), m.containerName(),
                m.name(), START.plus(Duration.ofDays(days)).toString(), m.artefactRef(), m.targets()), base.sections(), objects);
    }

    private static PolicyObject time(String id, Integer endsInDays) {
        String end = endsInDays == null ? null : START.plus(Duration.ofDays(endsInDays)).toString().substring(0, 16);
        List<PolicySchedule.Window> hours = endsInDays == null
                ? List.of(new PolicySchedule.Window(List.of(1, 2), List.of(), "08:00", "18:00")) : List.of();
        return new PolicyObject(id, "OBJ-TIME-" + id, "time", List.of(), List.of(), "RESOLVED",
                new PolicySchedule(endsInDays == null ? "recurring" : "one-time", endsInDays == null ? null : "2026-01-01T00:00", end,
                        hours, "UTC", true));
    }

    private static Map<String, PolicyObject> timedObjects() {
        Map<String, PolicyObject> objects = new HashMap<>(cpObjects());
        objects.put("t-ended", time("t-ended", -3));
        objects.put("t-soon", time("t-soon", 5));
        objects.put("t-later", time("t-later", 60));
        objects.put("t-open", time("t-open", null));
        return objects;
    }

    private static Rule timedRule(String id, int number, String schedule) {
        Rule r = cp(id, number, "Accept", "host", "any");
        return withHits(edit(r, r.source(), Map.of("time", List.of(schedule))), 0, null);
    }

    private static Rule[] timedRules(boolean expiredEnabled) {
        return new Rule[] { timedRule("r-open", 1, "t-open"), timedRule("r-later", 2, "t-later"), timedRule("r-soon", 3, "t-soon"),
                enabled(timedRule("r-ended", 4, "t-ended"), expiredEnabled) };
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

    private static Map<String, Object> candidate(Map<String, Object> run, String ruleId) {
        return list(run, "candidates").stream().filter(c -> ruleId.equals(c.get("ruleId"))).findFirst().orElseThrow();
    }

    private String start(Map<String, Object> body) {
        return (String) run(service.create(ACTOR, current.metadata().id(), body)).get("runId");
    }

    private String lastProposal(String runId) {
        return runs.find(runId).orElseThrow().steps().stream().filter(s -> "ACTION".equals(s.kind()))
                .reduce((first, second) -> second).orElseThrow().proposalId();
    }

    @Test
    void timedRulesAreListedBySubKindAndOnlyExpiredOnesArePreselected() {
        current = collected(0, timedObjects(), timedRules(true));
        var listed = run(service.get(start(Map.of("flow", "TIMED"))));
        assertEquals(14, listed.get("thresholdDays"));
        assertEquals(List.of("r-ended", "r-soon", "r-open", "r-later").stream().sorted().toList(),
                list(listed, "candidates").stream().map(c -> String.valueOf(c.get("ruleId"))).sorted().toList());
        assertEquals("r-ended", list(listed, "candidates").get(0).get("ruleId"));
        assertEquals(true, candidate(listed, "r-ended").get("preselected"));
        assertEquals("DISABLE_RULE", candidate(listed, "r-ended").get("defaultOption"));
        assertEquals("EXPIRING_14D", candidate(listed, "r-soon").get("scheduleSubKind"));
        assertEquals(List.of("SCHEDULE_NOT_ENDED"), candidate(listed, "r-soon").get("warnings"));
        assertEquals(false, candidate(listed, "r-soon").get("preselected"));
        assertEquals("BOUNDED", candidate(listed, "r-later").get("scheduleSubKind"));
        assertEquals("OPEN_ENDED_RECURRING", candidate(listed, "r-open").get("scheduleSubKind"));

        var paged = run(service.get((String) listed.get("runId"),
                new PolicyCleanupRunService.Page(1, 2, "", "none", true, false)));
        assertEquals(4, paged.get("candidatesFiltered"), "the last-hit filter belongs to unused runs only");
        assertEquals(list(listed, "candidates").subList(1, 3), list(paged, "candidates"), "the schedule order is kept");
        assertEquals(Map.of("EXPIRED", 1, "EXPIRING_14D", 1, "BOUNDED", 1, "OPEN_ENDED_RECURRING", 1),
                paged.get("candidatesBySubKind"), "counted over all candidates, not over the page");
        assertEquals(List.of("r-ended"), list(paged, "preselectedCandidates").stream().map(c -> c.get("ruleId")).toList());

        var wider = run(service.get(start(Map.of("flow", "TIMED", "thresholdDays", 90))));
        assertEquals("EXPIRING_14D", candidate(wider, "r-later").get("scheduleSubKind"), "the run's own horizon decides");
        assertEquals("CLEANUP_THRESHOLD_INVALID", service.create(ACTOR, current.metadata().id(),
                Map.of("flow", "TIMED", "thresholdDays", 91)).refusal().code());
    }

    @Test
    void anExpiredRuleIsDisabledGatedAndDeletedAndExtendIsNeverAnOption() {
        current = collected(0, timedObjects(), timedRules(true));
        String runId = start(Map.of("flow", "TIMED"));
        assertEquals("CLEANUP_SELECTION_INVALID", service.approveStage(ACTOR, runId,
                Map.of("stage", 1, "selections", List.of(Map.of("ruleId", "r-ended", "option", "EXTEND_SCHEDULE")))).refusal().code());
        run(service.approveStage(ACTOR, runId, Map.of("stage", 1, "selections", List.of(Map.of("ruleId", "r-ended")))));
        current = collected(1, timedObjects(), timedRules(false));
        observe();
        current = collected(9, timedObjects(), timedRules(false));
        var ready = run(service.get(runId));
        assertEquals("GATE_READY", ready.get("phase"));
        run(service.approveStage(ACTOR, runId, Map.of("stage", 2)));
        Map<String, Object> block = service.reportBlock(lastProposal(runId)).orElseThrow();
        assertEquals("TIMED", block.get("flow"));
        current = collected(10, timedObjects(), timedRule("r-open", 1, "t-open"), timedRule("r-later", 2, "t-later"),
                timedRule("r-soon", 3, "t-soon"));
        observe();
        assertEquals("CLOSED_COMPLETE", run(service.get(runId)).get("runState"));
    }

    private static Rule broad() {
        return withHits(cp("r-broad", 1, "Accept", "net", "any"), 40, START.minus(Duration.ofDays(1)).toString());
    }

    private static Rule redundant(long hits, int number) {
        return withHits(cp("r-redundant", number, "Accept", "host", "any"), hits, null);
    }

    private static Rule conflict(long hits, int number) {
        return withHits(cp("r-conflict", number, "Drop", "host", "any"), hits, null);
    }

    @Test
    void aShadowedRuleDefaultsByCategoryAndAHitRuleNeedsAReason() {
        current = collected(0, cpObjects(), broad(), redundant(0, 2), conflict(3, 3));
        String runId = start(Map.of("flow", "SHADOWED", "thresholdDays", 30));
        var listed = run(service.get(runId));
        assertEquals(null, listed.get("thresholdDays"), "a shadowed run has no age threshold");
        var redundant = candidate(listed, "r-redundant");
        assertEquals("REDUNDANT", redundant.get("category"));
        assertEquals("DELETE_RULE", redundant.get("defaultOption"));
        assertEquals(true, redundant.get("preselected"));
        assertEquals("r-broad", redundant.get("moveTargetRuleId"));
        var conflict = candidate(listed, "r-conflict");
        assertEquals("CONFLICT", conflict.get("category"));
        assertEquals("DISABLE_RULE", conflict.get("defaultOption"));
        assertEquals(List.of("CONFLICT_INTENT", "SHADOWED_BUT_HIT"), conflict.get("warnings"));
        assertEquals(false, conflict.get("preselected"));
        assertEquals("OVERRIDE_REASON_REQUIRED", service.approveStage(ACTOR, runId,
                Map.of("stage", 1, "selections", List.of(Map.of("ruleId", "r-conflict", "option", "DISABLE_RULE")))).refusal().code());
        var second = run(service.get(runId, new PolicyCleanupRunService.Page(1, 1, "", null, true, false)));
        assertEquals(2, second.get("candidatesTotal"));
        assertEquals(List.of(conflict), list(second, "candidates"));
        assertEquals(null, second.get("candidatesNoHit"));
        assertEquals(List.of(redundant), list(second, "preselectedCandidates"));
    }

    @Test
    void deleteDisableAndGateHoldOnAShadowedRuleThatStartsToHit() {
        current = collected(0, cpObjects(), broad(), redundant(0, 2), conflict(0, 3));
        String runId = start(Map.of("flow", "SHADOWED"));
        run(service.approveStage(ACTOR, runId, Map.of("stage", 1, "selections",
                List.of(Map.of("ruleId", "r-redundant"), Map.of("ruleId", "r-conflict")))));
        current = collected(1, cpObjects(), broad(), enabled(conflict(0, 2), false));
        observe();
        current = collected(9, cpObjects(), broad(), enabled(conflict(2, 2), false));
        var gate = list(run(service.get(runId)), "gate").get(0);
        assertEquals("HOLD", gate.get("result"));
        assertEquals("SHADOWED_BUT_HIT", gate.get("reason"));
        current = collected(10, cpObjects(), broad(), enabled(conflict(0, 2), false));
        run(service.approveStage(ACTOR, runId, Map.of("stage", 2)));
        current = collected(11, cpObjects(), broad());
        observe();
        assertEquals("CLOSED_COMPLETE", run(service.get(runId)).get("runState"));
    }

    @Test
    void aMoveIsVerifiedByObservationAloneAndHasNoSecondStage() {
        current = collected(0, cpObjects(), broad(), conflict(0, 2));
        String runId = start(Map.of("flow", "SHADOWED"));
        run(service.approveStage(ACTOR, runId, Map.of("stage", 1, "selections",
                List.of(Map.of("ruleId", "r-conflict", "option", "REORDER_RULE")))));
        assertEquals(false, service.reportBlock(lastProposal(runId)).orElseThrow().get("hasNextStage"));
        current = collected(1, cpObjects(), numbered(conflict(0, 2), 1), numbered(broad(), 2));
        observe();
        assertEquals("CLOSED_COMPLETE", run(service.get(runId)).get("runState"));
    }

    @Test
    void aPartlyShadowedMoveCarriesTheStackedPreview() {
        Map<String, PolicyObject> objects = new HashMap<>(cpObjects());
        objects.put("other", PolicyHygieneTest.object("other", "address", "ipv4-address: 198.51.100.8"));
        Rule part = cp("r-part", 2, "Accept", "host", "any");
        current = collected(0, objects, broad(), withHits(edit(part, new Cell(List.of("host", "other"), false), Map.of()), 4,
                START.minus(Duration.ofDays(2)).toString()));
        String runId = start(Map.of("flow", "SHADOWED"));
        var candidate = candidate(run(service.get(runId)), "r-part");
        assertEquals("PARTIAL", candidate.get("category"));
        assertEquals("DISABLE_RULE", candidate.get("defaultOption"));
        assertEquals(List.of("PARTIAL_OVERLAP"), candidate.get("warnings"), "hits on a partly shadowed rule are expected");
        run(service.approveStage(ACTOR, runId, Map.of("stage", 1, "selections",
                List.of(Map.of("ruleId", "r-part", "option", "REORDER_RULE")))));
        Map<?, ?> preview = (Map<?, ?>) service.reportBlock(lastProposal(runId)).orElseThrow().get("movePreview");
        assertEquals(1, preview.get("moves"));
        assertEquals(0, preview.get("notProven"));
    }
}
