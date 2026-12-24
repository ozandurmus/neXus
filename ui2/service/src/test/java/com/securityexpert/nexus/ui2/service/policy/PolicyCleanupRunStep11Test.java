package com.securityexpert.nexus.ui2.service.policy;

import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneTest.cell;
import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneTest.cpSection;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Cell;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.HitCounts;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Metadata;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;

/**
 * Policy Insights cleanup workflows, delivery step 11 (design 2026-12-18 sections 8, 12.3 and 16): member removal and
 * catch-all narrowing runs over stored synthetic collections and synthetic ledger findings. Nothing contacts a device.
 */
class PolicyCleanupRunStep11Test {
    private static final Instant START = PolicyHygieneTest.NOW;
    private static final String ACTOR = "actor-admin";

    private final InMemoryPolicyProposalRepository ledger = new InMemoryPolicyProposalRepository();
    private final InMemoryPolicyCleanupRunRepository runs = new InMemoryPolicyCleanupRunRepository();
    private PolicySnapshot current;
    private final List<PolicyInsights.Insight> insights = new ArrayList<>();
    private PolicyCleanupGate.Traffic traffic;
    private PolicyCleanupObjects.Scope scope;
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
                return new PolicyInsights.Report(null, List.copyOf(insights), Map.of(), Map.of(), true, null, null, null, null,
                        null, List.of(), null, Map.of());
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

            @Override
            public List<PolicyCleanupObjects.ScopeRef> objectScopes(PolicySnapshot snapshot) {
                return scope == null ? List.of() : List.of(new PolicyCleanupObjects.ScopeRef(scope.vendor(), scope.sourceId(),
                        scope.containerId(), scope.kind(), scope.name()));
            }

            @Override
            public Optional<PolicyCleanupObjects.Scope> objectScope(String vendor, String sourceId, String containerId) {
                return Optional.ofNullable(scope);
            }

            @Override
            public Map<String, PolicyCleanupGate.Traffic> traffic(String policyId, List<String> ruleIds) {
                Map<String, PolicyCleanupGate.Traffic> out = new HashMap<>();
                if (traffic != null) ruleIds.forEach(id -> out.put(id, traffic));
                return out;
            }
        };
    }

    private static PolicySnapshot collected(int days, Rule... rules) {
        PolicySnapshot base = PolicyHygieneTest.sections("CP", cpSection("s1", null, rules));
        Metadata m = base.metadata();
        return new PolicySnapshot(new Metadata(m.id(), m.sourceId(), m.sourceName(), m.vendor(), m.containerId(), m.containerName(),
                m.name(), START.plus(Duration.ofDays(days)).toString(), m.artefactRef(), m.targets()), base.sections(),
                PolicyHygieneTest.objects(), base.failures());
    }

    private static Rule rule(String id, int number, List<String> source) {
        return new Rule(id, "uuid-" + id, number, "OBJ-RULE-" + id, true, new Cell(source, false), cell("any"), cell("port"),
                cell("any"), "Accept", "Log", "", Map.of(),
                new HitCounts(5L, null, null, "mds", START.toString(), null, List.of()));
    }

    private static PolicyInsights.Insight insight(String type, String ruleId, List<String> objects, Map<String, Object> counter) {
        return new PolicyInsights.Insight("insight-" + type + ruleId, type, "SUPPORTED", "package",
                List.of(new PolicyInsights.RuleRef(ruleId, 1, "OBJ-RULE-" + ruleId, "subject")), objects, "SUPPORTED", "none",
                List.of(), List.of(), counter);
    }

    private static PolicyInsights.Insight unseen(String ruleId, String objectId) {
        return insight("I13", ruleId, List.of(objectId),
                Map.of("dimension", "source", "coveredDays", 90, "notSeenCoveredDays", 90));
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

    private static Map<String, Object> select(String ruleId, String option) {
        return Map.of("stage", 1, "selections", List.of(Map.of("ruleId", ruleId, "option", option)));
    }

    @Test
    void theUnseenMemberIsOfferedAndItsRemovalIsVerifiedByALaterCollection() {
        current = collected(0, rule("r1", 1, List.of("host", "net")));
        insights.add(unseen("r1", "net"));
        String runId = start("LOG_FINDINGS");
        Map<String, Object> offered = list(run(service.get(runId)), "logCandidates").get(0);
        assertEquals("r1", offered.get("ruleId"));
        assertEquals("net", list(offered, "members").get(0).get("memberId"));

        run(service.approveStage(ACTOR, runId, select("r1", "REMOVE_MEMBER")));
        assertEquals("STAGE_APPROVED", run(service.get(runId)).get("runState"));

        current = collected(1, rule("r1", 1, List.of("host")));
        observe();
        assertEquals("CLOSED_COMPLETE", run(service.get(runId)).get("runState"));
    }

    @Test
    void theLastMemberOfACellIsNeverOffered() {
        current = collected(0, rule("r1", 1, List.of("host", "net")));
        insights.add(unseen("r1", "host"));
        insights.add(unseen("r1", "net"));
        String runId = start("LOG_FINDINGS");
        assertTrue(list(run(service.get(runId)), "logCandidates").isEmpty());
        assertEquals(Map.of("LAST_MEMBER", 1), run(service.get(runId)).get("excluded"));
        PolicyProposalService.Answer refused = service.approveStage(ACTOR, runId, select("r1", "REMOVE_MEMBER"));
        assertFalse(refused.isOk());
    }

    @Test
    void theRunOnlyOptionsAreRefusedOnAnOrdinaryProposal() {
        current = collected(0, rule("r1", 1, List.of("host", "net")));
        PolicyProposalService.Answer refused = proposals.proposeAndApprove(ACTOR, current.metadata().id(), Map.of("items",
                List.of(Map.of("ruleKey", "r1", "findingQueue", "broad", "insightType", "I13", "evidenceGrade", "SUPPORTED",
                        "evidenceCodes", List.of(), "optionKind", "REMOVE_MEMBER", "effect", "BEHAVIOUR_MAY_CHANGE"))));
        assertFalse(refused.isOk());
    }

    @Test
    void narrowingIsLockedUntilTheUsageLedgerIsValidated() {
        current = collected(0, rule("r1", 1, List.of("any")));
        PolicyProposalService.Answer refused = service.create(ACTOR, current.metadata().id(), Map.of("flow", "NARROWING"));
        assertFalse(refused.isOk());
        assertTrue(String.valueOf(refused.refusal()).contains("LEDGER_NOT_VALIDATED"), String.valueOf(refused.refusal()));
    }

    private String narrowed() {
        service.allowNarrowing(true);
        current = collected(0, rule("r1", 1, List.of("any")));
        insights.add(insight("I14", "r1", List.of(), Map.of("observedDays", 90, "narrowTo",
                Map.of("source", Map.of("objectIds", List.of(), "entries", List.of("192.0.2.0/24"))))));
        String runId = start("NARROWING");
        assertEquals("r1", list(run(service.get(runId)), "narrowCandidates").get(0).get("ruleId"));
        // The stubbed insight carries no flag: missing means warn.
        assertEquals(true, list(run(service.get(runId)), "narrowCandidates").get(0).get("mayAllowUnobserved"));
        run(service.approveStage(ACTOR, runId, select("r1", "NARROW_RULE")));
        // The administrator writes the narrower rule directly above the broad one.
        current = collected(1, rule("r-new", 1, List.of("net")), rule("r1", 2, List.of("any")));
        observe();
        current = collected(10, rule("r-new", 1, List.of("net")), rule("r1", 2, List.of("any")));
        return runId;
    }

    private Map<String, Object> gate(String runId) {
        return list(run(service.get(runId)), "gate").get(0);
    }

    @Test
    void theBroadRuleIsDisabledOnlyWhenTheLogsCoverTheWaitAndShowNoNewFlow() {
        String runId = narrowed();
        assertEquals("LOGS_UNKNOWN", gate(runId).get("reason"));

        LocalDate covered = LocalDate.ofInstant(START.plus(Duration.ofDays(30)), ZoneOffset.UTC);
        traffic = new PolicyCleanupGate.Traffic(START.plus(Duration.ofDays(5)), covered);
        assertEquals("NEW_LOGGED_FLOWS", gate(runId).get("reason"));

        traffic = new PolicyCleanupGate.Traffic(null, LocalDate.ofInstant(START.plus(Duration.ofDays(2)), ZoneOffset.UTC));
        assertEquals("LOGS_NOT_COVERING_WAIT", gate(runId).get("reason"));

        traffic = new PolicyCleanupGate.Traffic(null, covered);
        assertEquals("PASS", gate(runId).get("result"), () -> String.valueOf(gate(runId)));
    }

    private PolicyCleanupObjects.Scope scope(int days, boolean present, boolean referenced) {
        Metadata m = current.metadata();
        Map<String, PolicyCleanupObjects.Obj> objects = present ? Map.of("net", new PolicyCleanupObjects.Obj("net", "OBJ-TEST-net",
                "address", "0".repeat(64), "SUPPORTED", 0, 0, List.of())) : Map.of();
        return new PolicyCleanupObjects.Scope("scope-1", m.vendor(), m.sourceId(), m.containerId(), "domain", "DOM-TANGO-01",
                START.plus(Duration.ofDays(days)), true, objects, present && !referenced ? List.of("net") : List.of(), List.of(),
                Map.of(), List.of(), 1, Map.of());
    }

    @Test
    void theObjectIsDeletedOnlyOnceNothingRefersToIt() {
        current = collected(0, rule("r1", 1, List.of("host", "net")));
        insights.add(unseen("r1", "net"));
        insights.add(insight("I11", "r1", List.of("net"), Map.of("source", "ledger")));
        scope = scope(0, true, true);
        String runId = start("LOG_FINDINGS");
        run(service.approveStage(ACTOR, runId, Map.of("stage", 1, "selections",
                List.of(Map.of("ruleId", "r1", "option", "REMOVE_MEMBER")), "objectIds", List.of("net"))));

        current = collected(1, rule("r1", 1, List.of("host")));
        scope = scope(1, true, true);
        observe();
        assertEquals("STILL_REFERENCED", gate(runId).get("reason"));
        assertFalse(service.approveStage(ACTOR, runId, Map.of("stage", 2)).isOk());

        scope = scope(2, true, false);
        assertEquals("PASS", gate(runId).get("result"), () -> String.valueOf(gate(runId)));
        run(service.approveStage(ACTOR, runId, Map.of("stage", 2)));

        scope = scope(3, false, false);
        observe();
        assertEquals("CLOSED_COMPLETE", run(service.get(runId)).get("runState"));
    }

    @Test
    void aLedgerRunKeepsItsStepShapes() {
        String runId = narrowed();
        String steps = runs.runs.get(runId).steps().stream().map(s -> s.detailJson()).collect(java.util.stream.Collectors.joining());
        assertTrue(steps.contains("\"cells\":{\"source\":{"), steps);
        assertTrue(steps.contains("\"created\":[{\"group\":1,\"observation\":\"CREATED_OBSERVED\",\"observedAt\":"), steps);
        assertFalse(steps.contains("\"planned\"") || steps.contains("\"rules\"") || steps.contains("narrowingSource"), steps);
    }

    @Test
    void theBroadRuleIsDisabledAndThenDeleted() {
        String runId = narrowed();
        traffic = new PolicyCleanupGate.Traffic(null, LocalDate.ofInstant(START.plus(Duration.ofDays(60)), ZoneOffset.UTC));
        run(service.approveStage(ACTOR, runId, Map.of("stage", 2)));

        Rule broad = rule("r1", 2, List.of("any"));
        Rule disabled = new Rule(broad.id(), broad.uuid(), broad.number(), broad.name(), false, broad.source(), broad.destination(),
                broad.service(), broad.application(), broad.action(), broad.log(), broad.comment(), broad.extras(), broad.hitCounts());
        current = collected(11, rule("r-new", 1, List.of("net")), disabled);
        observe();
        current = collected(30, rule("r-new", 1, List.of("net")), disabled);
        assertEquals("PASS", gate(runId).get("result"), () -> String.valueOf(gate(runId)));
        run(service.approveStage(ACTOR, runId, Map.of("stage", 3)));

        current = collected(31, rule("r-new", 1, List.of("net")));
        observe();
        assertEquals("CLOSED_COMPLETE", run(service.get(runId)).get("runState"));
    }

    @Test
    void theMaskedViewWithholdsListedAddressesAndRealNames() {
        service.allowNarrowing(true);
        current = collected(0, rule("r1", 1, List.of("any")));
        insights.add(insight("I14", "r1", List.of(), Map.of("observedDays", 90, "narrowTo",
                Map.of("source", Map.of("objectIds", List.of("host"), "entries", List.of("192.0.2.0/24"))))));
        String runId = start("NARROWING");
        String masked = String.valueOf(PolicyCleanupRunPrivacy.mask(run(service.get(runId)), "cleanupRun",
                new TopologyNamePseudonymizer(new byte[32])));
        assertFalse(masked.contains("192.0.2."), masked);
        assertFalse(masked.contains("OBJ-TEST-host"), masked);
        assertFalse(masked.contains("OBJ-RULE-r1"), masked);
    }
}
