package com.securityexpert.nexus.ui2.service.policy;

import static com.securityexpert.nexus.ui2.policy.PolicySnapshot.ref;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.jobs.policy.CpPolicyGates;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyProposalRepository.ItemRow;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyProposalRepository.Proposal;
import com.securityexpert.nexus.ui2.policy.CpObjectInventory;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Cell;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Metadata;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Section;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;

/**
 * Policy Insights cleanup workflows, delivery step 10 (design 2026-12-18 sections 7, 12.2 and 16): the unused-object cascade and
 * the duplicate-object replace-then-delete run end to end over stored synthetic collections of one Check Point domain, and the
 * Palo Alto object scope. Nothing contacts a device; every "change" is a later synthetic collection.
 */
class PolicyCleanupRunStep10Test {
    private static final Instant START = Instant.parse("2026-12-01T00:00:00Z");
    private static final String ACTOR = "actor-admin", POLICY = "policy-1";

    private record Def(String uid, String type, List<String> members, List<String> values) {
        String name() {
            return "FW-TANGO-" + uid;
        }

        CpObjectInventory.Item item() {
            return new CpObjectInventory.Item(ref("source-1", "domain-1", "object", uid), uid, name(), type, members, values, null,
                    List.of());
        }
    }

    private static Def host(String uid, String address) {
        return new Def(uid, "host", List.of(), List.of("ipv4-address: " + address));
    }

    private static Def group(String uid, String... members) {
        return new Def(uid, "group", List.of(members), List.of());
    }

    // The stored estate; a test replaces it to stand for the next collection.
    private int day;
    private boolean inventoryFailed;
    private List<Def> defs = new ArrayList<>();
    private Set<String> reportedUnused = Set.of();
    /** Rule number to the object uids of its source cell. */
    private Map<Integer, List<String>> rules = new LinkedHashMap<>();

    private final InMemoryPolicyProposalRepository ledger = new InMemoryPolicyProposalRepository();
    private final InMemoryPolicyCleanupRunRepository runs = new InMemoryPolicyCleanupRunRepository();
    private final PolicyProposalService proposals = new PolicyProposalService(ledger, id -> policy(id),
            Clock.fixed(START, ZoneOffset.UTC));
    private final PolicyCleanupRunService service = new PolicyCleanupRunService(runs, proposals, ledger, evidence(),
            () -> new PolicyScheduleSettingsService.Cleanup(7, true, 90), Clock.fixed(START, ZoneOffset.UTC));

    private String collectedAt() {
        return START.plus(Duration.ofDays(day)).toString();
    }

    private PolicySnapshot snapshot() {
        var meta = new Metadata(POLICY, "source-1", "Synthetic manager", "CP", "domain-1", "Synthetic domain", "Synthetic package",
                collectedAt(), "artifact-1", List.of());
        var empty = new Cell(List.of(), false);
        List<Rule> list = new ArrayList<>();
        rules.forEach((number, uids) -> list.add(new Rule("rule-" + number, "rule-uid-" + number, number, "Synthetic rule " + number,
                true, new Cell(uids.stream().map(uid -> ref(POLICY, "object", uid)).toList(), false), empty, empty, empty, "Accept",
                "Log", "", Map.of())));
        return new PolicySnapshot(meta, List.of(new Section("layer-1", "Synthetic layer", "CP access layer", null, list)), Map.of());
    }

    private Optional<PolicySnapshot> policy(String id) {
        return POLICY.equals(id) ? Optional.of(snapshot()) : Optional.empty();
    }

    private PolicyCleanupObjects.Scope scope() {
        List<CpObjectInventory> inventories = new ArrayList<>();
        for (String type : CpPolicyGates.OBJECT_TYPES) {
            String itemType = type.equals("hosts") ? "host" : type.equals("groups") ? "group" : null;
            var items = defs.stream()
                    .filter(d -> type.equals("unused-objects") ? reportedUnused.contains(d.uid()) : d.type().equals(itemType))
                    .map(Def::item).toList();
            String status = inventoryFailed && type.equals("hosts") ? "TYPE_INCOMPLETE" : "RESOLVED";
            inventories.add(new CpObjectInventory("source-1", "domain-1", type, collectedAt(), status, "", items, 1, 1));
        }
        return PolicyCleanupObjects.checkPoint(new PolicyDomainIndex(inventories, List.of(snapshot())), "source-1", "domain-1");
    }

    private PolicyCleanupRunService.Evidence evidence() {
        return new PolicyCleanupRunService.Evidence() {
            @Override
            public Optional<PolicySnapshot> find(String policyId) {
                return policy(policyId);
            }

            @Override
            public PolicyInsights.Report insights(PolicySnapshot snapshot, int days) {
                throw new AssertionError("an object flow reads no rule insight");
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
                return List.of(new PolicyCleanupObjects.ScopeRef("CP", "source-1", "domain-1", "DOMAIN", "Synthetic domain"));
            }

            @Override
            public Optional<PolicyCleanupObjects.Scope> objectScope(String vendor, String sourceId, String containerId) {
                return Optional.of(scope());
            }
        };
    }

    private static String id(String uid) {
        return ref("source-1", "domain-1", "object", uid);
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> run(PolicyProposalService.Answer answer) {
        assertTrue(answer.isOk(), () -> String.valueOf(answer.refusal()));
        return (Map<String, Object>) answer.body().get("cleanupRun");
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> list(Map<String, Object> map, String key) {
        return (List<Map<String, Object>>) map.get(key);
    }

    private String start(String flow) {
        return (String) run(service.create(ACTOR, POLICY, Map.of("flow", flow))).get("runId");
    }

    private static Map<String, Object> remove(String... uids) {
        return Map.of("selections", Arrays.stream(uids).map(u -> Map.of("objectId", id(u), "option", "REMOVE_OBJECT")).toList());
    }

    private PolicyProposalService.Answer approve(String runId, int stage, Map<String, Object> body) {
        Map<String, Object> all = new LinkedHashMap<>(body);
        all.put("stage", stage);
        return service.approveStage(ACTOR, runId, all);
    }

    private Proposal proposalOfStage(String runId, int stage) {
        return runs.find(runId).orElseThrow().steps().stream().filter(s -> "ACTION".equals(s.kind()) && s.stage() == stage)
                .findFirst().flatMap(s -> ledger.find(s.proposalId())).orElseThrow();
    }

    @Test
    void removingAGroupReleasesItsMemberIntoTheNextStageAndTheRunClosesWhenNothingNewIsFound() {
        defs = new ArrayList<>(List.of(group("G1", "M1"), host("M1", "192.0.2.1"), host("A1", "192.0.2.2")));
        rules.put(1, List.of("A1"));
        reportedUnused = Set.of("G1");
        String runId = start("UNUSED_OBJECTS");

        var opened = run(service.get(runId));
        assertEquals("SELECTION", opened.get("phase"));
        assertEquals(null, opened.get("waitDays"));
        assertEquals(List.of(id("G1")), list(opened, "objects").stream().map(o -> o.get("objectId")).toList());
        assertEquals("PROVEN", list(opened, "objects").get(0).get("grade"));
        assertEquals(true, list(opened, "objects").get(0).get("preselected"));
        assertEquals("CANDIDATE_NOT_OFFERED", approve(runId, 1, remove("A1")).refusal().code());
        assertEquals("KEEP_REASON_REQUIRED", approve(runId, 1,
                Map.of("selections", List.of(Map.of("objectId", id("G1"), "option", "KEEP_WITH_REASON")))).refusal().code());

        assertEquals("WAITING_OBSERVATION", run(approve(runId, 1, remove("G1"))).get("phase"));
        ItemRow pinned = proposalOfStage(runId, 1).items().get(0);
        assertEquals("objects", pinned.findingQueue());
        assertEquals("REMOVE_OBJECT", pinned.optionKind());
        assertEquals(scope().objects().get(id("G1")).hash(), pinned.ruleHashHex());

        // The same collection proves nothing.
        assertEquals(0, service.observeAll());
        assertEquals("GATE_NOT_PASSED", approve(runId, 2, remove("M1")).refusal().code());

        day = 1;
        defs = new ArrayList<>(List.of(host("M1", "192.0.2.1"), host("A1", "192.0.2.2")));
        reportedUnused = Set.of("M1");
        assertEquals(1, service.observeAll());
        var released = run(service.get(runId));
        assertEquals("GATE_READY", released.get("phase"));
        assertEquals(2, released.get("gateStage"));
        assertEquals(List.of(id("M1")), list(released, "objects").stream().map(o -> o.get("objectId")).toList());
        assertEquals("REMOVAL_OBSERVED", list(released, "objectItems").get(0).get("observation"));

        run(approve(runId, 2, remove("M1")));
        day = 2;
        defs = new ArrayList<>(List.of(host("A1", "192.0.2.2")));
        reportedUnused = Set.of();
        assertEquals(1, service.observeAll());
        var closed = run(service.get(runId));
        assertEquals("CLOSED_COMPLETE", closed.get("runState"));
        assertEquals(3, closed.get("objectCountBefore"));
        assertEquals(1, closed.get("objectCount"));
    }

    @Test
    void duplicatesAreReplacedFirstAndDeletedOnlyWhenNoReferenceIsLeft() {
        defs = new ArrayList<>(List.of(host("D1", "192.0.2.8"), host("D2", "192.0.2.8"), group("G1", "D2")));
        rules.put(1, List.of("D1", "G1"));
        rules.put(2, List.of("D1"));
        rules.put(3, List.of("D1", "D2"));
        String runId = start("DUPLICATE_OBJECTS");

        var opened = run(service.get(runId));
        var cluster = list(opened, "clusters").get(0);
        assertEquals(id("D1"), cluster.get("canonicalId"), "the most referenced object is the default canonical one");
        var choice = Map.<String, Object>of("clusters", List.of(Map.of("clusterId", cluster.get("clusterId"))));
        run(approve(runId, 1, choice));

        ItemRow replaced = proposalOfStage(runId, 1).items().get(0);
        assertEquals("CONSOLIDATE_OBJECT", replaced.optionKind());
        assertEquals(id("D2"), replaced.ruleId());
        assertEquals("object:" + id("D1"), replaced.targetRuleKey());
        String proposalId = proposalOfStage(runId, 1).header().proposalId();
        var block = service.reportBlock(proposalId).orElseThrow();
        var references = list(list(block, "objects").get(0), "references");
        assertTrue(references.stream().anyMatch(r -> "Synthetic rule 3".equals(r.get("ruleName"))), references.toString());
        assertTrue(references.stream().anyMatch(r -> "FW-TANGO-G1".equals(r.get("groupName"))), references.toString());
        assertEquals(PolicyCleanupObjectFlows.MANUAL_CHECK, block.get("manualCheck"));

        // Nothing has changed yet: the gate holds and nothing can be approved.
        assertEquals("NOTHING_TO_APPROVE", approve(runId, 2, Map.of()).refusal().code());

        day = 1;
        defs = new ArrayList<>(List.of(host("D1", "192.0.2.8"), host("D2", "192.0.2.8"), group("G1", "D1")));
        rules.put(3, List.of("D1"));
        assertEquals(1, service.observeAll());
        var ready = run(service.get(runId));
        assertEquals("GATE_READY", ready.get("phase"));
        assertEquals("PASS", list(ready, "gate").get(0).get("result"));
        assertEquals("REPLACE_OBSERVED", list(ready, "objectItems").get(0).get("observation"));

        run(approve(runId, 2, Map.of()));
        day = 2;
        defs = new ArrayList<>(List.of(host("D1", "192.0.2.8"), group("G1", "D1")));
        assertEquals(1, service.observeAll());
        assertEquals("CLOSED_COMPLETE", run(service.get(runId)).get("runState"));
        assertEquals("REMOVAL_OBSERVED", proposalOfStage(runId, 2).items().get(0).itemObservation());
    }

    @Test
    void aDuplicateStillReferencedIsHeldAndCanBeOverriddenWithAReason() {
        defs = new ArrayList<>(List.of(host("D1", "192.0.2.8"), host("D2", "192.0.2.8")));
        rules.put(1, List.of("D1"));
        rules.put(2, List.of("D1", "D2"));
        String runId = start("DUPLICATE_OBJECTS");
        var cluster = list(run(service.get(runId)), "clusters").get(0);
        run(approve(runId, 1, Map.of("clusters", List.of(Map.of("clusterId", cluster.get("clusterId"))))));
        day = 1;
        var gate = list(run(service.get(runId)), "gate").get(0);
        assertEquals("HOLD", gate.get("result"));
        assertEquals("STILL_REFERENCED", gate.get("reason"));
        var override = Map.<String, Object>of("overrides",
                List.of(Map.of("itemId", gate.get("itemId"), "reason", "Replaced by hand in a place we checked")));
        run(approve(runId, 2, override));
        assertTrue(proposalOfStage(runId, 2).items().get(0).policyWarnings().contains("STILL_REFERENCED"));
    }

    @Test
    void theScriptOfAnApprovedRemovalDeletesTheObjectAndOnlyForTheLatestStage() {
        defs = new ArrayList<>(List.of(host("U1", "192.0.2.3")));
        rules.put(1, List.of());
        reportedUnused = Set.of("U1");
        String runId = start("UNUSED_OBJECTS");
        assertEquals("STAGE_NOT_APPROVED", service.vendorScript(runId, 1).refusal().code());
        run(approve(runId, 1, remove("U1")));
        var script = service.vendorScript(runId, 1);
        assertTrue(script.isOk(), () -> String.valueOf(script.refusal()));
        assertTrue(String.valueOf(script.body().get("script")).contains("\nmgmt_cli delete host name 'FW-TANGO-U1' -s \"$SID\"\n"));
        assertEquals(1, script.body().get("commandCount"));
        assertEquals("CLEANUP_STAGE_INVALID", service.vendorScript(runId, "1").refusal().code());
        assertEquals("STAGE_NOT_APPROVED", service.vendorScript(runId, 2).refusal().code());
    }

    @Test
    void incompleteEvidenceStartsNothingAndObservesNothing() {
        defs = new ArrayList<>(List.of(host("U1", "192.0.2.3")));
        rules.put(1, List.of());
        inventoryFailed = true;
        assertEquals("OBJECT_EVIDENCE_NOT_COMPLETE",
                service.create(ACTOR, POLICY, Map.of("flow", "UNUSED_OBJECTS")).refusal().code());
        inventoryFailed = false;
        reportedUnused = Set.of("U1");
        String runId = start("UNUSED_OBJECTS");
        run(approve(runId, 1, remove("U1")));
        day = 1;
        defs = new ArrayList<>();
        inventoryFailed = true;
        assertEquals(0, service.observeAll(), "a failed inventory is never read as a removal");
        assertEquals("PENDING", proposalOfStage(runId, 1).items().get(0).itemObservation());
    }

    @Test
    void theRunListShowsTheScopesAndTheMaskedViewCarriesNoObjectName() {
        defs = new ArrayList<>(List.of(host("U1", "192.0.2.3"), host("A1", "192.0.2.2")));
        rules.put(1, List.of("A1"));
        reportedUnused = Set.of("U1");
        String runId = start("UNUSED_OBJECTS");
        var listed = service.list(POLICY).body();
        assertEquals(1, ((List<?>) listed.get("cleanupRuns")).size(), "a run of the package's scope is listed with the package");
        run(approve(runId, 1, remove("U1")));
        var names = new TopologyNamePseudonymizer(new byte[32]);
        for (Object body : List.of(run(service.get(runId)), service.list(POLICY).body().get("objectScopes"),
                service.reportBlock(proposalOfStage(runId, 1).header().proposalId()).orElseThrow())) {
            String masked = String.valueOf(PolicyCleanupRunPrivacy.mask(body, "cleanupRun", names));
            assertFalse(masked.contains("FW-TANGO"), masked);
            assertFalse(masked.contains("Synthetic domain"), masked);
            assertFalse(masked.contains(PolicyCleanupRunPrivacy.WITHHELD), masked);
        }
    }

    @Test
    void thePaloAltoScopeOffersItsOwnObjectsAndNeverAnOverriddenDuplicate() {
        var shared = List.of(PolicyInsightsPanTest.addr(PolicyInsightsPanTest.SH, "FW-TANGO-01", "192.0.2.9/32"));
        var own = List.of(PolicyInsightsPanTest.addr(PolicyInsightsPanTest.DGA, "FW-TANGO-01", "192.0.2.10/32"),
                PolicyInsightsPanTest.addr(PolicyInsightsPanTest.DGA, "FW-TANGO-02", "192.0.2.10/32"),
                PolicyInsightsPanTest.addr(PolicyInsightsPanTest.DGA, "FW-TANGO-03", "192.0.2.10/32"));
        var quiet = PolicyInsightsPanTest.refs();
        var source = new PanObjectInsights.Source(PolicyInsightsPanTest.tree(),
                PolicyInsightsPanTest.items(Map.of(PolicyInsightsPanTest.SH, shared, PolicyInsightsPanTest.DGA, own)),
                PolicyInsightsPanTest.everyGroup(quiet, quiet, quiet));
        var scope = PolicyCleanupObjects.paloAlto(source, "mgr-pan", PolicyInsightsPanTest.DGA, Map.of(), id -> Optional.empty());

        assertTrue(scope.complete());
        assertEquals(3, scope.objects().size(), "Shared objects belong to the Shared scope");
        assertEquals(2, scope.unused().size(), "a name defined in two scopes of the chain is not established as unused");
        assertTrue(scope.unused().stream().allMatch(id -> "INDICATED".equals(scope.objects().get(id).grade())));
        assertEquals(1, scope.duplicates().size());
        assertEquals(List.of("FW-TANGO-02", "FW-TANGO-03"), scope.duplicates().get(0).memberIds().stream()
                .map(id -> scope.objects().get(id).name()).sorted().toList());
        assertEquals(Map.of(PolicyCleanupObjects.NOT_EVALUABLE, 1, PolicyCleanupObjects.OVERRIDDEN_NAME, 1), scope.excluded());
    }
}
