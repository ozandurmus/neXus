package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.jupiter.api.Test;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Cell;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.CollectionFailure;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Metadata;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.PolicyObject;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Section;
import com.securityexpert.nexus.ui2.service.policy.PolicyProposalService.Answer;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;

/**
 * Policy Insights Part R, lane R-7 passive post-collection observation and Rule Recertification bridge seam tests
 * ({@code POLICY_INSIGHTS_ACTIONABLE_DESIGN_2026_12_07.md} §2.6 and §4.1 row R-7):
 * <ul>
 *   <li>Complete vs incomplete snapshot gate: an incomplete snapshot never concludes {@code REMOVAL_OBSERVED},
 *       {@code MERGE_OBSERVED}, or {@code KEPT_INVALIDATED}, and appends zero {@code OBSERVATION_RECORDED} events.</li>
 *   <li>Observation outcomes: {@code REMOVAL_OBSERVED}, {@code DISABLE_OBSERVED} (both direct disable and disable-instead-of-delete
 *       partial observation keeping deletion pending), {@code REORDER_OBSERVED} (within section, with disabled target, and
 *       Check Point {@code acrossSections}), {@code MERGE_OBSERVED} (reference union and grouped region union, plus drift
 *       when not equal to the union), and {@code DRIFTED} -> {@code STALE_SNAPSHOT}.</li>
 *   <li>{@code KEEP_WITH_REASON}: {@code KEPT_VALID} on unchanged complete collections, flipping to sticky
 *       {@code KEPT_INVALIDATED} + {@code STALE_SNAPSHOT} when either {@code ruleHash} or {@code objectsHash} changes.</li>
 *   <li>Recertification bridge seam ({@link PolicyRecertificationBridge}) and {@link PolicyPrivacy} masking.</li>
 * </ul>
 * Synthetic pseudonyms and RFC 5737 test addresses only.
 */
class PolicyProposalObservationTest {
    private static final Instant T_APPROVE = Instant.parse("2026-12-08T09:00:00Z");
    private static final String T1 = "2026-12-08T10:00:00Z";
    private static final String T2 = "2026-12-08T11:00:00Z";
    private static final String T3 = "2026-12-08T12:00:00Z";
    private static final String T4 = "2026-12-08T13:00:00Z";
    private static final String ADMIN = "actor-secadmin";

    private final InMemoryPolicyProposalRepository repo = new InMemoryPolicyProposalRepository();
    private final AtomicReference<PolicySnapshot> stored = new AtomicReference<>(PolicyProposalFixtures.snapshot());
    private final PolicyProposalService service = new PolicyProposalService(
            repo,
            id -> PolicyProposalFixtures.POLICY_ID.equals(id) ? Optional.ofNullable(stored.get()) : Optional.empty(),
            Clock.fixed(T_APPROVE, ZoneOffset.UTC));

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> items(Map<String, Object> view) {
        return (List<Map<String, Object>>) view.get("items");
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> events(Map<String, Object> view) {
        return (List<Map<String, Object>>) view.get("events");
    }

    private static Metadata metaAt(String collectedAt) {
        return new Metadata(PolicyProposalFixtures.POLICY_ID, "src-01", "MGR-BRAVO-01", "CP", "dom-01", "DOM-ALPHA-01",
                "PKG-ALPHA-01", collectedAt, null, List.of());
    }

    @Test
    void incompleteSnapshotNeverConcludesRemovalOrInvalidationWhileCompleteSnapshotObservesIt() {
        Map<String, Object> body = PolicyProposalFixtures.body();
        body.put("items", List.of(
                PolicyProposalFixtures.item("rule-2", "disabled", "I8", "PROVEN", "DELETE_RULE", "BEHAVIOUR_MAY_CHANGE", null, null),
                PolicyProposalFixtures.item("rule-4", "broad", "I6", "INDICATED", "KEEP_WITH_REASON", "RETENTION_NOTE", null,
                        "Retained for quarterly partner review window.")));
        Answer approved = service.proposeAndApprove(ADMIN, PolicyProposalFixtures.POLICY_ID, body);
        assertTrue(approved.isOk(), () -> String.valueOf(approved.refusal()));
        String id = (String) approved.body().get("proposalId");
        assertEquals("WAITING_COLLECTION", approved.body().get("observationState"));

        // Incomplete collection at T1: rule-2 is missing AND rule-4 changed action, but a layer timed out.
        PolicySnapshot base = PolicyProposalFixtures.snapshot();
        List<Rule> withoutTwoAndChangedFour = List.of(
                PolicyProposalFixtures.rule(1, "RULE-ALPHA-01", true, "host-a", "Accept"),
                PolicyProposalFixtures.rule(3, "RULE-ALPHA-03", true, "net-a", "Drop"),
                PolicyProposalFixtures.rule(4, "RULE-ALPHA-04", true, "any", "Accept"));
        PolicySnapshot incomplete = new PolicySnapshot(
                metaAt(T1),
                List.of(new Section("sec-1", "Access Layer", "CP access layer", null, withoutTwoAndChangedFour)),
                base.objects(),
                List.of(new CollectionFailure("layer-1", "TIMEOUT")));
        assertFalse(incomplete.ruleComplete());
        stored.set(incomplete);

        assertEquals(0, service.observeCompletedCollections(), "incomplete snapshot must never record observation");
        assertEquals(0, service.observeSnapshot(incomplete));
        Map<String, Object> afterIncomplete = service.get(id).body();
        assertEquals("WAITING_COLLECTION", afterIncomplete.get("observationState"));
        assertEquals("PENDING", items(afterIncomplete).get(0).get("itemObservation"));
        assertEquals("PENDING", items(afterIncomplete).get(1).get("itemObservation"));
        assertNull(items(afterIncomplete).get(0).get("observedAt"));
        assertEquals(List.of("CREATED", "APPROVED"), repo.eventTypes, "no OBSERVATION_RECORDED event on incomplete snapshot");

        // Complete collection at T2 (carrying only an advisory hit-counter warning, so ruleComplete() == true):
        // rule-2 is absent -> REMOVAL_OBSERVED; rule-4 matches its original pin -> KEPT_VALID.
        List<Rule> withoutTwoUnchangedFour = List.of(
                PolicyProposalFixtures.rule(1, "RULE-ALPHA-01", true, "host-a", "Accept"),
                PolicyProposalFixtures.rule(3, "RULE-ALPHA-03", true, "net-a", "Drop"),
                PolicyProposalFixtures.rule(4, "RULE-ALPHA-04", true, "any", "Drop"));
        PolicySnapshot completeWithAdvisory = new PolicySnapshot(
                metaAt(T2),
                List.of(new Section("sec-1", "Access Layer", "CP access layer", null, withoutTwoUnchangedFour)),
                base.objects(),
                List.of(new CollectionFailure("hits", "POLICY_HITS_UNAVAILABLE")));
        assertTrue(completeWithAdvisory.ruleComplete());
        stored.set(completeWithAdvisory);

        assertEquals(1, service.observeCompletedCollections());
        Map<String, Object> afterComplete = service.get(id).body();
        assertEquals("OBSERVED_COMPLETE", afterComplete.get("observationState"));
        assertEquals("REMOVAL_OBSERVED", items(afterComplete).get(0).get("itemObservation"));
        assertEquals(T2, items(afterComplete).get(0).get("observedAt"));
        assertEquals("KEPT_VALID", items(afterComplete).get(1).get("itemObservation"));
        assertEquals(T2, items(afterComplete).get(1).get("observedAt"));
        assertEquals(List.of("CREATED", "APPROVED", "OBSERVATION_RECORDED"), repo.eventTypes);
        Map<String, Object> obsEvent = events(afterComplete).get(2);
        assertEquals("OBSERVATION_RECORDED", obsEvent.get("eventType"));
        assertEquals(T2, obsEvent.get("snapshotCollectedAt"));
        assertEquals(PolicyProposalService.OBSERVE_ACTOR, obsEvent.get("actor"));
    }

    @Test
    void deleteDisableAndReorderTogetherObservePartialThenCompleteAcrossCollections() {
        // PolicyProposalFixtures.body():
        // 1: DELETE_RULE rule-2 (I8 disabled)
        // 2: DISABLE_RULE rule-1 (I9 expired)
        // 3: REORDER_RULE rule-3 above rule-1 (I7 reorder)
        Answer approved = service.proposeAndApprove(ADMIN, PolicyProposalFixtures.POLICY_ID, PolicyProposalFixtures.body());
        assertTrue(approved.isOk());
        String id = (String) approved.body().get("proposalId");

        // Collection T1: only rule-1 has been disabled so far; rule-2 (already disabled at T0) is still present and rule-3 has not moved.
        PolicySnapshot base = PolicyProposalFixtures.snapshot();
        PolicySnapshot t1 = new PolicySnapshot(
                metaAt(T1),
                List.of(new Section("sec-1", "Access Layer", "CP access layer", null, List.of(
                        PolicyProposalFixtures.rule(1, "RULE-ALPHA-01", false, "host-a", "Accept"),
                        PolicyProposalFixtures.rule(2, PolicyProposalFixtures.PLANTED_RULE_NAME, false, "net-a", "Accept"),
                        PolicyProposalFixtures.rule(3, "RULE-ALPHA-03", true, "net-a", "Drop"),
                        PolicyProposalFixtures.rule(4, "RULE-ALPHA-04", true, "any", "Drop")))),
                base.objects());
        stored.set(t1);
        assertEquals(1, service.observeCompletedCollections());

        Map<String, Object> partial = service.get(id).body();
        assertEquals("OBSERVED_PARTIAL", partial.get("observationState"));
        assertEquals("PENDING", items(partial).get(0).get("itemObservation"), "already-disabled I8 rule stays PENDING until deleted");
        assertEquals("DISABLE_OBSERVED", items(partial).get(1).get("itemObservation"));
        assertEquals(T1, items(partial).get(1).get("observedAt"));
        assertEquals("PENDING", items(partial).get(2).get("itemObservation"));

        // Collection T2: rule-2 is deleted and rule-3 is moved above the disabled rule-1 (numbers re-sequenced 1, 2, 3).
        PolicySnapshot t2 = new PolicySnapshot(
                metaAt(T2),
                List.of(new Section("sec-1", "Access Layer", "CP access layer", null, List.of(
                        new Rule("rule-3", "00000000-0000-4000-8000-000000000003", 1, "RULE-ALPHA-03", true,
                                new Cell(List.of("net-a"), false), new Cell(List.of("net-a"), false),
                                new Cell(List.of("svc-https"), false), new Cell(List.of(), false),
                                "Drop", "Log", "", Map.of("layer-name", List.of("LAYER-ACCESS-01"))),
                        new Rule("rule-1", "00000000-0000-4000-8000-000000000001", 2, "RULE-ALPHA-01", false,
                                new Cell(List.of("host-a"), false), new Cell(List.of("net-a"), false),
                                new Cell(List.of("svc-https"), false), new Cell(List.of(), false),
                                "Accept", "Log", "", Map.of("layer-name", List.of("LAYER-ACCESS-01"))),
                        new Rule("rule-4", "00000000-0000-4000-8000-000000000004", 3, "RULE-ALPHA-04", true,
                                new Cell(List.of("any"), false), new Cell(List.of("net-a"), false),
                                new Cell(List.of("svc-https"), false), new Cell(List.of(), false),
                                "Drop", "Log", "", Map.of("layer-name", List.of("LAYER-ACCESS-01")))))),
                base.objects());
        stored.set(t2);
        assertEquals(1, service.observeCompletedCollections());

        Map<String, Object> complete = service.get(id).body();
        assertEquals("OBSERVED_COMPLETE", complete.get("observationState"));
        assertEquals("REMOVAL_OBSERVED", items(complete).get(0).get("itemObservation"));
        assertEquals(T2, items(complete).get(0).get("observedAt"));
        assertEquals("DISABLE_OBSERVED", items(complete).get(1).get("itemObservation"));
        assertEquals(T1, items(complete).get(1).get("observedAt"), "sticky DISABLE_OBSERVED keeps its first observed timestamp");
        assertEquals("REORDER_OBSERVED", items(complete).get(2).get("itemObservation"));
        assertEquals(T2, items(complete).get(2).get("observedAt"));
    }

    @Test
    void enabledRuleDisabledInsteadOfDeletedMarksDisableObservedPartialUntilDeleted() {
        Map<String, Object> body = PolicyProposalFixtures.body();
        body.put("items", List.of(
                PolicyProposalFixtures.item("rule-1", "expired", "I9", "SUPPORTED", "DELETE_RULE", "BEHAVIOUR_MAY_CHANGE", null, null)));
        String id = (String) service.proposeAndApprove(ADMIN, PolicyProposalFixtures.POLICY_ID, body).body().get("proposalId");

        // T1: operator disabled rule-1 for one window instead of deleting it immediately (design §2.6.2 / Q10).
        PolicySnapshot base = PolicyProposalFixtures.snapshot();
        stored.set(new PolicySnapshot(
                metaAt(T1),
                List.of(new Section("sec-1", "Access Layer", "CP access layer", null, List.of(
                        PolicyProposalFixtures.rule(1, "RULE-ALPHA-01", false, "host-a", "Accept"),
                        PolicyProposalFixtures.rule(2, PolicyProposalFixtures.PLANTED_RULE_NAME, false, "net-a", "Accept"),
                        PolicyProposalFixtures.rule(3, "RULE-ALPHA-03", true, "net-a", "Drop"),
                        PolicyProposalFixtures.rule(4, "RULE-ALPHA-04", true, "any", "Drop")))),
                base.objects()));
        assertEquals(1, service.observeCompletedCollections());
        Map<String, Object> afterDisable = service.get(id).body();
        assertEquals("OBSERVED_PARTIAL", afterDisable.get("observationState"), "deletion remains pending while disable is observed");
        assertEquals("DISABLE_OBSERVED", items(afterDisable).get(0).get("itemObservation"));

        // T2: operator deletes rule-1 in the next maintenance window -> REMOVAL_OBSERVED & OBSERVED_COMPLETE.
        stored.set(new PolicySnapshot(
                metaAt(T2),
                List.of(new Section("sec-1", "Access Layer", "CP access layer", null, List.of(
                        PolicyProposalFixtures.rule(2, PolicyProposalFixtures.PLANTED_RULE_NAME, false, "net-a", "Accept"),
                        PolicyProposalFixtures.rule(3, "RULE-ALPHA-03", true, "net-a", "Drop"),
                        PolicyProposalFixtures.rule(4, "RULE-ALPHA-04", true, "any", "Drop")))),
                base.objects()));
        assertEquals(1, service.observeCompletedCollections());
        Map<String, Object> afterRemoval = service.get(id).body();
        assertEquals("OBSERVED_COMPLETE", afterRemoval.get("observationState"));
        assertEquals("REMOVAL_OBSERVED", items(afterRemoval).get(0).get("itemObservation"));
    }

    @Test
    void mergeRulesObservesExactUnionBothByObjectRefsAndByGroupAndMarksNonUnionAsDrifted() {
        Map<String, PolicyObject> objects = new LinkedHashMap<>(PolicyProposalFixtures.objects("192.0.2.10"));
        objects.put("host-b", new PolicyObject("host-b", "OBJ-HOST-02", "host", List.of(), List.of("ipv4-address: 192.0.2.11"), "RESOLVED"));
        Rule surv = new Rule("rule-10", "00000000-0000-4000-8000-000000000010", 1, "RULE-MERGE-A", true,
                new Cell(List.of("host-a"), false), new Cell(List.of("net-a"), false), new Cell(List.of("svc-https"), false),
                new Cell(List.of(), false), "Accept", "Log", "", Map.of("layer-name", List.of("LAYER-ACCESS-01")));
        Rule mrg = new Rule("rule-11", "00000000-0000-4000-8000-000000000011", 2, "RULE-MERGE-B", true,
                new Cell(List.of("host-b"), false), new Cell(List.of("net-a"), false), new Cell(List.of("svc-https"), false),
                new Cell(List.of(), false), "Accept", "Log", "", Map.of("layer-name", List.of("LAYER-ACCESS-01")));
        PolicySnapshot s0 = new PolicySnapshot(
                metaAt(PolicyProposalFixtures.COLLECTED_AT),
                List.of(new Section("sec-1", "Access Layer", "CP access layer", null, List.of(surv, mrg))),
                objects);
        stored.set(s0);

        Map<String, Object> mergeItem = PolicyProposalFixtures.item(
                "rule-10", "reorder", "I5", "PROVEN", "MERGE_RULES", "NO_BEHAVIOUR_CHANGE", "rule-11", null);
        mergeItem.put("differingCell", "source");
        Map<String, Object> body = PolicyProposalFixtures.body();
        body.put("packageEquivalence", "EQUIVALENT");
        body.put("items", List.of(mergeItem));

        String unionProposalId = (String) service.proposeAndApprove(ADMIN, PolicyProposalFixtures.POLICY_ID, body).body().get("proposalId");

        // T1: merged via a new group object containing [host-a, host-b] and rule-11 deleted -> MERGE_OBSERVED!
        Map<String, PolicyObject> objectsWithGroup = new LinkedHashMap<>(objects);
        objectsWithGroup.put("grp-ab", new PolicyObject("grp-ab", "GRP-HOSTS-AB", "group", List.of("host-a", "host-b"), List.of(), "RESOLVED"));
        Rule survGrouped = new Rule("rule-10", "00000000-0000-4000-8000-000000000010", 1, "RULE-MERGE-A", true,
                new Cell(List.of("grp-ab"), false), new Cell(List.of("net-a"), false), new Cell(List.of("svc-https"), false),
                new Cell(List.of(), false), "Accept", "Log", "", Map.of("layer-name", List.of("LAYER-ACCESS-01")));
        stored.set(new PolicySnapshot(
                metaAt(T1),
                List.of(new Section("sec-1", "Access Layer", "CP access layer", null, List.of(survGrouped))),
                objectsWithGroup));
        assertEquals(1, service.observeCompletedCollections());
        Map<String, Object> observed = service.get(unionProposalId).body();
        assertEquals("OBSERVED_COMPLETE", observed.get("observationState"));
        assertEquals("MERGE_OBSERVED", items(observed).get(0).get("itemObservation"));

        // Second proposal on S0: if rule-11 is deleted WITHOUT widening rule-10's source cell, it is DRIFTED -> STALE_SNAPSHOT.
        stored.set(s0);
        String driftedProposalId = (String) service.proposeAndApprove(ADMIN, PolicyProposalFixtures.POLICY_ID, body).body().get("proposalId");
        stored.set(new PolicySnapshot(
                metaAt(T2),
                List.of(new Section("sec-1", "Access Layer", "CP access layer", null, List.of(surv))),
                objects));
        assertEquals(1, service.observePolicy(PolicyProposalFixtures.POLICY_ID));
        Map<String, Object> drifted = service.get(driftedProposalId).body();
        assertEquals("STALE_SNAPSHOT", drifted.get("observationState"));
        assertEquals("DRIFTED", items(drifted).get(0).get("itemObservation"));
    }

    @Test
    void checkPointReorderAcrossSectionsObservesOnlyWhenAcrossSectionsWasApproved() {
        PolicySnapshot base = PolicyProposalFixtures.snapshot();
        Section secA = new Section("sec-a", "Section Alpha", "CP access layer", null, List.of(
                PolicyProposalFixtures.rule(1, "RULE-ALPHA-01", true, "any", "Drop")));
        Section secB = new Section("sec-b", "Section Bravo", "CP access layer", null, List.of(
                PolicyProposalFixtures.rule(2, "RULE-ALPHA-02", true, "host-a", "Drop")));
        stored.set(new PolicySnapshot(metaAt(PolicyProposalFixtures.COLLECTED_AT), List.of(secA, secB), base.objects()));

        Map<String, Object> allowAcross = PolicyProposalFixtures.body();
        allowAcross.put("acrossSections", true);
        allowAcross.put("packageEquivalence", "EQUIVALENT");
        allowAcross.put("items", List.of(
                PolicyProposalFixtures.item("rule-2", "reorder", "I7", "PROVEN", "REORDER_RULE", "NO_BEHAVIOUR_CHANGE", "rule-1", null)));
        String allowedId = (String) service.proposeAndApprove(ADMIN, PolicyProposalFixtures.POLICY_ID, allowAcross).body().get("proposalId");

        Map<String, Object> forbidAcross = new LinkedHashMap<>(allowAcross);
        forbidAcross.put("acrossSections", false);
        String forbiddenId = (String) service.proposeAndApprove(ADMIN, PolicyProposalFixtures.POLICY_ID, forbidAcross).body().get("proposalId");

        // T1: rule-2 (keeping its UUID ...0002) promoted into Section Alpha above rule-1 (UUID ...0001), rule numbers re-sequenced 1, 2, 3.
        Rule promotedRuleTwo = new Rule("rule-2", "00000000-0000-4000-8000-000000000002", 1, "RULE-ALPHA-02", true,
                new Cell(List.of("host-a"), false), new Cell(List.of("net-a"), false), new Cell(List.of("svc-https"), false),
                new Cell(List.of(), false), "Drop", "Log", "", Map.of("layer-name", List.of("LAYER-ACCESS-01")));
        Rule targetRuleOne = new Rule("rule-1", "00000000-0000-4000-8000-000000000001", 2, "RULE-ALPHA-01", true,
                new Cell(List.of("any"), false), new Cell(List.of("net-a"), false), new Cell(List.of("svc-https"), false),
                new Cell(List.of(), false), "Drop", "Log", "", Map.of("layer-name", List.of("LAYER-ACCESS-01")));
        Section secAAfter = new Section("sec-a-shifted", "Section Alpha", "CP access layer", null,
                List.of(promotedRuleTwo, targetRuleOne));
        Section secBAfter = new Section("sec-b", "Section Bravo", "CP access layer", null, List.of(
                PolicyProposalFixtures.rule(3, "RULE-ALPHA-04", true, "net-a", "Drop")));
        stored.set(new PolicySnapshot(metaAt(T1), List.of(secAAfter, secBAfter), base.objects()));

        assertEquals(2, service.observeCompletedCollections());
        assertEquals("OBSERVED_COMPLETE", service.get(allowedId).body().get("observationState"));
        assertEquals("REORDER_OBSERVED", items(service.get(allowedId).body()).get(0).get("itemObservation"));

        assertEquals("STALE_SNAPSHOT", service.get(forbiddenId).body().get("observationState"));
        assertEquals("DRIFTED", items(service.get(forbiddenId).body()).get(0).get("itemObservation"));
    }

    @Test
    void keptWithReasonStaysValidUntilRuleOrObjectHashChangesThenFlipsToStickyKeptInvalidated() {
        Map<String, Object> body = PolicyProposalFixtures.body();
        body.put("packageEquivalence", "EQUIVALENT");
        body.put("items", List.of(
                PolicyProposalFixtures.item("rule-1", "expired", "I9", "SUPPORTED", "KEEP_WITH_REASON", "RETENTION_NOTE", null,
                        "Approved exception for quarterly DR drill window."),
                PolicyProposalFixtures.item("rule-4", "broad", "I6", "INDICATED", "KEEP_WITH_REASON", "RETENTION_NOTE", null,
                        "Explicitly retained catch-all drop rule.")));
        String id = (String) service.proposeAndApprove(ADMIN, PolicyProposalFixtures.POLICY_ID, body).body().get("proposalId");

        // T1: complete collection with identical rules and objects -> both KEPT_VALID, header OBSERVED_COMPLETE.
        stored.set(PolicyProposalFixtures.snapshot(T1, "192.0.2.10", "Accept"));
        assertEquals(1, service.observeCompletedCollections());
        Map<String, Object> validView = service.get(id).body();
        assertEquals("OBSERVED_COMPLETE", validView.get("observationState"));
        assertEquals("KEPT_VALID", items(validView).get(0).get("itemObservation"));
        assertEquals("KEPT_VALID", items(validView).get(1).get("itemObservation"));
        int eventsAfterT1 = events(validView).size();

        // T2: another unchanged complete collection -> stays KEPT_VALID and writes zero duplicate events.
        stored.set(PolicyProposalFixtures.snapshot(T2, "192.0.2.10", "Accept"));
        assertEquals(0, service.observeCompletedCollections());
        assertEquals(eventsAfterT1, events(service.get(id).body()).size(), "no duplicate OBSERVATION_RECORDED when unchanged");

        // T3: host-a object definition changes (192.0.2.10 -> 192.0.2.99), changing rule-1's objectsHash while rule-4 stays untouched.
        stored.set(PolicyProposalFixtures.snapshot(T3, "192.0.2.99", "Accept"));
        assertEquals(1, service.observeCompletedCollections());
        Map<String, Object> invalidatedByObject = service.get(id).body();
        assertEquals("STALE_SNAPSHOT", invalidatedByObject.get("observationState"));
        assertEquals("KEPT_INVALIDATED", items(invalidatedByObject).get(0).get("itemObservation"),
                "object hash change must invalidate KEEP_WITH_REASON and resurface the rule");
        assertEquals(T3, items(invalidatedByObject).get(0).get("observedAt"));
        assertEquals("KEPT_VALID", items(invalidatedByObject).get(1).get("itemObservation"));
        assertEquals(T1, items(invalidatedByObject).get(1).get("observedAt"));

        // T4: even if host-a reverts to 192.0.2.10, KEPT_INVALIDATED is sticky (a new review is required) and rule-1's action change also invalidates ruleHash on a fresh keep.
        stored.set(PolicyProposalFixtures.snapshot(T4, "192.0.2.10", "Accept"));
        assertEquals(0, service.observeCompletedCollections());
        assertEquals("KEPT_INVALIDATED", items(service.get(id).body()).get(0).get("itemObservation"));

        // Direct ruleHash change test on a second KEEP_WITH_REASON proposal:
        String secondId = (String) service.proposeAndApprove(ADMIN, PolicyProposalFixtures.POLICY_ID, body).body().get("proposalId");
        stored.set(PolicyProposalFixtures.snapshot("2026-12-08T14:00:00Z", "192.0.2.10", "Drop"));
        assertEquals(1, service.observeCompletedCollections());
        Map<String, Object> invalidatedByRule = service.get(secondId).body();
        assertEquals("STALE_SNAPSHOT", invalidatedByRule.get("observationState"));
        assertEquals("KEPT_INVALIDATED", items(invalidatedByRule).get(0).get("itemObservation"));
    }

    @Test
    void recertificationBridgeSeamProjectsBadgesOpaqueLinksAndMasksRawActorInAiview() {
        PolicySnapshot snap = PolicyProposalFixtures.snapshot();
        ObjectMapper json = new ObjectMapper();
        TopologyNamePseudonymizer names = new TopologyNamePseudonymizer(new byte[32]);
        SubnetPreservingIpMasker ips = new SubnetPreservingIpMasker(new byte[32]);

        PolicyQueryService query = new PolicyQueryService(null, json, names);
        // Default UNWIRED bridge: available=false, no unbacked badges.
        Map<String, Object> unwiredPage = query.insights(snap, 0, "", "", 180).body();
        assertEquals(Map.of("available", false), unwiredPage.get("recertification"));
        List<?> unwiredInsights = (List<?>) unwiredPage.get("insights");
        assertFalse(unwiredInsights.isEmpty());
        assertFalse(((Map<?, ?>) unwiredInsights.get(0)).containsKey("recertificationBadge"));

        // Wired Recertification bridge seam:
        String plantedAdmin = "admin.planted.recert";
        PolicyRecertificationBridge customBridge = new PolicyRecertificationBridge() {
            @Override
            public boolean campaignsAvailable() {
                return true;
            }

            @Override
            public Map<String, RuleBadge> badgesForSnapshot(PolicySnapshot s) {
                Map<String, RuleBadge> map = new LinkedHashMap<>();
                map.put("rule-2", new RuleBadge("REMOVAL_REQUESTED", "CLEANUP_CAMPAIGN_ACTIVE",
                        "VENDOR_STAMPED", plantedAdmin, null));
                map.put("rule-4", new RuleBadge("OVERDUE", "REVIEW_PAST_DUE", "AMBIGUOUS", plantedAdmin, null));
                return map;
            }
        };

        query.useRecertificationBridge(customBridge);
        service.useRecertificationBridge(customBridge);

        Map<String, Object> wiredPage = query.insights(snap, 0, "", "", 180).body();
        assertEquals(Map.of("available", true), wiredPage.get("recertification"));

        Answer created = service.create(ADMIN, PolicyProposalFixtures.POLICY_ID, PolicyProposalFixtures.body());
        assertTrue(created.isOk());
        assertEquals(Map.of("available", true), created.body().get("recertification"));
        @SuppressWarnings("unchecked")
        Map<String, Object> itemOneBadge = (Map<String, Object>) items(created.body()).get(0).get("recertificationBadge");
        assertNotNull(itemOneBadge);
        assertEquals("REMOVAL_REQUESTED", itemOneBadge.get("recertificationState"));
        assertEquals(plantedAdmin, itemOneBadge.get("actorName"));

        // AIView masking check: plantedAdmin never leaks; closed states survive; invalid state or IP reason collapses to UNKNOWN.
        JsonNode maskedProposal = json.valueToTree(PolicyPrivacy.mask(created.body(), "", names, ips));
        assertFalse(maskedProposal.toString().contains("planted"), "planted manager admin must be masked in AIView");
        assertTrue(maskedProposal.path("recertification").path("available").asBoolean());
        JsonNode maskedBadge = maskedProposal.path("items").get(0).path("recertificationBadge");
        assertEquals("REMOVAL_REQUESTED", maskedBadge.path("recertificationState").asText());
        assertEquals("CLEANUP_CAMPAIGN_ACTIVE", maskedBadge.path("recertificationReason").asText());
        assertEquals("VENDOR_STAMPED", maskedBadge.path("attributionState").asText());
        assertTrue(maskedBadge.path("actorName").asText().length() > 0);

        Map<String, Object> hostile = Map.of(
                "recertification", Map.of("available", true, "leakedField", "FW-SECRET-99"),
                "recertificationBadge", Map.of(
                        "recertificationState", "INVENTED_STATE",
                        "recertificationReason", "FROM_192.0.2.55",
                        "attributionState", "AMBIGUOUS",
                        "actorName", plantedAdmin));
        JsonNode maskedHostile = json.valueToTree(PolicyPrivacy.mask(hostile, "", names, ips));
        assertFalse(maskedHostile.toString().contains("SECRET"));
        assertFalse(maskedHostile.toString().contains("planted"));
        assertFalse(maskedHostile.toString().contains("192.0.2.55"));
        assertEquals("UNKNOWN", maskedHostile.path("recertificationBadge").path("recertificationState").asText());
        assertEquals("UNKNOWN", maskedHostile.path("recertificationBadge").path("recertificationReason").asText());
        assertTrue(maskedHostile.path("recertificationBadge").path("actorName").isMissingNode(),
                "AMBIGUOUS attribution never projects an actor name");

        assertEquals("/m/policy/recertification?from=policy&view=history&policy=pol-proposal-01&rule=rule-2",
                PolicyRecertificationBridge.historyHref("pol-proposal-01", "rule-2"));
        assertEquals("/m/policy/recertification?from=policy&campaignType=CLEANUP&policy=pol-proposal-01&rule=rule-2&queue=disabled",
                PolicyRecertificationBridge.cleanupCampaignHref("pol-proposal-01", "rule-2", "disabled"));
    }

    @Test
    void s12MergeObservesCreatedObservedAndDisableObservedOnCheckPointAndPaloAlto() {
        Map<String, PolicyObject> cpObjects = new LinkedHashMap<>(PolicyProposalFixtures.objects("192.0.2.10"));
        cpObjects.put("svc-http", new PolicyObject("svc-http", "OBJ-SVC-8081", "service-tcp", List.of(),
                List.of("protocol: tcp", "port: 8081"), "RESOLVED"));
        Rule anchorTop = new Rule("rule-1", "00000000-0000-4000-8000-000000000001", 1, "RULE-ANCHOR-01", true,
                new Cell(List.of("any"), false), new Cell(List.of("net-a"), false), new Cell(List.of("svc-https"), false),
                new Cell(List.of(), false), "Drop", "Log", "", Map.of("layer-name", List.of("LAYER-ACCESS-01")));
        Rule oldDisabled = new Rule("rule-2", "00000000-0000-4000-8000-000000000002", 2, "RULE-DISABLED-02", false,
                new Cell(List.of("host-a"), false), new Cell(List.of("net-a"), false), new Cell(List.of("svc-https"), false),
                new Cell(List.of(), false), "Drop", "Log", "", Map.of("layer-name", List.of("LAYER-ACCESS-01")));
        Rule memberTop = new Rule("rule-10", "00000000-0000-4000-8000-000000000010", 3, "RULE-MERGE-A", true,
                new Cell(List.of("host-a"), false), new Cell(List.of("net-a"), false), new Cell(List.of("svc-http"), false),
                new Cell(List.of(), false), "Accept", "Log", "CHG-1010", Map.of("layer-name", List.of("LAYER-ACCESS-01")));
        Rule memberSecond = new Rule("rule-11", "00000000-0000-4000-8000-000000000011", 4, "RULE-MERGE-B", true,
                new Cell(List.of("host-a"), false), new Cell(List.of("net-a"), false), new Cell(List.of("svc-https"), false),
                new Cell(List.of(), false), "Accept", "Log", "CHG-1011", Map.of("layer-name", List.of("LAYER-ACCESS-01")));

        stored.set(new PolicySnapshot(
                metaAt(PolicyProposalFixtures.COLLECTED_AT),
                List.of(new Section("sec-1", "Access Layer", "CP access layer", null,
                        List.of(anchorTop, oldDisabled, memberTop, memberSecond))),
                cpObjects));

        // Submit with lower member as ruleId and top-most member as targetRuleId (MERGE_SURV:TARGET orientation).
        Map<String, Object> cpMergeItem = PolicyProposalFixtures.item(
                "rule-11", "reorder", "I5", "PROVEN", "MERGE_RULES", "NO_BEHAVIOUR_CHANGE", "rule-10", null);
        cpMergeItem.put("differingCell", "service");
        Map<String, Object> cpBody = PolicyProposalFixtures.body();
        cpBody.put("packageEquivalence", "EQUIVALENT");
        cpBody.put("items", List.of(cpMergeItem));
        String cpProposalId = (String) service.proposeAndApprove(ADMIN, PolicyProposalFixtures.POLICY_ID, cpBody).body().get("proposalId");

        // T1 (Stage 1 partial): new merged rule created directly above top-most member (ignoring disabled rule-2 between them),
        // while both member rules remain enabled below it.
        Rule createdMerged = new Rule("rule-99", "00000000-0000-4000-8000-000000000099", 2, "RULE-MERGE-A RULE-MERGE-B", true,
                new Cell(List.of("host-a"), false), new Cell(List.of("net-a"), false),
                new Cell(List.of("svc-https", "svc-http"), false), new Cell(List.of(), false),
                "Accept", "Log", "CHG-1010 CHG-1011",
                Map.of("layer-name", List.of("LAYER-ACCESS-01"),
                        "last-modified", List.of(T1),
                        "last-modifier", List.of("USR-BRAVO-01")));
        Rule oldDisabledShifted = new Rule("rule-2", "00000000-0000-4000-8000-000000000002", 3, "RULE-DISABLED-02", false,
                oldDisabled.source(), oldDisabled.destination(), oldDisabled.service(), oldDisabled.application(),
                oldDisabled.action(), oldDisabled.log(), oldDisabled.comment(), oldDisabled.extras());
        Rule memberTopEnabled = new Rule("rule-10", "00000000-0000-4000-8000-000000000010", 4, "RULE-MERGE-A", true,
                memberTop.source(), memberTop.destination(), memberTop.service(), memberTop.application(),
                memberTop.action(), memberTop.log(), memberTop.comment(), memberTop.extras());
        Rule memberSecondEnabled = new Rule("rule-11", "00000000-0000-4000-8000-000000000011", 5, "RULE-MERGE-B", true,
                memberSecond.source(), memberSecond.destination(), memberSecond.service(), memberSecond.application(),
                memberSecond.action(), memberSecond.log(), memberSecond.comment(), memberSecond.extras());

        stored.set(new PolicySnapshot(
                metaAt(T1),
                List.of(new Section("sec-1-shifted", "Access Layer", "CP access layer", null,
                        List.of(anchorTop, createdMerged, oldDisabledShifted, memberTopEnabled, memberSecondEnabled))),
                cpObjects));
        assertEquals(1, service.observeCompletedCollections());
        Map<String, Object> stageOneView = service.get(cpProposalId).body();
        assertEquals("OBSERVED_PARTIAL", stageOneView.get("observationState"));
        @SuppressWarnings("unchecked")
        Map<String, Object> stageOneMergeObs = (Map<String, Object>) items(stageOneView).get(0).get("mergeObservation");
        assertNotNull(stageOneMergeObs);
        assertEquals("CREATED_OBSERVED", stageOneMergeObs.get("newRuleObservation"));
        assertEquals("uuid:00000000-0000-4000-8000-000000000099", stageOneMergeObs.get("createdRuleKey"));
        assertEquals(2, stageOneMergeObs.get("createdRuleNumber"));
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> stageOneMembers = (List<Map<String, Object>>) stageOneMergeObs.get("memberObservations");
        assertEquals(List.of("PENDING", "PENDING"), stageOneMembers.stream().map(m -> m.get("memberObservation")).toList());

        // T2 (Full S12 applied): both member rules disabled below the newly created rule -> CREATED_OBSERVED + DISABLE_OBSERVED!
        Rule memberTopDisabled = new Rule("rule-10", "00000000-0000-4000-8000-000000000010", 4, "RULE-MERGE-A", false,
                memberTop.source(), memberTop.destination(), memberTop.service(), memberTop.application(),
                memberTop.action(), memberTop.log(), memberTop.comment(), memberTop.extras());
        Rule memberSecondDisabled = new Rule("rule-11", "00000000-0000-4000-8000-000000000011", 5, "RULE-MERGE-B", false,
                memberSecond.source(), memberSecond.destination(), memberSecond.service(), memberSecond.application(),
                memberSecond.action(), memberSecond.log(), memberSecond.comment(), memberSecond.extras());

        stored.set(new PolicySnapshot(
                metaAt(T2),
                List.of(new Section("sec-1-shifted", "Access Layer", "CP access layer", null,
                        List.of(anchorTop, createdMerged, oldDisabledShifted, memberTopDisabled, memberSecondDisabled))),
                cpObjects));
        assertEquals(1, service.observeCompletedCollections());
        Map<String, Object> cpDone = service.get(cpProposalId).body();
        assertEquals("OBSERVED_COMPLETE", cpDone.get("observationState"));
        Map<String, Object> cpItem = items(cpDone).get(0);
        assertEquals("MERGE_OBSERVED", cpItem.get("itemObservation"));
        assertEquals(T2, cpItem.get("observedAt"));
        @SuppressWarnings("unchecked")
        Map<String, Object> cpShape = (Map<String, Object>) cpItem.get("mergeShape");
        assertEquals("PROPOSED", cpShape.get("shapeStatus"), "approved merge shape stays PROPOSED after members are disabled");
        @SuppressWarnings("unchecked")
        Map<String, Object> cpMergeObs = (Map<String, Object>) cpItem.get("mergeObservation");
        assertEquals("CREATED_OBSERVED", cpMergeObs.get("newRuleObservation"));
        assertEquals("uuid:00000000-0000-4000-8000-000000000099", cpMergeObs.get("createdRuleKey"));
        assertEquals("rule-99", cpMergeObs.get("createdRuleId"));
        assertNull(cpMergeObs.get("driftReason"));
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> cpMembers = (List<Map<String, Object>>) cpMergeObs.get("memberObservations");
        assertEquals("uuid:00000000-0000-4000-8000-000000000010", cpMembers.get(0).get("ruleKey"));
        assertEquals("DISABLE_OBSERVED", cpMembers.get(0).get("memberObservation"));
        assertEquals("uuid:00000000-0000-4000-8000-000000000011", cpMembers.get(1).get("ruleKey"));
        assertEquals("DISABLE_OBSERVED", cpMembers.get(1).get("memberObservation"));

        // Palo Alto (PAN) device group + Pre rules phase with profile-setting/group and zones:
        String panPolicyId = "pol-pan-s12-01";
        AtomicReference<PolicySnapshot> panStored = new AtomicReference<>();
        PolicyProposalService panService = new PolicyProposalService(
                new InMemoryPolicyProposalRepository(),
                id -> panPolicyId.equals(id) ? Optional.ofNullable(panStored.get()) : Optional.empty(),
                Clock.fixed(T_APPROVE, ZoneOffset.UTC));
        Map<String, PolicyObject> panObjects = new LinkedHashMap<>();
        panObjects.put("addr-1", new PolicyObject("addr-1", "OBJ-DST-01", "address", List.of(), List.of("ip-netmask: 198.51.100.10/32"), "RESOLVED"));
        panObjects.put("addr-2", new PolicyObject("addr-2", "OBJ-DST-02", "address", List.of(), List.of("ip-netmask: 198.51.100.11/32"), "RESOLVED"));
        panObjects.put("src-1", new PolicyObject("src-1", "OBJ-SRC-01", "address", List.of(), List.of("ip-netmask: 192.0.2.20/32"), "RESOLVED"));
        panObjects.put("svc-443", new PolicyObject("svc-443", "OBJ-SVC-443", "service", List.of(), List.of("protocol/tcp/port: 443"), "RESOLVED"));
        Map<String, List<String>> panExtras = Map.of(
                "from", List.of("ZONE-TRUST"),
                "to", List.of("ZONE-DMZ"),
                "profile-setting/group", List.of("PROF-STRICT-01"),
                "description", List.of("CHG-2001"));
        Rule panA = new Rule("pan-r1", "10000000-0000-4000-8000-000000000001", 1, "PAN-RULE-A", true,
                new Cell(List.of("src-1"), false), new Cell(List.of("addr-1"), false),
                new Cell(List.of("svc-443"), false), new Cell(List.of(), false),
                "allow", "start=no, end=yes", "", panExtras);
        Rule panB = new Rule("pan-r2", "10000000-0000-4000-8000-000000000002", 2, "PAN-RULE-B", true,
                new Cell(List.of("src-1"), false), new Cell(List.of("addr-2"), false),
                new Cell(List.of("svc-443"), false), new Cell(List.of(), false),
                "allow", "start=no, end=yes", "", panExtras);
        Metadata panMeta0 = new Metadata(panPolicyId, "pan-src-01", "PAN-MGR-01", "PAN", "dg-01", "DG-ALPHA-01",
                "DG-ALPHA-01", PolicyProposalFixtures.COLLECTED_AT, null, List.of());
        panStored.set(new PolicySnapshot(panMeta0, List.of(new Section("dg-01:pre", "Pre rules", "DG-ALPHA-01", null, List.of(panA, panB))), panObjects));

        Map<String, Object> panMergeItem = PolicyProposalFixtures.item(
                "pan-r1", "reorder", "I5", "PROVEN", "MERGE_RULES", "NO_BEHAVIOUR_CHANGE", "pan-r2", null);
        panMergeItem.put("differingCell", "destination");
        Map<String, Object> panBody = PolicyProposalFixtures.body();
        panBody.put("packageEquivalence", "EQUIVALENT");
        panBody.put("items", List.of(panMergeItem));
        String panProposalId = (String) panService.proposeAndApprove(ADMIN, panPolicyId, panBody).body().get("proposalId");

        Map<String, List<String>> panMergedExtras = new LinkedHashMap<>(panExtras);
        panMergedExtras.put("description", List.of("CHG-2001 CHG-2001"));
        Rule panCreated = new Rule("pan-r99", "10000000-0000-4000-8000-000000000099", 1, "PAN-RULE-A PAN-RULE-B", true,
                new Cell(List.of("src-1"), false), new Cell(List.of("addr-1", "addr-2"), false),
                new Cell(List.of("svc-443"), false), new Cell(List.of(), false),
                "allow", "start=no, end=yes", "", panMergedExtras);
        Rule panADisabled = new Rule("pan-r1", panA.uuid(), 2, panA.name(), false, panA.source(), panA.destination(),
                panA.service(), panA.application(), panA.action(), panA.log(), panA.comment(), panA.extras());
        Rule panBDisabled = new Rule("pan-r2", panB.uuid(), 3, panB.name(), false, panB.source(), panB.destination(),
                panB.service(), panB.application(), panB.action(), panB.log(), panB.comment(), panB.extras());
        Metadata panMeta1 = new Metadata(panPolicyId, "pan-src-01", "PAN-MGR-01", "PAN", "dg-01", "DG-ALPHA-01",
                "DG-ALPHA-01", T1, null, List.of());

        // Incomplete PAN snapshot never concludes observation:
        panStored.set(new PolicySnapshot(panMeta1,
                List.of(new Section("dg-01:pre", "Pre rules", "DG-ALPHA-01", null, List.of(panCreated, panADisabled, panBDisabled))),
                panObjects,
                List.of(new CollectionFailure("dg-01", "TIMEOUT"))));
        assertEquals(0, panService.observeCompletedCollections());

        // Complete PAN snapshot observes CREATED_OBSERVED + DISABLE_OBSERVED:
        panStored.set(new PolicySnapshot(panMeta1,
                List.of(new Section("dg-01:pre", "Pre rules", "DG-ALPHA-01", null, List.of(panCreated, panADisabled, panBDisabled))),
                panObjects));
        assertEquals(1, panService.observeCompletedCollections());
        Map<String, Object> panDone = panService.get(panProposalId).body();
        assertEquals("OBSERVED_COMPLETE", panDone.get("observationState"));
        @SuppressWarnings("unchecked")
        Map<String, Object> panObs = (Map<String, Object>) items(panDone).get(0).get("mergeObservation");
        assertEquals("CREATED_OBSERVED", panObs.get("newRuleObservation"));
        assertEquals("uuid:10000000-0000-4000-8000-000000000099", panObs.get("createdRuleKey"));
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> panMembers = (List<Map<String, Object>>) panObs.get("memberObservations");
        assertEquals(List.of("DISABLE_OBSERVED", "DISABLE_OBSERVED"),
                panMembers.stream().map(m -> m.get("memberObservation")).toList());
    }

    @Test
    void s12MergeFailsClosedOnAmbiguousPositionCellSettingAndHijackedPreExistingRule() {
        Map<String, PolicyObject> objects = new LinkedHashMap<>(PolicyProposalFixtures.objects("192.0.2.10"));
        objects.put("host-b", new PolicyObject("host-b", "OBJ-HOST-02", "host", List.of(), List.of("ipv4-address: 192.0.2.11"), "RESOLVED"));
        objects.put("grp-ab", new PolicyObject("grp-ab", "GRP-HOSTS-AB", "group", List.of("host-a", "host-b"), List.of(), "RESOLVED"));

        Rule rExisting = new Rule("rule-1", "00000000-0000-4000-8000-000000000001", 1, "RULE-ANCHOR-01", true,
                new Cell(List.of("net-a"), false), new Cell(List.of("net-a"), false), new Cell(List.of("svc-https"), false),
                new Cell(List.of(), false), "Drop", "Log", "", Map.of("layer-name", List.of("LAYER-ACCESS-01")));
        Rule top = new Rule("rule-10", "00000000-0000-4000-8000-000000000010", 2, "RULE-MERGE-A", true,
                new Cell(List.of("host-a"), false), new Cell(List.of("net-a"), false), new Cell(List.of("svc-https"), false),
                new Cell(List.of(), false), "Accept", "Log", "", Map.of("layer-name", List.of("LAYER-ACCESS-01")));
        Rule second = new Rule("rule-11", "00000000-0000-4000-8000-000000000011", 3, "RULE-MERGE-B", true,
                new Cell(List.of("host-b"), false), new Cell(List.of("net-a"), false), new Cell(List.of("svc-https"), false),
                new Cell(List.of(), false), "Accept", "Log", "", Map.of("layer-name", List.of("LAYER-ACCESS-01")));
        Rule tailExisting = new Rule("rule-20", "00000000-0000-4000-8000-000000000020", 4, "RULE-TAIL-20", true,
                new Cell(List.of("any"), false), new Cell(List.of("any"), false), new Cell(List.of("svc-https"), false),
                new Cell(List.of(), false), "Drop", "Log", "", Map.of("layer-name", List.of("LAYER-ACCESS-01")));

        PolicySnapshot s0 = new PolicySnapshot(
                metaAt(PolicyProposalFixtures.COLLECTED_AT),
                List.of(
                        new Section("sec-1", "Section Alpha", "CP access layer", null, List.of(rExisting, top, second, tailExisting)),
                        new Section("sec-2", "Section Bravo", "CP access layer", null, List.of())),
                objects);

        Map<String, Object> mergeItem = PolicyProposalFixtures.item(
                "rule-10", "reorder", "I5", "PROVEN", "MERGE_RULES", "NO_BEHAVIOUR_CHANGE", "rule-11", null);
        mergeItem.put("differingCell", "source");
        Map<String, Object> body = PolicyProposalFixtures.body();
        body.put("packageEquivalence", "EQUIVALENT");
        body.put("items", List.of(mergeItem));

        Rule topDisabled = new Rule("rule-10", top.uuid(), 3, top.name(), false, top.source(), top.destination(),
                top.service(), top.application(), top.action(), top.log(), top.comment(), top.extras());
        Rule secondDisabled = new Rule("rule-11", second.uuid(), 4, second.name(), false, second.source(), second.destination(),
                second.service(), second.application(), second.action(), second.log(), second.comment(), second.extras());
        Rule validNewA = new Rule("rule-91", "00000000-0000-4000-8000-000000000091", 2, "RULE-MERGE-A RULE-MERGE-B", true,
                new Cell(List.of("host-a", "host-b"), false), new Cell(List.of("net-a"), false),
                new Cell(List.of("svc-https"), false), new Cell(List.of(), false),
                "Accept", "Log", "", Map.of("layer-name", List.of("LAYER-ACCESS-01")));

        // 1. AMBIGUOUS: two newly created rules in the section match the planned cells, action and settings.
        stored.set(s0);
        String ambigId = (String) service.proposeAndApprove(ADMIN, PolicyProposalFixtures.POLICY_ID, body).body().get("proposalId");
        Rule validNewB = new Rule("rule-92", "00000000-0000-4000-8000-000000000092", 3, "RULE-MERGE-A RULE-MERGE-B", true,
                validNewA.source(), validNewA.destination(), validNewA.service(), validNewA.application(),
                validNewA.action(), validNewA.log(), validNewA.comment(), validNewA.extras());
        stored.set(new PolicySnapshot(
                metaAt(T1),
                List.of(new Section("sec-1", "Section Alpha", "CP access layer", null,
                        renumber(rExisting, validNewA, validNewB, topDisabled, secondDisabled, tailExisting))),
                objects));
        assertEquals(1, service.observePolicy(PolicyProposalFixtures.POLICY_ID));
        Map<String, Object> ambigView = service.get(ambigId).body();
        assertEquals("STALE_SNAPSHOT", ambigView.get("observationState"));
        @SuppressWarnings("unchecked")
        Map<String, Object> ambigObs = (Map<String, Object>) items(ambigView).get(0).get("mergeObservation");
        assertEquals("AMBIGUOUS", ambigObs.get("newRuleObservation"));
        assertNull(ambigObs.get("createdRuleKey"));

        // 2. POSITION_DIFFERS: matching new rule placed above an intervening enabled rule (rExisting) instead of directly above top,
        // or placed in another section (Section Bravo) of the same layer.
        stored.set(s0);
        String posId = (String) service.proposeAndApprove(ADMIN, PolicyProposalFixtures.POLICY_ID, body).body().get("proposalId");
        stored.set(new PolicySnapshot(
                metaAt(T1),
                List.of(new Section("sec-1", "Section Alpha", "CP access layer", null,
                        renumber(validNewA, rExisting, topDisabled, secondDisabled, tailExisting))),
                objects));
        assertEquals(1, service.observePolicy(PolicyProposalFixtures.POLICY_ID));
        Map<String, Object> posView = service.get(posId).body();
        assertEquals("STALE_SNAPSHOT", posView.get("observationState"));
        assertEquals("DRIFTED", items(posView).get(0).get("itemObservation"));
        @SuppressWarnings("unchecked")
        Map<String, Object> posObs = (Map<String, Object>) items(posView).get(0).get("mergeObservation");
        assertEquals("DRIFTED", posObs.get("newRuleObservation"));
        assertEquals("POSITION_DIFFERS", posObs.get("driftReason"));

        stored.set(s0);
        String crossSecPosId = (String) service.proposeAndApprove(ADMIN, PolicyProposalFixtures.POLICY_ID, body).body().get("proposalId");
        Rule validNewInBravo = new Rule("rule-95", "00000000-0000-4000-8000-000000000095", 5, "RULE-MERGE-A RULE-MERGE-B", true,
                validNewA.source(), validNewA.destination(), validNewA.service(), validNewA.application(),
                validNewA.action(), validNewA.log(), validNewA.comment(), validNewA.extras());
        stored.set(new PolicySnapshot(
                metaAt(T1),
                List.of(
                        new Section("sec-1", "Section Alpha", "CP access layer", null,
                                renumber(rExisting, topDisabled, secondDisabled, tailExisting)),
                        new Section("sec-2", "Section Bravo", "CP access layer", null,
                                List.of(validNewInBravo))),
                objects));
        assertEquals(1, service.observePolicy(PolicyProposalFixtures.POLICY_ID));
        @SuppressWarnings("unchecked")
        Map<String, Object> crossSecPosObs = (Map<String, Object>) items(service.get(crossSecPosId).body()).get(0).get("mergeObservation");
        assertEquals("DRIFTED", crossSecPosObs.get("newRuleObservation"));
        assertEquals("POSITION_DIFFERS", crossSecPosObs.get("driftReason"));

        // 3. CELL_DIFFERS: new rule directly above top uses group reference [grp-ab] instead of planned cell references [host-a, host-b].
        stored.set(s0);
        String cellId = (String) service.proposeAndApprove(ADMIN, PolicyProposalFixtures.POLICY_ID, body).body().get("proposalId");
        Rule groupedNew = new Rule("rule-93", "00000000-0000-4000-8000-000000000093", 2, "RULE-MERGE-A RULE-MERGE-B", true,
                new Cell(List.of("grp-ab"), false), new Cell(List.of("net-a"), false),
                new Cell(List.of("svc-https"), false), new Cell(List.of(), false),
                "Accept", "Log", "", Map.of("layer-name", List.of("LAYER-ACCESS-01")));
        stored.set(new PolicySnapshot(
                metaAt(T1),
                List.of(new Section("sec-1", "Section Alpha", "CP access layer", null,
                        renumber(rExisting, groupedNew, topDisabled, secondDisabled, tailExisting))),
                objects));
        assertEquals(1, service.observePolicy(PolicyProposalFixtures.POLICY_ID));
        @SuppressWarnings("unchecked")
        Map<String, Object> cellObs = (Map<String, Object>) items(service.get(cellId).body()).get(0).get("mergeObservation");
        assertEquals("DRIFTED", cellObs.get("newRuleObservation"));
        assertEquals("CELL_DIFFERS", cellObs.get("driftReason"));

        // 4. SETTING_DIFFERS: new rule directly above top has planned cells by reference, but logging changed ("None" instead of "Log").
        stored.set(s0);
        String setId = (String) service.proposeAndApprove(ADMIN, PolicyProposalFixtures.POLICY_ID, body).body().get("proposalId");
        Rule wrongLogNew = new Rule("rule-94", "00000000-0000-4000-8000-000000000094", 2, "RULE-MERGE-A RULE-MERGE-B", true,
                new Cell(List.of("host-a", "host-b"), false), new Cell(List.of("net-a"), false),
                new Cell(List.of("svc-https"), false), new Cell(List.of(), false),
                "Accept", "None", "", Map.of("layer-name", List.of("LAYER-ACCESS-01")));
        stored.set(new PolicySnapshot(
                metaAt(T1),
                List.of(new Section("sec-1", "Section Alpha", "CP access layer", null,
                        renumber(rExisting, wrongLogNew, topDisabled, secondDisabled, tailExisting))),
                objects));
        assertEquals(1, service.observePolicy(PolicyProposalFixtures.POLICY_ID));
        @SuppressWarnings("unchecked")
        Map<String, Object> setObs = (Map<String, Object>) items(service.get(setId).body()).get(0).get("mergeObservation");
        assertEquals("DRIFTED", setObs.get("newRuleObservation"));
        assertEquals("SETTING_DIFFERS", setObs.get("driftReason"));

        // 5. Hijacked pre-existing rule (rule-20 existed in S0, moved above top and edited to [host-a, host-b]): not absent from S0!
        stored.set(s0);
        String hijackId = (String) service.proposeAndApprove(ADMIN, PolicyProposalFixtures.POLICY_ID, body).body().get("proposalId");
        Rule hijackedExisting = new Rule("rule-20", tailExisting.uuid(), 2, "RULE-MERGE-A RULE-MERGE-B", true,
                new Cell(List.of("host-a", "host-b"), false), new Cell(List.of("net-a"), false),
                new Cell(List.of("svc-https"), false), new Cell(List.of(), false),
                "Accept", "Log", "", Map.of("layer-name", List.of("LAYER-ACCESS-01")));
        stored.set(new PolicySnapshot(
                metaAt(T1),
                List.of(new Section("sec-1", "Section Alpha", "CP access layer", null,
                        renumber(rExisting, hijackedExisting, topDisabled, secondDisabled))),
                objects));
        assertEquals(1, service.observePolicy(PolicyProposalFixtures.POLICY_ID));
        Map<String, Object> hijackView = service.get(hijackId).body();
        assertNotNull(hijackView);
        assertFalse("OBSERVED_COMPLETE".equals(hijackView.get("observationState")),
                "a repurposed rule key that already existed in the pinned snapshot must never match CREATED_OBSERVED");
        @SuppressWarnings("unchecked")
        Map<String, Object> hijackObs = (Map<String, Object>) items(hijackView).get(0).get("mergeObservation");
        assertEquals("NOT_OBSERVED_YET", hijackObs.get("newRuleObservation"));
    }

    private static List<Rule> renumber(Rule... rules) {
        List<Rule> out = new ArrayList<>(rules.length);
        for (int i = 0; i < rules.length; i++) {
            Rule r = rules[i];
            out.add(new Rule(r.id(), r.uuid(), i + 1, r.name(), r.enabled(), r.source(), r.destination(),
                    r.service(), r.application(), r.action(), r.log(), r.comment(), r.extras(), r.hitCounts()));
        }
        return List.copyOf(out);
    }
}
