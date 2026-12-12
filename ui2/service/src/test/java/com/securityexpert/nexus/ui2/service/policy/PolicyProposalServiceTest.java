package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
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

import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.service.policy.PolicyProposalService.Answer;

/**
 * The proposal lifecycle, the pins and the drift refusal (POLICY_INSIGHTS_ACTIONABLE_DESIGN_2026_12_07.md section 2.4), over an
 * in-memory ledger and a mutable stored snapshot. Synthetic values only; the triggers and the audit run on PostgreSQL in the
 * integration tests.
 */
class PolicyProposalServiceTest {
    private static final Instant NOW = Instant.parse("2026-12-08T09:00:00Z");
    private static final String ALICE = "actor-alice";
    private static final String BOB = "actor-bob";

    private final InMemoryPolicyProposalRepository repo = new InMemoryPolicyProposalRepository();
    private final AtomicReference<PolicySnapshot> stored = new AtomicReference<>(PolicyProposalFixtures.snapshot());
    private final PolicyProposalService service = new PolicyProposalService(repo, id -> PolicyProposalFixtures.POLICY_ID.equals(id)
            ? Optional.ofNullable(stored.get()) : Optional.empty(), Clock.fixed(NOW, ZoneOffset.UTC));

    private static String text(Map<String, Object> map, String key) {
        return (String) map.get(key);
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> items(Map<String, Object> view) {
        return (List<Map<String, Object>>) view.get("items");
    }

    private Map<String, Object> created() {
        Answer answer = service.create(ALICE, PolicyProposalFixtures.POLICY_ID, PolicyProposalFixtures.body());
        assertTrue(answer.isOk(), () -> String.valueOf(answer.refusal()));
        return answer.body();
    }

    @Test
    void aDraftIsPinnedByTheServerToTheStoredRuleVersionsAndTheSnapshotRead() {
        PolicySnapshot snapshot = stored.get();
        Map<String, Object> view = created();
        assertEquals("DRAFT", text(view, "proposalState"));
        assertEquals("policy", text(view, "productModule"));
        assertEquals(false, view.get("digestPinned"));
        assertNotNull(text(view, "proposalDigest"), "a draft shows the digest of its content as it stands");
        assertEquals(PolicyProposalFixtures.COLLECTED_AT, text(view, "snapshotCollectedAt"));
        assertEquals(true, view.get("snapshotComplete"));
        var section = snapshot.sections().get(0);
        var ruleOne = section.rules().get(0);
        RuleVersion expected = RuleVersion.compute(snapshot, section, ruleOne);
        Map<String, Object> second = items(view).get(1);
        assertEquals("rule-1", second.get("ruleId"));
        assertEquals(expected.ruleHash(), second.get("ruleHash"));
        assertEquals(expected.objectsHash(), second.get("objectsHash"));
        assertEquals("uuid:00000000-0000-4000-8000-000000000001", second.get("ruleKey"));
        assertEquals(1, second.get("hashVersion"));
        assertEquals(List.of(1, 2, 3), items(view).stream().map(i -> i.get("stepOrder")).toList());
        Map<String, Object> reorder = items(view).get(2);
        assertEquals("uuid:00000000-0000-4000-8000-000000000001", reorder.get("targetRuleKey"));
        assertEquals(expected.ruleHash(), reorder.get("targetRuleHash"));
        assertEquals(List.of("CREATED"), repo.eventTypes);
    }

    @Test
    void aStoredMergeItemCarriesTheSharedShapeComputedOnReadAndNothingIsStoredForIt() {
        Map<String, Object> body = PolicyProposalFixtures.body();
        Map<String, Object> merge = PolicyProposalFixtures.item("rule-4", "reorder", "I5", "PROVEN", "MERGE_RULES", "NO_BEHAVIOUR_CHANGE", "rule-3", null);
        merge.put("differingCell", "source");
        body.put("items", List.of(merge));
        Answer answer = service.create(ALICE, PolicyProposalFixtures.POLICY_ID, body);
        assertTrue(answer.isOk(), () -> String.valueOf(answer.refusal()));
        @SuppressWarnings("unchecked")
        Map<String, Object> shape = (Map<String, Object>) items(answer.body()).get(0).get("mergeShape");
        assertEquals("PROPOSED", shape.get("shapeStatus"));
        assertEquals("RULE-ALPHA-03 RULE-ALPHA-04", shape.get("carriedName"));
        assertEquals("", shape.get("carriedComment"), "empty comments are skipped");
        assertEquals("Merged from rules rule-3 rule-4", shape.get("carriedDescription"));
        @SuppressWarnings("unchecked") List<String> steps = (List<String>) shape.get("mergeSteps");
        assertTrue(steps.get(0).startsWith("Add new rule at the position of rule #3 (top-most member)"));
        assertEquals("Disable rule #3 (never delete).", steps.get(1));
        assertEquals("Disable rule #4 (never delete).", steps.get(2));
        assertFalse(steps.stream().anyMatch(t -> t.contains("RULE-ALPHA")), "operator text is only in the carried fields");
        var read = service.reportDetail(text(answer.body(), "proposalId")).orElseThrow();
        assertEquals(shape.get("carriedName"), ((Map<?, ?>) items(read).get(0).get("mergeShape")).get("carriedName"));
        assertFalse(items(read).get(0).containsKey("mergeShape") && !items(read).get(0).get("mergeShape").equals(shape), "one builder, one answer");

        // The rule changed since the pin: when the target is no longer in the stored snapshot the shape says so, never a guess.
        stored.set(null);
        var gone = service.get(text(answer.body(), "proposalId")).body();
        assertEquals("NOT_EVALUABLE", ((Map<?, ?>) items(gone).get(0).get("mergeShape")).get("shapeStatus"));
        assertEquals("RULE_NOT_IN_SNAPSHOT", ((Map<?, ?>) items(gone).get(0).get("mergeShape")).get("shapeReason"));
    }

    @Test
    void operatorInputIsValidatedAgainstClosedWordsAndNothingIsStoredByARefusal() {
        Map<String, Object> noReason = PolicyProposalFixtures.body();
        noReason.put("items", List.of(PolicyProposalFixtures.item("rule-2", "unused", "I10", "INDICATED", "KEEP_WITH_REASON", "RETENTION_NOTE", null, "short")));
        assertEquals("KEEP_REASON_REQUIRED", service.create(ALICE, PolicyProposalFixtures.POLICY_ID, noReason).refusal().code());

        Map<String, Object> duplicate = PolicyProposalFixtures.body();
        duplicate.put("items", List.of(
                PolicyProposalFixtures.item("rule-2", "disabled", "I8", "PROVEN", "DELETE_RULE", "BEHAVIOUR_MAY_CHANGE", null, null),
                PolicyProposalFixtures.item("rule-2", "disabled", "I8", "PROVEN", "DISABLE_RULE", "BEHAVIOUR_MAY_CHANGE", null, null)));
        assertEquals("PROPOSAL_DUPLICATE_RULE", service.create(ALICE, PolicyProposalFixtures.POLICY_ID, duplicate).refusal().code());

        Map<String, Object> unknownRule = PolicyProposalFixtures.body();
        unknownRule.put("items", List.of(PolicyProposalFixtures.item("rule-99", "disabled", "I8", "PROVEN", "DELETE_RULE", "BEHAVIOUR_MAY_CHANGE", null, null)));
        var missing = service.create(ALICE, PolicyProposalFixtures.POLICY_ID, unknownRule).refusal();
        assertEquals("RULE_NOT_IN_SNAPSHOT", missing.code());
        assertEquals(409, missing.status());

        for (String[] bad : new String[][] {{"optionKind", "FORMAT_DISK"}, {"findingQueue", "everything"}, {"insightType", "I99"},
                {"evidenceGrade", "SURE"}, {"changeEffect", "NONE"}}) {
            Map<String, Object> body = PolicyProposalFixtures.body();
            Map<String, Object> item = PolicyProposalFixtures.item("rule-2", "disabled", "I8", "PROVEN", "DELETE_RULE", "BEHAVIOUR_MAY_CHANGE", null, null);
            item.put(bad[0], bad[1]);
            body.put("items", List.of(item));
            assertEquals("PROPOSAL_ITEM_INVALID", service.create(ALICE, PolicyProposalFixtures.POLICY_ID, body).refusal().code(), bad[0]);
        }
        Map<String, Object> noTarget = PolicyProposalFixtures.body();
        noTarget.put("items", List.of(PolicyProposalFixtures.item("rule-3", "reorder", "I7", "PROVEN", "REORDER_RULE", "NO_BEHAVIOUR_CHANGE", null, null)));
        assertEquals("PROPOSAL_ITEM_INVALID", service.create(ALICE, PolicyProposalFixtures.POLICY_ID, noTarget).refusal().code());
        Map<String, Object> addressToken = PolicyProposalFixtures.body();
        Map<String, Object> withAddress = PolicyProposalFixtures.item("rule-2", "disabled", "I8", "PROVEN", "DELETE_RULE", "BEHAVIOUR_MAY_CHANGE", null, null);
        withAddress.put("evidenceCodes", List.of("SRC_192.0.2.10"));
        addressToken.put("items", List.of(withAddress));
        assertEquals("PROPOSAL_ITEM_INVALID", service.create(ALICE, PolicyProposalFixtures.POLICY_ID, addressToken).refusal().code(), "no address in evidence");
        Map<String, Object> noTitle = PolicyProposalFixtures.body();
        noTitle.put("title", "  ");
        assertEquals("PROPOSAL_TITLE_INVALID", service.create(ALICE, PolicyProposalFixtures.POLICY_ID, noTitle).refusal().code());
        assertEquals(404, service.create(ALICE, "pol-unknown", PolicyProposalFixtures.body()).refusal().status());
        assertTrue(repo.headers.isEmpty(), "a refusal stores nothing");
    }

    @Test
    void aKeepWithReasonStoresTheReasonAndAWarningIsStoredNotRefused() {
        Map<String, Object> body = PolicyProposalFixtures.body();
        Map<String, Object> keep = PolicyProposalFixtures.item("rule-4", "broad", "I6", "INDICATED", "KEEP_WITH_REASON", "RETENTION_NOTE", null,
                "Required by the quarterly vendor access contract.");
        keep.put("policyWarnings", List.of("TOUCHES_PERMISSIVE_RULE", "NO_OWNER_RECORDED"));
        body.put("items", List.of(keep));
        Answer answer = service.create(ALICE, PolicyProposalFixtures.POLICY_ID, body);
        assertTrue(answer.isOk());
        assertEquals("Required by the quarterly vendor access contract.", items(answer.body()).get(0).get("decisionReason"));
        assertEquals(List.of("TOUCHES_PERMISSIVE_RULE", "NO_OWNER_RECORDED"), items(answer.body()).get(0).get("policyWarnings"));
    }

    @Test
    void submitPinsTheDigestAndApproveNeedsTheDigestTheApproverSaw() {
        Map<String, Object> view = created();
        String id = text(view, "proposalId");
        Answer submitted = service.submit(ALICE, false, id);
        assertTrue(submitted.isOk());
        assertEquals("SUBMITTED", text(submitted.body(), "proposalState"));
        assertEquals(true, submitted.body().get("digestPinned"));
        String digest = text(submitted.body(), "proposalDigest");
        assertEquals(digest, text(view, "proposalDigest"), "the draft digest is the digest that is pinned");

        assertEquals("EXPECTED_DIGEST_REQUIRED", service.approve(BOB, id, Map.of()).refusal().code());
        assertEquals("EXPECTED_DIGEST_REQUIRED", service.approve(BOB, id, Map.of("expectedProposalDigest", "nothex")).refusal().code());
        var wrong = service.approve(BOB, id, Map.of("expectedProposalDigest", "0".repeat(64))).refusal();
        assertEquals("PROPOSAL_CHANGED_DURING_APPROVAL", wrong.code());
        assertEquals(409, wrong.status());
        assertEquals("SUBMITTED", repo.headers.get(id).state(), "a refused approval changes nothing");

        Answer approved = service.approve(BOB, id, Map.of("expectedProposalDigest", digest));
        assertTrue(approved.isOk(), () -> String.valueOf(approved.refusal()));
        assertEquals("APPROVED", text(approved.body(), "proposalState"));
        assertEquals("WAITING_COLLECTION", text(approved.body(), "observationState"));
        assertEquals(BOB, text(approved.body(), "approvedBy"));
        assertEquals(digest, text(approved.body(), "proposalDigest"));
        assertEquals(List.of("CREATED", "SUBMITTED", "APPROVED"), repo.eventTypes);
        assertEquals("PROPOSAL_STATE_NOT_ALLOWED", service.approve(BOB, id, Map.of("expectedProposalDigest", digest)).refusal().code(),
                "an approved proposal is approved once");
        assertEquals("PROPOSAL_STATE_NOT_ALLOWED", service.withdraw(ALICE, false, id).refusal().code());
    }

    @Test
    void aRuleChangedInALaterCollectionRefusesTheApprovalNamingTheDriftedItems() {
        Map<String, Object> view = created();
        String id = text(view, "proposalId");
        String digest = text(view, "proposalDigest");
        // a later collection: the object the source of rule 1 uses now holds another address (objects hash of rule 1 changes)
        stored.set(PolicyProposalFixtures.snapshot("2026-12-08T08:00:00Z", "192.0.2.77", "Accept"));
        Answer refused = service.approve(BOB, id, Map.of("expectedProposalDigest", digest));
        assertFalse(refused.isOk());
        assertEquals(409, refused.refusal().status());
        assertEquals("RULE_CHANGED_WHILE_REVIEWING", refused.refusal().code());
        Map<Integer, String> reasons = new LinkedHashMap<>();
        for (Map<String, Object> d : refused.refusal().drifted()) reasons.put((Integer) d.get("stepOrder"), (String) d.get("driftReason"));
        assertEquals(Map.of(2, "OBJECTS_CHANGED"), reasons, "only the rule whose source object changed; its target pin is the rule hash");
        assertEquals("DRAFT", repo.headers.get(id).state(), "a drift refusal changes nothing");

        // the rule itself changed (its action): the rule hash drifts
        stored.set(PolicyProposalFixtures.snapshot("2026-12-08T08:30:00Z", "192.0.2.10", "Drop"));
        var ruleChanged = service.approve(BOB, id, Map.of("expectedProposalDigest", digest)).refusal();
        assertEquals("RULE_CHANGED_WHILE_REVIEWING", ruleChanged.code());
        assertTrue(ruleChanged.drifted().stream().anyMatch(d -> "RULE_CHANGED".equals(d.get("driftReason")) && Integer.valueOf(2).equals(d.get("stepOrder"))));
        assertTrue(ruleChanged.drifted().stream().anyMatch(d -> "TARGET_RULE_CHANGED".equals(d.get("driftReason")) && Integer.valueOf(3).equals(d.get("stepOrder"))));

        // an unrelated recollection (same rules, new time) does not drift
        stored.set(PolicyProposalFixtures.snapshot("2026-12-08T08:45:00Z", "192.0.2.10", "Accept"));
        assertTrue(service.approve(BOB, id, Map.of("expectedProposalDigest", digest)).isOk());
    }

    @Test
    void cloneToDraftRepinsToTheLatestSnapshotAndDropsAndCountsAMissingRule() {
        Map<String, Object> view = created();
        String id = text(view, "proposalId");
        stored.set(PolicyProposalFixtures.snapshot("2026-12-08T08:00:00Z", "192.0.2.77", "Accept"));
        Answer clone = service.clone(BOB, id);
        assertTrue(clone.isOk(), () -> String.valueOf(clone.refusal()));
        assertEquals("DRAFT", text(clone.body(), "proposalState"));
        assertEquals(id, text(clone.body(), "supersedesProposalId"));
        assertNotEquals(text(view, "correlationId"), text(clone.body(), "correlationId"));
        assertEquals(0, clone.body().get("droppedItems"));
        assertNotEquals(items(view).get(1).get("objectsHash"), items(clone.body()).get(1).get("objectsHash"), "re-pinned to the new objects");
        // the cloned draft now approves
        assertTrue(service.approve(BOB, text(clone.body(), "proposalId"), Map.of("expectedProposalDigest", text(clone.body(), "proposalDigest"))).isOk());

        // a rule that left the snapshot is dropped and counted, never kept with a stale pin
        PolicySnapshot withoutRuleTwo = PolicyProposalFixtures.snapshot();
        var section = withoutRuleTwo.sections().get(0);
        var trimmed = new PolicySnapshot(withoutRuleTwo.metadata(), List.of(new PolicySnapshot.Section(section.id(), section.name(), section.source(),
                section.parentRuleId(), section.rules().stream().filter(r -> !r.id().equals("rule-2")).toList())), withoutRuleTwo.objects());
        stored.set(trimmed);
        Answer partial = service.clone(BOB, id);
        assertTrue(partial.isOk());
        assertEquals(1, partial.body().get("droppedItems"));
        assertEquals(List.of(1), partial.body().get("droppedStepOrders"));
        assertEquals(2, items(partial.body()).size());
    }

    @Test
    void proposeAndApproveStoresAndApprovesInOneStepAndNeedsACompleteSnapshot() {
        Answer one = service.proposeAndApprove(BOB, PolicyProposalFixtures.POLICY_ID, PolicyProposalFixtures.body());
        assertTrue(one.isOk(), () -> String.valueOf(one.refusal()));
        assertEquals("APPROVED", text(one.body(), "proposalState"));
        assertEquals(BOB, text(one.body(), "createdBy"));
        assertEquals(BOB, text(one.body(), "approvedBy"));
        assertEquals(List.of("CREATED", "APPROVED"), repo.eventTypes);

        PolicySnapshot base = PolicyProposalFixtures.snapshot();
        stored.set(new PolicySnapshot(base.metadata(), base.sections(), base.objects(),
                List.of(new PolicySnapshot.CollectionFailure("layer-1", "TIMEOUT"))));
        var incomplete = service.proposeAndApprove(BOB, PolicyProposalFixtures.POLICY_ID, PolicyProposalFixtures.body()).refusal();
        assertEquals("SNAPSHOT_NOT_COMPLETE", incomplete.code());
        assertEquals(1, repo.headers.size(), "the refused one-click stored nothing");
        // a draft may still be saved against an incomplete snapshot; the header says so and the approval is refused
        Answer draft = service.create(ALICE, PolicyProposalFixtures.POLICY_ID, PolicyProposalFixtures.body());
        assertTrue(draft.isOk());
        assertEquals(false, draft.body().get("snapshotComplete"));
        assertEquals("SNAPSHOT_NOT_COMPLETE", service.approve(BOB, text(draft.body(), "proposalId"),
                Map.of("expectedProposalDigest", text(draft.body(), "proposalDigest"))).refusal().code());
    }

    @Test
    void theHashesTheClientSawAreCheckedAtCreationToo() {
        PolicySnapshot snapshot = stored.get();
        RuleVersion version = RuleVersion.compute(snapshot, snapshot.sections().get(0), snapshot.sections().get(0).rules().get(1));
        Map<String, Object> body = PolicyProposalFixtures.body();
        Map<String, Object> item = PolicyProposalFixtures.item("rule-2", "disabled", "I8", "PROVEN", "DELETE_RULE", "BEHAVIOUR_MAY_CHANGE", null, null);
        item.put("expectedRuleHash", version.ruleHash());
        item.put("expectedObjectsHash", version.objectsHash());
        body.put("items", List.of(item));
        assertTrue(service.create(ALICE, PolicyProposalFixtures.POLICY_ID, body).isOk(), "the same hashes pass");
        item.put("expectedRuleHash", "1".repeat(64));
        body.put("items", List.of(item));
        var stale = service.create(ALICE, PolicyProposalFixtures.POLICY_ID, body).refusal();
        assertEquals("RULE_CHANGED_WHILE_REVIEWING", stale.code());
        assertEquals(1, stale.drifted().size());
        assertEquals(1, repo.headers.size());
    }

    @Test
    void rejectNeedsASubmittedProposalAndAReasonAndWithdrawBelongsToTheAuthorOrAnApprover() {
        Map<String, Object> view = created();
        String id = text(view, "proposalId");
        assertEquals("PROPOSAL_STATE_NOT_ALLOWED", service.reject(BOB, id, Map.of("reason", "The scope is too wide for one window.")).refusal().code(),
                "a draft is not rejected");
        assertEquals("PROPOSAL_NOT_YOURS", service.submit(BOB, false, id).refusal().code(), "another operator may not submit it");
        assertTrue(service.submit(ALICE, false, id).isOk());
        assertEquals("REJECTION_REASON_REQUIRED", service.reject(BOB, id, Map.of("reason", "no")).refusal().code());
        assertEquals("REJECTION_REASON_REQUIRED", service.reject(BOB, id, Map.of()).refusal().code());
        Answer rejected = service.reject(BOB, id, Map.of("reason", "The scope is too wide for one window."));
        assertTrue(rejected.isOk());
        assertEquals("REJECTED", text(rejected.body(), "proposalState"));
        assertEquals("The scope is too wide for one window.", text(rejected.body(), "rejectionReason"));
        assertEquals("PROPOSAL_STATE_NOT_ALLOWED", service.withdraw(ALICE, false, id).refusal().code(), "a rejected proposal is final");

        String second = text(created(), "proposalId");
        assertEquals("PROPOSAL_NOT_YOURS", service.withdraw(BOB, false, second).refusal().code());
        assertTrue(service.withdraw(BOB, true, second).isOk(), "an approver may withdraw");
        assertEquals("WITHDRAWN", repo.headers.get(second).state());
        assertEquals("PROPOSAL_NOT_FOUND", service.get("not-a-uuid").refusal().code());
        assertEquals(404, service.get("00000000-0000-4000-8000-00000000ffff").refusal().status());
    }

    @Test
    void aDraftIsEditedByItsAuthorAndTheEditChangesTheDigestButASubmittedOneIsFrozen() {
        Map<String, Object> view = created();
        String id = text(view, "proposalId");
        Map<String, Object> edit = PolicyProposalFixtures.body();
        edit.put("title", "Edited title of the cleanup");
        edit.put("items", List.of(PolicyProposalFixtures.item("rule-2", "disabled", "I8", "PROVEN", "DELETE_RULE", "BEHAVIOUR_MAY_CHANGE", null, null)));
        assertEquals("PROPOSAL_NOT_YOURS", service.update(BOB, false, id, edit).refusal().code());
        Answer edited = service.update(ALICE, false, id, edit);
        assertTrue(edited.isOk());
        assertEquals(1, items(edited.body()).size());
        assertNotEquals(text(view, "proposalDigest"), text(edited.body(), "proposalDigest"));
        assertEquals(List.of("CREATED", "UPDATED"), repo.eventTypes);
        assertTrue(service.submit(ALICE, false, id).isOk());
        assertEquals("PROPOSAL_STATE_NOT_ALLOWED", service.update(ALICE, false, id, edit).refusal().code());
    }

    @Test
    void theListNamesTheCountAndAnApprovalOfAnUnknownDigestOrProposalIsRefused() {
        created();
        created();
        Answer list = service.list(PolicyProposalFixtures.POLICY_ID);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> rows = (List<Map<String, Object>>) list.body().get("proposals");
        assertEquals(2, rows.size());
        assertEquals(3, rows.get(0).get("itemCount"));
        assertNull(rows.get(0).get("items"), "the list carries headers only");
        assertEquals(404, service.approve(BOB, "00000000-0000-4000-8000-00000000ffff", Map.of("expectedProposalDigest", "a".repeat(64))).refusal().status());
        List<String> ids = new ArrayList<>();
        rows.forEach(r -> ids.add((String) r.get("proposalId")));
        assertEquals(2, ids.stream().distinct().count());
    }

    @Test
    void aReportRunAppendsOneReportGeneratedEventAndChangesNoStateHeaderOrItem() {
        Map<String, Object> view = created();
        String id = text(view, "proposalId");
        String digest = text(view, "proposalDigest");
        assertTrue(service.submit(ALICE, false, id).isOk());
        assertTrue(service.approve(BOB, id, Map.of("expectedProposalDigest", digest)).isOk());
        var headerBefore = repo.headers.get(id);
        var itemsBefore = repo.items.get(id);
        Instant collected = Instant.parse(PolicyProposalFixtures.COLLECTED_AT);

        assertTrue(service.recordReportGenerated(BOB, id, collected));

        assertEquals(List.of("CREATED", "SUBMITTED", "APPROVED", "REPORT_GENERATED"), repo.eventTypes);
        var event = repo.events(id).get(3);
        assertEquals("REPORT_GENERATED", event.eventType());
        assertEquals(BOB, event.actor());
        assertEquals(NOW, event.occurredAt(), "the time is the service clock's");
        assertEquals(digest, event.proposalDigestHex());
        assertEquals(collected, event.snapshotCollectedAt());
        assertEquals("APPROVED", event.fromState());
        assertEquals("APPROVED", event.toState());
        assertEquals(headerBefore, repo.headers.get(id), "no state or header change");
        assertEquals(itemsBefore, repo.items.get(id), "no item change");
        assertEquals(digest, text(service.get(id).body(), "proposalDigest"), "the digest is unchanged");
    }

    @Test
    void aReportRunOnADraftRecordsTheDigestOfTheContentAsItStandsAndAnUnknownProposalRecordsNothing() {
        Map<String, Object> view = created();
        String id = text(view, "proposalId");
        assertTrue(service.recordReportGenerated(ALICE, id, Instant.parse(PolicyProposalFixtures.COLLECTED_AT)));
        assertEquals(text(view, "proposalDigest"), repo.events(id).get(1).proposalDigestHex());
        assertEquals("DRAFT", repo.headers.get(id).state());
        assertFalse(service.recordReportGenerated(ALICE, "00000000-0000-4000-8000-00000000ffff", null));
        assertFalse(service.recordReportGenerated(" ", id, null), "no actor, no event");
        assertEquals(List.of("CREATED", "REPORT_GENERATED"), repo.eventTypes);
    }
}
