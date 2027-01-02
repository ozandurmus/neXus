package com.securityexpert.nexus.ui2.service.change;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Supplier;

import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import com.fasterxml.jackson.databind.ObjectMapper;

import com.securityexpert.nexus.ui2.persistence.policy.PolicyRuleIndexRepository;
import com.securityexpert.nexus.ui2.persistence.policy.RuleChangeJobRepository;
import com.securityexpert.nexus.ui2.persistence.rulechange.RuleChangeRunRepository;
import com.securityexpert.nexus.ui2.persistence.rulechange.RuleChangeSettingsRepository;
import com.securityexpert.nexus.ui2.platform.JobWindowPolicy;
import com.securityexpert.nexus.ui2.platform.policyedit.MergeOrder;
import com.securityexpert.nexus.ui2.platform.policyedit.NameFormats;
import com.securityexpert.nexus.ui2.platform.policyedit.RuleWriteJobs;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeLock;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeRequestLines;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeVendor;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.RehearsalProof;
import com.securityexpert.nexus.ui2.policy.RuleChangeDigest;
import com.securityexpert.nexus.ui2.policy.RuleComparison;
import com.securityexpert.nexus.ui2.policy.StoredRuleContent;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;

/**
 * {@code RULE_MERGE_WRITE_CONTRACT_2026_12_30} sections 2 and 5: the job made from a proven merge, its approval, what refuses
 * it, and the take back made from its records. Synthetic data only.
 */
class RuleChangeMergeJobTest {

    private static final String POLICY = "policy-1", SOURCE = "mgr-1", DOMAIN = "domain-1", REQUEST = "OCO123456";
    private static final String FIRST = "11111111-0000-4000-8000-000000000001";
    private static final String BETWEEN = "22222222-0000-4000-8000-000000000001";
    private static final String SECOND = "33333333-0000-4000-8000-000000000001";
    private static final String TEXT = "Disabled by Overwatch job Merge rules " + REQUEST;
    private static final Instant NOW = Instant.parse("2026-12-30T06:00:00Z");

    private final Map<String, PolicySnapshot.PolicyObject> objects = new LinkedHashMap<>();
    private final RuleChangeJobRepository jobs = mock(RuleChangeJobRepository.class);
    private final RuleChangeSettingsRepository settings = mock(RuleChangeSettingsRepository.class);
    private final RuleChangeRunRepository runs = mock(RuleChangeRunRepository.class);
    private List<PolicySnapshot.Rule> rules = new ArrayList<>();

    RuleChangeMergeJobTest() {
        object("any", "ANY", "any");
        object("targets", "Policy Targets", "gateway");
        object("c1", "client-one", "address", "ipv4-address: 198.51.100.1");
        object("c2", "client-two", "address", "ipv4-address: 198.51.100.2");
        object("c9", "client-nine", "address", "ipv4-address: 198.51.100.9");
        object("s1", "server-one", "address", "ipv4-address: 192.0.2.1");
        object("https", "https", "service", "protocol: tcp", "port: 443");
        object("opaque", "dynamic-one", "dynamic-object");
        rules.add(rule(FIRST, 1, "wide-one", "c1", "Accept", true, ""));
        rules.add(rule(BETWEEN, 2, "between-one", "c9", "Drop", true, "kept"));
        rules.add(rule(SECOND, 3, "wide-two", "c2", "Accept", true, "opened for juliet"));
        when(settings.dailyRuleLimit(SOURCE)).thenReturn(200);
        when(settings.jobRuleLimit(SOURCE)).thenReturn(3);
        rehearsed(green());
    }

    /** What a rehearsal of a merge shows when every fact held. */
    private static Map<String, String> green() {
        var facts = new LinkedHashMap<String, String>();
        for (String key : List.of("T8 SESSIONS_UNDERSTOOD", "T6 PLACED_ABOVE", "T6 NAME_KEPT", "T6 COMMENT_KEPT",
                "T6 UNSENT_TIME_IS_ANY", "T6 UNSENT_VPN_IS_ANY", "T6 UNSENT_CONTENT_IS_ANY",
                "T6 DISABLED_BESIDE_NEW_RULE", "T6 OLD_RULES_ONLY_DISABLED", "T9 LOCK_RELEASED", "T9 RULES_GONE")) {
            facts.put(key, "YES");
        }
        facts.put("T7 LOCK_SEEN_BY_OTHERS", "LOCKED_BY_OTHER_SESSION");
        return facts;
    }

    /** What the store finds for the same order; null: no rehearsal of it. */
    private void rehearsed(Map<String, String> facts) {
        when(jobs.rehearsal(eq(SOURCE), any(), any(), any())).thenReturn(
                Optional.ofNullable(facts).map(seen -> new RehearsalProof.Rehearsal(seen, Set.of())));
    }

    // ---- the job ----

    @Test
    void thePreviewIsToldWhatIsInTheWayOfAMerge() {
        var service = new RuleChangeWriteService(jobs, settings, Map::of, Clock.fixed(NOW, ZoneOffset.UTC));
        assertEquals("VENDOR_SWITCH_OFF", service.whyNoMerge(SOURCE, DOMAIN));
        when(settings.vendorEnabled(RuleChangeVendor.CHECK_POINT)).thenReturn(true);
        assertEquals("TARGET_NOT_PERMITTED", service.whyNoMerge(SOURCE, DOMAIN));
        when(settings.targetAllowed(SOURCE, DOMAIN)).thenReturn(true);
        assertNull(service.whyNoMerge(SOURCE, DOMAIN));
    }

    @Test
    void theJobHoldsTheMergedRuleThenTheOldRulesWithTheBodiesARunWouldSend() {
        var answer = create(true);

        assertEquals(201, answer.status(), answer.body()::toString);
        assertEquals(3, answer.body().get("ruleCount"));
        assertEquals(1, answer.body().get("newRules"));
        var stored = stored();
        assertEquals("Merge rules " + REQUEST, stored.job().name());
        assertEquals("WRITE", stored.job().action());
        assertEquals("CHECKED", stored.job().state(), "a job is stored; it still needs its approval");
        assertEquals(3, stored.job().selectedRules());
        assertTrue(stored.write().rehearsal());
        assertEquals(List.of("RULE W8 OCO-11111111-1", "OLD_RULE C3 wide-one", "OLD_RULE C3 wide-two"),
                stored.write().items().stream().map(i -> i.kind() + " " + i.requestLine() + " " + i.name()).toList());
        assertEquals("{\"layer\":\"Network\",\"position\":{\"above\":\"" + FIRST + "\"},\"name\":\"OCO-11111111-1\","
                + "\"source\":[{\"asOldRule\":[\"client-one\"]},{\"asOldRule\":[\"client-two\"]}],"
                + "\"destination\":[{\"asOldRule\":[\"server-one\"]}],\"service\":[{\"asOldRule\":[\"https\"]}],"
                + "\"action\":\"Accept\",\"track\":{\"type\":\"Log\",\"accounting\":false,\"alert\":\"false\","
                + "\"per-connection\":false,\"per-session\":false},\"install-on\":[\"Policy Targets\"],\"enabled\":true,"
                + "\"comments\":\"" + REQUEST + "\"}", body(stored, 0));
        assertEquals(disable(FIRST, TEXT), body(stored, 1));
        assertEquals(disable(SECOND, "opened for juliet " + TEXT), body(stored, 2));
        assertEquals(RuleChangeRequestLines.merge(), stored.write().header().requestLines());
        assertEquals(3, stored.write().header().changeCount());
        assertEquals(FIRST, stored.write().header().anchorUid());

        var order = RuleChangeWriteService.ordered(stored.write().header().planJson()).orElseThrow();
        assertTrue(order.proven());
        var merge = order.write().merge();
        assertEquals("source", merge.unionCell());
        assertEquals(List.of(FIRST, SECOND), merge.oldRules().stream().map(RuleChangeDigest.OldRule::uid).toList());
        assertEquals(List.of(BETWEEN), merge.between());
        assertEquals(digest(rules.get(2)), merge.oldRules().get(1).contentDigest());
        assertEquals(stored.job().digest(), RuleChangeDigest.write(null, order.settings(),
                stored.write().header().requestLines(), order.write()), "what is read back is what was approved");
    }

    private static String disable(String uid, String comment) {
        return "{\"layer\":\"Network\",\"uid\":\"" + uid + "\",\"enabled\":false,\"comments\":\"" + comment + "\"}";
    }

    @Test
    void onlyAProvenPlanBecomesAJob() {
        // Whether the second rule holds more cannot be told.
        rules.set(2, rule(SECOND, 3, "wide-two", "c2", "opaque", "Accept", true, ""));
        refused("CANNOT_TELL", create(true));

        // The rule between can be read by nobody.
        rules.set(2, rule(SECOND, 3, "wide-two", "c2", "Accept", true, ""));
        rules.set(1, rule(BETWEEN, 2, "between-one", "opaque", "Drop", true, ""));
        refused("CANNOT_TELL", create(true));

        // It overlaps with the second old rule, which the merged rule would lift above it.
        rules.set(1, rule(BETWEEN, 2, "between-one", "c2", "Drop", true, ""));
        refused("PLAN_REFUSED", create(true));

        rules.remove(2);
        refused("PLAN_REFUSED", create(true));
        verify(jobs, never()).createWrite(any(), any(), any(), any());
    }

    @Test
    void paloAltoAndTheGlobalDomainStayRefused() {
        refused("PLAN_REFUSED", service(() -> ProtectedSites.NONE).createMerge(order(), snapshot("PAN", "domain-one", NOW),
                List.of(), NameFormats.DEFAULTS, asked(true, null)));
        refused("PLAN_REFUSED", service(() -> ProtectedSites.NONE).createMerge(order(), snapshot("CP", "Global", NOW),
                List.of(), NameFormats.DEFAULTS, asked(true, null)));
        verify(jobs, never()).createWrite(any(), any(), any(), any());
    }

    @Test
    void aRealRunNeedsARehearsalOfTheSameMergeWithEveryFactSettled() {
        rehearsed(null);
        refused("REHEARSAL_REQUIRED", create(false));

        for (String open : List.of("T6 DISABLED_BESIDE_NEW_RULE", "T6 OLD_RULES_ONLY_DISABLED", "T7 LOCK_SEEN_BY_OTHERS",
                "T9 RULES_GONE")) {
            var facts = green();
            facts.put(open, "NO");
            rehearsed(facts);
            assertEquals(409, create(false).status(), open);
            facts.remove(open);
            rehearsed(facts);
            assertEquals(409, create(false).status(), open + " not seen");
        }
        verify(jobs, never()).createWrite(any(), any(), any(), any());

        rehearsed(green());
        var answer = create(false);
        assertEquals(201, answer.status(), answer.body()::toString);
        assertFalse(stored().write().rehearsal());
    }

    @Test
    void anotherJobNameIsAnotherCommentAndSoAnotherOrder() {
        var other = service(() -> ProtectedSites.NONE).createMerge(order(), snapshot(), List.of(), NameFormats.DEFAULTS,
                asked(true, "Merge for tango"));

        assertEquals(201, other.status(), other.body()::toString);
        assertTrue(body(stored(), 1).contains("Disabled by Overwatch job Merge for tango"));
        refused("NAME_REQUIRED", service(() -> ProtectedSites.NONE).createMerge(order(), snapshot(), List.of(),
                NameFormats.DEFAULTS, asked(true, "x".repeat(121))));
    }

    @Test
    void anOldRuleOfAProtectedSiteWarnsAndSitesThatCannotBeReadAreSaid() {
        var on = service(() -> ProtectedSites.of(List.of(), List.of("198.51.100.0/24")))
                .createMerge(order(), snapshot(), List.of(), NameFormats.DEFAULTS, asked(true, null));
        assertEquals(201, on.status(), on.body()::toString);
        assertEquals(2, codes(on).stream().filter(RuleChangeCheck.PROTECTED_SITE_NETWORK::equals).count(), codes(on)::toString);

        var unread = service(() -> {
            throw new RuleChangeJobService.Refusal(503, "PROTECTED_SITES_NOT_READABLE", null);
        }).createMerge(order(), snapshot(), List.of(), NameFormats.DEFAULTS, asked(true, null));
        assertEquals(201, unread.status(), unread.body()::toString);
        assertTrue(codes(unread).contains("PROTECTED_SITES_NOT_READ"), codes(unread)::toString);

        assertFalse(codes(create(true)).stream().anyMatch(code -> code.startsWith("PROTECTED")));
    }

    // ---- the job page ----

    @Test
    void theJobPageShowsTheMergeAndTheMaskedViewGetsNoNameOfTheEstate() {
        create(true);
        var stored = stored();

        var view = reading(stored).read(stored.job().jobId(), false).write();

        assertEquals("wide-one", view.anchorName());
        assertEquals(1, view.anchorNumber());
        assertEquals(1, view.rules().size(), "the merged rule");
        assertEquals("OCO-11111111-1", view.rules().get(0).name());
        assertEquals(List.of("client-one", "client-two"), view.rules().get(0).source().entries().stream()
                .map(RuleChangeJobApi.WriteEntry::name).toList());
        assertNull(view.label());
        assertEquals(List.of(), view.objects());
        var merge = view.merge();
        assertEquals("source", merge.unionCell());
        assertEquals(1, merge.rulesBetween());
        assertEquals(List.of("1 wide-one PLANNED", "3 wide-two PLANNED"), merge.oldRules().stream()
                .map(old -> old.number() + " " + old.name() + " " + old.state()).toList());
        assertEquals("opened for juliet " + TEXT, merge.oldRules().get(1).comment());

        String masked = reading(stored).read(stored.job().jobId(), true).write().toString();
        for (String hidden : List.of("client-one", "client-two", "server-one", "wide-one", "wide-two", "between-one", REQUEST,
                "OCO-11111111", "juliet", "198.51.100", "192.0.2")) {
            assertFalse(masked.contains(hidden), hidden + " in " + masked);
        }
    }

    // ---- the approval ----

    @Test
    void theApprovalNamesTheLinesAndTheNumberOfRulesAndCoversTheAccount() {
        create(false);
        var stored = stored();
        String id = stored.job().jobId();
        var run = running(stored, "CHECKED");

        var preview = run.preview(id, null);
        assertEquals(3, preview.ruleCount());
        assertEquals(RuleChangeRequestLines.merge(), preview.requestLines());
        assertEquals(List.of(), preview.warnings());
        assertFalse(preview.blockers().contains("REHEARSAL_REQUIRED"), preview.blockers()::toString);

        when(settings.accountExists("credential-1")).thenReturn(true);
        assertEquals("COUNT_DOES_NOT_MATCH", refusal(() -> run.approve(id, approval(preview, 1, null), "person")));
        when(runs.approveWrite(any(), any(), eq(SOURCE), any(), eq("person")))
                .thenReturn(RuleChangeRunRepository.Approved.DONE);
        run.approve(id, approval(preview, 3, null), "person");
        var approved = ArgumentCaptor.forClass(RuleChangeRunRepository.NewApproval.class);
        verify(runs).approveWrite(any(), approved.capture(), eq(SOURCE), any(), eq("person"));
        assertNotEquals(stored.job().digest(), approved.getValue().digest(), "the account is part of the approval");

        // The rehearsal of the order is gone since: the approval of the real run says so again.
        rehearsed(null);
        assertTrue(run.preview(id, null).blockers().contains("REHEARSAL_REQUIRED"));
    }

    @Test
    void theDayNumberCountsTheMergedRuleOnly() {
        when(settings.dailyRuleLimit(SOURCE)).thenReturn(1);
        assertFalse(codes(create(true)).contains("DAY_LIMIT"));

        when(jobs.newRulesWritten(eq(SOURCE), any())).thenReturn(1);
        assertTrue(codes(create(true)).contains("DAY_LIMIT"), "a warning; the job is made");
    }

    @Test
    void theRunPageCountsTheOldRulesAsRules() {
        create(true);
        var stored = stored();
        String id = stored.job().jobId();
        when(runs.writeItems(id)).thenReturn(items(stored, "PROVEN"));

        var view = running(stored, "DONE").run(id, false);

        assertEquals(List.of("RULE", "OLD_RULE", "OLD_RULE"), view.rules().stream()
                .map(RuleChangeJobApi.RuleStateView::kind).toList());
        assertEquals(Map.of("PROVEN", 3), view.ruleStates());
    }

    @Test
    void theJobListNamesAMergeAndItsTakeBackAndSaysNothingOfAnyOtherJob() throws Exception {
        create(false);
        var merge = stored().job();
        var other = named(merge, "other-job", "WRITE");
        var back = named(merge, "back-job", "DELETE");
        var otherBack = named(merge, "other-back-job", "DELETE");
        when(jobs.list(RuleChangeJobService.LISTED)).thenReturn(List.of(merge, other, back, otherBack));
        when(jobs.takeBackJobIds()).thenReturn(Set.of("back-job", "other-back-job"));
        when(jobs.mergeJobIds()).thenReturn(Set.of(merge.jobId(), "back-job"));
        var service = new RuleChangeJobService(jobs, mock(PolicyRuleIndexRepository.class), Map::of, id -> Optional.empty(),
                new TopologyNamePseudonymizer(new byte[32]));

        for (boolean masked : List.of(false, true)) {
            var listed = service.list(masked).jobs();
            assertEquals(List.of("WRITE", "WRITE", "TAKE_BACK", "TAKE_BACK"), listed.stream()
                    .map(RuleChangeJobApi.JobSummary::action).toList());
            var answered = new ObjectMapper().valueToTree(listed);
            assertEquals(List.of(true, false, true, false), List.of(answered.get(0).has("merge"), answered.get(1).has("merge"),
                    answered.get(2).has("merge"), answered.get(3).has("merge")), answered::toString);
            assertTrue(answered.get(0).get("merge").asBoolean() && answered.get(2).get("merge").asBoolean());
        }
        verify(jobs, never()).findWrite(any());
    }

    private static RuleChangeJobRepository.Job named(RuleChangeJobRepository.Job like, String jobId, String action) {
        return new RuleChangeJobRepository.Job(jobId, like.name(), action, like.state(), like.revision(), null, null,
                List.of(), like.firstBatch(), like.rulesPerCommit(), like.description(), like.afterBatch(),
                like.commitWaitMinutes(), like.stopAfterFailures(), null, like.digest(), like.lineCount(),
                like.selectedRules(), like.partCount(), like.candidatesJson(), like.createdAt(), like.updatedAt(),
                like.checkedAt(), null);
    }

    // ---- section 5: take back ----

    @Test
    void theTakeBackHoldsTheOldRulesAndTheMergedRuleAndIsApprovedWithAReasonAndTheTypedNumber() {
        create(false);
        var source = stored();
        String id = source.job().jobId();
        when(runs.writeItems(id)).thenReturn(items(source, "PROVEN"));
        var run = running(source, "DONE");
        var made = new AtomicReference<Stored>();
        var uids = new AtomicReference<Map<Integer, String>>();
        doAnswer(call -> {
            made.set(new Stored(call.getArgument(0), call.getArgument(1), call.getArgument(2)));
            uids.set(call.getArgument(4));
            holds(made.get());
            return null;
        }).when(jobs).createTakeBack(any(), any(), any(), any(), any(), eq("person"));

        var view = run.followUp(id, new RuleChangeJobApi.FollowUpRequest("TAKE_BACK", null), "person");

        var takeBack = made.get();
        String back = takeBack.job().jobId();
        assertEquals("TAKE_BACK", view.action());
        assertEquals("DELETE", takeBack.job().action());
        assertEquals(3, view.selectedRules());
        assertEquals(RuleChangeRequestLines.mergeTakeBack(), takeBack.write().header().requestLines());
        assertEquals(List.of("RULE", "OLD_RULE", "OLD_RULE"), takeBack.write().items().stream()
                .map(RuleChangeJobRepository.WriteItem::kind).toList());
        assertEquals(Map.of(1, "uid-merged", 2, FIRST, 3, SECOND), uids.get());
        var order = RuleChangeTakeBack.ordered(takeBack.write().header().planJson()).orElseThrow();
        assertEquals(id, order.sourceJobId());
        assertEquals(List.of(new RuleChangeDigest.CreatedRule("uid-merged", "OCO-11111111-1")), order.rules());
        assertEquals(RuleChangeWriteService.ordered(source.write().header().planJson()).orElseThrow().write().merge(),
                order.merge());
        assertEquals(takeBack.job().digest(), RuleChangeDigest.takeBack(null, RuleChangeRequestLines.mergeTakeBack(), order));

        var shown = view.takeBack();
        assertEquals(List.of("OCO-11111111-1"), shown.rules().stream().map(RuleChangeJobApi.TakeBackRule::name).toList());
        assertNull(shown.comment());
        assertEquals(List.of("", "opened for juliet"), shown.merge().oldRules().stream()
                .map(RuleChangeJobApi.MergeOldRule::comment).toList(), "the comments it puts back");
        String masked = reading(takeBack).read(back, true).takeBack().toString();
        for (String hidden : List.of("wide-one", "wide-two", "client-one", REQUEST, "OCO-11111111", "juliet")) {
            assertFalse(masked.contains(hidden), hidden + " in " + masked);
        }

        when(runs.job(back)).thenReturn(Optional.of(new RuleChangeRunRepository.RunJob(back, "DELETE", "CHECKED", 1,
                takeBack.job().digest(), 0, 100, "", "GO_ON", 30, 1, null, 3, SOURCE, id, false, null)));
        when(runs.writeItems(back)).thenReturn(items(takeBack, "PLANNED"));
        var preview = run.preview(back, null);
        assertTrue(preview.reasonRequired());
        assertEquals(3, preview.ruleCount());
        assertEquals(List.of("OLD_RULE_NOT_KNOWN"), preview.warnings().stream()
                .map(RuleChangeJobApi.WriteWarning::code).toList(), "an unreadable policy is never read as fine");
        assertFalse(preview.blockers().contains("SOURCE_CHANGED"), preview.blockers()::toString);
        when(settings.accountExists("credential-1")).thenReturn(true);
        assertEquals("REASON_REQUIRED", refusal(() -> run.approve(back, approval(preview, 3, " "), "person")));
        assertEquals("COUNT_DOES_NOT_MATCH", refusal(() -> run.approve(back, approval(preview, 1, "not wanted"), "person")));

        // An old rule that is no longer this merge's keeps the take back shut.
        var taken = new ArrayList<>(items(source, "PROVEN"));
        taken.set(2, new RuleChangeRunRepository.WriteItem(3, "OLD_RULE", "wide-two", "TAKEN_BACK", "", SECOND, "C3", null));
        when(runs.writeItems(id)).thenReturn(taken);
        assertTrue(run.preview(back, null).blockers().contains("SOURCE_CHANGED"));
    }

    @Test
    void aMergeWithARuleThatIsNotProvenIsNotTakenBackFromHere() {
        create(false);
        var source = stored();
        String id = source.job().jobId();
        var open = new ArrayList<>(items(source, "PROVEN"));
        open.set(2, new RuleChangeRunRepository.WriteItem(3, "OLD_RULE", "wide-two", "UNCLEAR", "", null, "C3", null));
        when(runs.writeItems(id)).thenReturn(open);

        assertEquals("NO_CREATED_RULE", refusal(() -> running(source, "DONE").followUp(id,
                new RuleChangeJobApi.FollowUpRequest("TAKE_BACK", null), "person")));
        verify(jobs, never()).createTakeBack(any(), any(), any(), any(), any(), any());
    }

    @Test
    void theWarningsSayWhatTheStoredPolicyShowsOfTheOldRules() {
        create(false);
        var merge = RuleChangeWriteService.ordered(stored().write().header().planJson()).orElseThrow().write().merge();
        Instant ended = NOW.minusSeconds(60);

        rules.set(0, rule(FIRST, 1, "wide-one", "c1", "Accept", false, TEXT));
        rules.set(2, rule(SECOND, 3, "wide-two", "c2", "Accept", false, "opened for juliet " + TEXT));
        assertEquals(List.of(), warned(merge, ended));
        assertEquals(List.of("OLD_RULE_NOT_SEEN_SINCE_THE_WRITE"), warned(merge, NOW.plusSeconds(60)));

        rules.set(0, rule(FIRST, 1, "wide-one", "c1", "Accept", true, TEXT));
        assertEquals(List.of("OLD_RULE_CHANGED"), warned(merge, ended), "enabled again by someone");
        rules.set(0, rule(FIRST, 1, "wide-one", "c9", "Accept", false, TEXT));
        assertEquals(List.of("OLD_RULE_CHANGED"), warned(merge, ended));
        rules.remove(0);
        assertEquals(List.of("OLD_RULE_GONE"), warned(merge, ended));
        assertTrue(RuleChangeTakeBack.mergeWarnings(Optional.of(snapshot()), merge, TEXT, ended).get(0).text()
                .contains("wide-one"), "the rule is named");
    }

    private List<String> warned(RuleChangeDigest.Merge merge, Instant ended) {
        return RuleChangeTakeBack.mergeWarnings(Optional.of(snapshot()), merge, TEXT, ended).stream()
                .map(RuleChangeJobApi.WriteWarning::code).toList();
    }

    // ---- fixture ----

    private record Stored(RuleChangeJobRepository.Job job, RuleChangeJobRepository.Part part,
            RuleChangeJobRepository.Write write) {
    }

    private Stored stored() {
        var job = ArgumentCaptor.forClass(RuleChangeJobRepository.Job.class);
        var part = ArgumentCaptor.forClass(RuleChangeJobRepository.Part.class);
        var write = ArgumentCaptor.forClass(RuleChangeJobRepository.Write.class);
        verify(jobs).createWrite(job.capture(), part.capture(), write.capture(), eq("person"));
        return new Stored(job.getValue(), part.getValue(), write.getValue());
    }

    private static String body(Stored stored, int item) {
        return stored.write().items().get(item).requestBodyJson();
    }

    private static List<RuleChangeRunRepository.WriteItem> items(Stored stored, String state) {
        return stored.write().items().stream().map(item -> new RuleChangeRunRepository.WriteItem(item.seq(), item.kind(),
                item.name(), state, "", item.seq() == 1 ? "uid-merged" : item.seq() == 2 ? FIRST : SECOND,
                item.requestLine(), null)).toList();
    }

    private void holds(Stored stored) {
        String id = stored.job().jobId();
        when(jobs.find(id)).thenReturn(Optional.of(new RuleChangeJobRepository.Stored(stored.job(), List.of(stored.part()),
                List.of())));
        when(jobs.findWrite(id)).thenReturn(Optional.of(stored.write()));
    }

    private RuleChangeJobService reading(Stored stored) {
        holds(stored);
        return new RuleChangeJobService(jobs, mock(PolicyRuleIndexRepository.class), Map::of, id -> Optional.empty(),
                new TopologyNamePseudonymizer(new byte[32]));
    }

    private RuleChangeRunService running(Stored stored, String state) {
        String id = stored.job().jobId();
        when(runs.job(id)).thenReturn(Optional.of(new RuleChangeRunRepository.RunJob(id, "WRITE", state, 1,
                stored.job().digest(), 0, 100, "", "GO_ON", 30, 1, null, stored.job().selectedRules(), SOURCE, null,
                false, null)));
        return new RuleChangeRunService(reading(stored), jobs, runs, settings, null, packages -> List.of(),
                new TopologyNamePseudonymizer(new byte[32]), new JobWindowPolicy(Clock.fixed(NOW, ZoneOffset.UTC), 360),
                new RuleChangeLock(true));
    }

    private static RuleChangeJobApi.ApproveRequest approval(RuleChangeJobApi.ApprovalPreview preview, int typed,
            String reason) {
        return new RuleChangeJobApi.ApproveRequest(preview.digest(), typed, "credential-1", true, reason);
    }

    private static String refusal(org.junit.jupiter.api.function.Executable call) {
        return assertThrows(RuleChangeJobService.Refusal.class, call).getMessage();
    }

    private static void refused(String code, RuleWriteJobs.Answer answer) {
        assertEquals(code, answer.body().get("code"), answer.body()::toString);
        assertTrue(answer.status() == 409 || answer.status() == 400, answer.body()::toString);
    }

    private static List<String> codes(RuleWriteJobs.Answer answer) {
        return ((List<?>) answer.body().get("warnings")).stream()
                .map(warning -> String.valueOf(((Map<?, ?>) warning).get("code"))).toList();
    }

    private RuleChangeWriteService service(Supplier<ProtectedSites> sites) {
        return new RuleChangeWriteService(jobs, settings, () -> Map.of(POLICY, "DELIVERED"),
                Clock.fixed(NOW, ZoneOffset.UTC), sites);
    }

    private RuleWriteJobs.Answer create(boolean rehearsal) {
        return service(() -> ProtectedSites.NONE).createMerge(order(), snapshot(), List.of(), NameFormats.DEFAULTS,
                asked(rehearsal, null));
    }

    private static RuleWriteJobs.Settings asked(boolean rehearsal, String name) {
        return new RuleWriteJobs.Settings(name, null, rehearsal, "person");
    }

    private static MergeOrder order() {
        return new MergeOrder(List.of("rule-1", "rule-3"), "source", REQUEST);
    }

    private static String ref(String uid) {
        return PolicySnapshot.ref(POLICY, "object", uid);
    }

    private void object(String uid, String name, String type, String... values) {
        objects.put(ref(uid), new PolicySnapshot.PolicyObject(ref(uid), name, type, List.of(), List.of(values), "RESOLVED"));
    }

    private static PolicySnapshot.Cell cell(String uid) {
        return new PolicySnapshot.Cell(List.of(ref(uid)), false);
    }

    private static PolicySnapshot.Rule rule(String uid, int number, String name, String source, String action,
            boolean enabled, String comment) {
        return rule(uid, number, name, source, "s1", action, enabled, comment);
    }

    private static PolicySnapshot.Rule rule(String uid, int number, String name, String source, String destination,
            String action, boolean enabled, String comment) {
        Map<String, List<String>> extras = new LinkedHashMap<>();
        extras.put("install-on", List.of(ref("targets")));
        for (String column : List.of("time", "vpn", "content")) extras.put(column, List.of(ref("any")));
        extras.put("layer-name", List.of("Network"));
        for (String setting : List.of("accounting", "alert", "per-connection", "per-session")) {
            extras.put("track-" + setting, List.of("false"));
        }
        return new PolicySnapshot.Rule("rule-" + number, uid, number, name, enabled, cell(source), cell(destination),
                cell("https"), new PolicySnapshot.Cell(List.of(), false), action, "Log", comment, extras);
    }

    private String digest(PolicySnapshot.Rule rule) {
        return StoredRuleContent.of(snapshot(), rule).map(RuleComparison::digest).orElseThrow();
    }

    private PolicySnapshot snapshot() {
        return snapshot("CP", "domain-one", NOW);
    }

    private PolicySnapshot snapshot(String vendor, String container, Instant collected) {
        var metadata = new PolicySnapshot.Metadata(POLICY, SOURCE, "manager", vendor, DOMAIN, container, "standard",
                collected.toString(), "artefact", List.of());
        return new PolicySnapshot(metadata, List.of(new PolicySnapshot.Section("section-1", "Network", "CP access layer", null,
                List.copyOf(rules))), objects);
    }
}
