package com.securityexpert.nexus.ui2.worker.rulechange.cp;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Duration;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.IntStream;
import java.util.stream.Stream;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeLiveLines;
import com.securityexpert.nexus.ui2.policy.RehearsalProof;
import com.securityexpert.nexus.ui2.testsupport.rulechange.CheckPointSimulator;
import com.securityexpert.nexus.ui2.testsupport.rulechange.CpBehaviour;
import com.securityexpert.nexus.ui2.testsupport.rulechange.RuleChangeRequestKind;
import com.securityexpert.nexus.ui2.testsupport.rulechange.SimFault;
import com.securityexpert.nexus.ui2.worker.rulechange.InMemoryRunRecords;
import com.securityexpert.nexus.ui2.worker.rulechange.run.ApprovedJobs;
import com.securityexpert.nexus.ui2.worker.rulechange.run.ApprovedJobs.ApprovedJob;
import com.securityexpert.nexus.ui2.worker.rulechange.run.ApprovedJobs.Decision;
import com.securityexpert.nexus.ui2.worker.rulechange.run.RunStates.JobStatus;
import com.securityexpert.nexus.ui2.worker.rulechange.run.RunStates.RuleStatus;

/**
 * The merge job against the simulated management server over HTTPS (RULE_MERGE_WRITE_CONTRACT_2026_12_30 sections 3 and 4).
 * Items: 1 the merged rule, 2 and 3 the old rules.
 */
class CpMergeRunTest extends CpMergeFixture {

    private static final String JOB = "job-1";
    private static final RuleChangeRequestKind ADD = RuleChangeRequestKind.CP_ADD;
    private static final RuleChangeRequestKind DISABLE = RuleChangeRequestKind.CP_DISABLE;
    private static final RuleChangeRequestKind PUBLISH = RuleChangeRequestKind.CP_PUBLISH;
    private static final RuleChangeRequestKind DISCARD = RuleChangeRequestKind.CP_DISCARD;

    // ---- the whole run ----------------------------------------------------------------------------------------------

    @Test
    void aRehearsalDoesEverythingUpToThePublishAndOpensTheRealRun() {
        ApprovedJob job = merge("job-0", true);

        assertEquals(JobStatus.DONE, run(job));

        assertEquals(ApprovedJobs.REHEARSAL_DONE, lastReason());
        assertEquals(List.of(ADD, DISABLE, DISABLE, DISCARD), changes());
        states(job, RuleStatus.TAKEN_BACK);
        asItWas();
        Map<String, String> seen = new HashMap<>();
        records.facts.forEach((key, value) -> seen.put(key.substring("job-0 ".length()), value));
        assertEquals(List.of(), RehearsalProof.open(job.write().orElseThrow().order(),
                new RehearsalProof.Rehearsal(seen, Set.of())));

        records.rehearsalFacts.clear();
        records.rehearsalFacts.putAll(seen);
        assertEquals(JobStatus.DONE, run(merge(JOB, false)));
        merged();
    }

    @Test
    void aRealRunIsOnePublishProvenInANewSession() {
        ApprovedJob job = merge(JOB, false);

        assertEquals(JobStatus.DONE, run(job));

        assertEquals(ApprovedJobs.PUBLISHED, lastReason());
        assertEquals(List.of(ADD, DISABLE, DISABLE, PUBLISH), changes());
        merged();
        states(job, RuleStatus.PROVEN);
        assertEquals(running(MERGED).uid(), records.item(JOB, 1).managerUid());
        assertEquals(first, records.item(JOB, 2).managerUid());
        assertEquals(second, records.item(JOB, 3).managerUid());
        List<RuleChangeRequestKind> kinds = manager.kinds();
        List<RuleChangeRequestKind> afterPublish = kinds.subList(kinds.indexOf(PUBLISH), kinds.size());
        assertTrue(afterPublish.containsAll(List.of(RuleChangeRequestKind.CP_LOGIN, RuleChangeRequestKind.CP_SHOW_RULE,
                RuleChangeRequestKind.CP_SHOW_RULEBASE)));
    }

    /** The old rules in full and every request body are stored before the first change. */
    @Test
    void theCopyIsStoredFirstAndTheMergedRuleIsReadBackBeforeTheFirstDisable() {
        manager.beforeRequest(ADD, 1, () -> {
            assertTrue(records.copyOf(JOB, first).isPresent());
            assertEquals(OLD_NOTE, records.copyOf(JOB, second).orElseThrow().oldText());
            for (int seq = 1; seq <= 3; seq++) {
                assertTrue(records.copyOf(JOB, "item-" + seq).isPresent());
            }
        });

        assertEquals(JobStatus.DONE, run(merge(JOB, false)));

        List<RuleChangeRequestKind> kinds = manager.kinds();
        List<RuleChangeRequestKind> proof = kinds.subList(kinds.indexOf(ADD) + 1, kinds.indexOf(DISABLE));
        assertTrue(proof.contains(RuleChangeRequestKind.CP_SHOW_RULE), proof::toString);
        assertTrue(proof.contains(RuleChangeRequestKind.CP_SHOW_RULEBASE), proof::toString);
        assertTrue(proof.contains(RuleChangeRequestKind.CP_SHOW_OBJECT), proof::toString);
    }

    @Test
    void anUnstoredCopyStopsBeforeTheFirstChange() {
        records.copiesFail = true;

        assertEquals(JobStatus.STOPPED, run(merge(JOB, false)));

        assertEquals("RULE_COPY_NOT_STORED", lastReason());
        assertTrue(changing().isEmpty());
    }

    @Test
    void anyInOneOldRuleStandsAloneInTheMergedRule() {
        String any = String.valueOf(manager.publishedObject("Any").get("uid"));
        manager.references(layer, second, "source", any);
        // The drop rule between must have nothing in common with that source any more.
        manager.references(layer, drop, "destination", sourceNet);
        ApprovedJob job = merge(JOB, false, List.of("same:Any"), Duration.ofSeconds(60));

        assertEquals(JobStatus.DONE, run(job));

        assertEquals(List.of(any), running(MERGED).source());
    }

    /** An object that stands on both sides of a proof is the same whatever it holds, so nothing has to be known of it. */
    @Test
    void theSameUnreadableObjectInBothOldRulesNeedsNoRead() {
        String dynamic = manager.object("dynamic-juliet", "dynamic-object");
        manager.references(layer, first, "service", dynamic);
        manager.references(layer, second, "service", dynamic);
        // The rule between is told apart by its source alone.
        ApprovedJob job = merge(JOB, true);
        ApprovedJob asked = withService(job, "same:dynamic-juliet");

        assertEquals(JobStatus.DONE, run(asked));
    }

    private static ApprovedJob withService(ApprovedJob job, String service) {
        var write = job.write().orElseThrow();
        var order = write.order();
        var rule = order.rules().get(0);
        var other = new com.securityexpert.nexus.ui2.policy.RuleChangeDigest.NewRule(rule.name(), rule.above(),
                rule.comment(), rule.source(), rule.destination(), List.of(service), rule.action(), rule.track(),
                rule.installOn());
        var changed = new com.securityexpert.nexus.ui2.policy.RuleChangeDigest.Write(order.managerId(), order.target(),
                order.requestNumber(), order.anchorUid(), order.anchorDigest(), List.of(other), order.objects(),
                order.labelText(), order.anchorComment(), order.alreadyThere(), order.changes(), order.scopes(),
                order.merge());
        return new ApprovedJob(job.jobId(), job.action(), job.vendor(), job.managerDeviceId(), "credential-1",
                job.settings(), java.util.Optional.empty(), job.batches(),
                java.util.Optional.of(new ApprovedJobs.WriteOrder(write.rehearsal(), write.layer(), write.policyPackage(),
                        write.anchorName(), write.requestLines(), changed, write.items())));
    }

    @Test
    void anAcceptRuleBetweenThatLogsInAnotherWayIsAWarning() {
        manager.track(layer, between, "type", "None");

        assertEquals(JobStatus.DONE, run(merge(JOB, false)));

        assertTrue(told("logs in another way"));
        merged();
    }

    // ---- the stops before the first change --------------------------------------------------------------------------

    /** What changes on the manager after the approval, and the stop it ends in. */
    private enum Before {
        NO_REHEARSAL("REHEARSAL_REQUIRED"), OPEN_FACT("REHEARSAL_FACT_OPEN"),
        EARLIER_SESSION("EARLIER_SESSION_HOLDS_CHANGES"), LOCKED("LOCKED_BY_ANOTHER_SESSION"),
        COMMENT("OLD_RULE_CHANGED"), DISABLED("OLD_RULE_CHANGED"), CONTENT("OLD_RULE_CHANGED"),
        GONE("OLD_RULE_NOT_FOUND"), MOVED("OLD_RULE_MOVED"), BETWEEN_CHANGED("RULES_BETWEEN_CHANGED"),
        SETTINGS_DIFFER("ACTION_SETTINGS_DIFFER"), SETTINGS_NOT_SHOWN("ACTION_SETTINGS_NOT_SHOWN"),
        WIDER("WOULD_BE_WIDER_SOURCE"), NOT_PROVEN("CANNOT_BE_PROVEN_DESTINATION"),
        LOSES("WOULD_LOSE_TRAFFIC_DESTINATION"), UNSAFE_PLACE("PLACE_NOT_SAFE"), UNKNOWN_PLACE("PLACE_CANNOT_TELL"),
        INLINE_BETWEEN("PLACE_NOT_SAFE");

        private final String reason;

        Before(String reason) {
            this.reason = reason;
        }
    }

    @ParameterizedTest
    @EnumSource(Before.class)
    void aStopBeforeTheFirstChangeSendsNothingThatChanges(Before stop) {
        ApprovedJob job = merge(JOB, false);
        switch (stop) {
            case NO_REHEARSAL -> records.rehearsed.clear();
            case OPEN_FACT -> records.rehearsalFacts.put("T6 DISABLED_BESIDE_NEW_RULE", "NO");
            case EARLIER_SESSION -> manager.administrator(ACCOUNT, DOMAIN).set(layer, above, true, "left behind");
            case LOCKED -> assertTrue(manager.administrator("other-admin", DOMAIN).lock(second));
            case COMMENT -> manager.comment(layer, second, "another note");
            case DISABLED -> manager.enabled(layer, second, false);
            case CONTENT -> manager.references(layer, second, "service", https, dns);
            case GONE -> {
                CheckPointSimulator.Administrator other = manager.administrator("other-admin", DOMAIN);
                assertTrue(other.delete(layer, second));
                other.publish();
            }
            case MOVED -> manager.moveAbove(layer, second, first);
            case BETWEEN_CHANGED -> manager.enabled(layer, between, false);
            case SETTINGS_DIFFER -> manager.actionSetting(layer, second, "enable-identity-captive-portal", true);
            case SETTINGS_NOT_SHOWN -> manager.omitFromRule(second, "action-settings");
            case WIDER -> manager.edit(destinationNet, "mask-length4", 23L);
            case NOT_PROVEN -> manager.edit(twinNet, "type", "dynamic-object");
            case LOSES -> manager.edit(twinNet, "mask-length4", 23L);
            case UNSAFE_PLACE -> manager.edit(hostDrop, "ipv4-address", "192.0.2.12");
            case UNKNOWN_PLACE -> manager.edit(hostDrop, "type", "dynamic-object");
            case INLINE_BETWEEN -> {
                manager.references(layer, between, "source", hostB);
                manager.references(layer, between, "destination", destinationNet);
                manager.inlineLayer(layer, between, manager.layer(DOMAIN, "Inner"));
            }
        }

        assertEquals(JobStatus.STOPPED, run(job));

        assertEquals(stop.reason, lastReason());
        assertTrue(changing().isEmpty(), changing().toString());
        assertTrue(records.rows(JOB).isEmpty());
        if (stop == Before.GONE || stop == Before.COMMENT) {
            assertTrue(told("merge-b"), "the rule is named");
        }
    }

    // ---- the stops after the first change: everything is discarded --------------------------------------------------

    private enum After {
        WARNED_CREATION("MANAGER_WARNED", 0), REFUSED_CREATION("REFUSED_generic_err_invalid_parameter", 0),
        WIDER_BY_NOW("WOULD_BE_WIDER_SOURCE", 0), REFUSED_DISABLE("REFUSED_generic_err_invalid_parameter", 2),
        WARNED_DISABLE("MANAGER_WARNED", 2), OTHER_RULE_GONE("PROOF_RULE_ORDER_DIFFERS", 2),
        PUBLISH_REFUSED("PUBLISH_REFUSED_generic_err_invalid_parameter", 2), PUBLISH_FAILED("PUBLISH_FAILED", 2);

        private final String reason;
        private final int disables;

        After(String reason, int disables) {
            this.reason = reason;
            this.disables = disables;
        }
    }

    @ParameterizedTest
    @EnumSource(After.class)
    void aStopAfterTheFirstChangeDiscardsTheMergedRuleAndTheDisables(After stop) {
        SimFault refused = SimFault.errorCode("generic_err_invalid_parameter", "synthetic refusal");
        switch (stop) {
            case WARNED_CREATION -> manager.warnCreationOf(MERGED);
            case REFUSED_CREATION -> manager.fault(ADD, 1, refused);
            case WIDER_BY_NOW -> manager.beforeRequest(ADD, 1, () -> manager.edit(destinationNet, "mask-length4", 23L));
            case REFUSED_DISABLE -> manager.fault(DISABLE, 2, refused);
            case WARNED_DISABLE -> manager.warnChangeOf(second, "warnings");
            case OTHER_RULE_GONE -> manager.beforeRequest(DISABLE, 2, () -> {
                CheckPointSimulator.Administrator other = manager.administrator("other-admin", DOMAIN);
                assertTrue(other.delete(layer, above));
                other.publish();
            });
            case PUBLISH_REFUSED -> manager.fault(PUBLISH, 1, refused);
            case PUBLISH_FAILED -> manager.fault(PUBLISH, 1, SimFault.jobFails());
        }
        ApprovedJob job = merge(JOB, false);

        assertEquals(JobStatus.STOPPED, run(job));

        assertEquals(stop.reason, lastReason());
        assertEquals(1, count(ADD));
        assertEquals(stop.disables, count(DISABLE));
        assertEquals(1, count(DISCARD));
        oldRulesEnabled();
        assertFalse(names().contains(MERGED));
        assertFalse(manager.candidate(layer).stream().anyMatch(rule -> MERGED.equals(rule.name())));
        assertTrue(IntStream.rangeClosed(1, 3).mapToObj(seq -> records.item(JOB, seq).state())
                .noneMatch(state -> state == RuleStatus.WRITTEN || state == RuleStatus.PROVEN
                        || state == RuleStatus.INTENT));
        if (stop.reason.startsWith("REFUSED")) {
            assertTrue(told(RuleChangeLiveLines.MANAGER_REFUSAL) && told("synthetic refusal"), "the manager's own words");
        }
    }

    /** The open question of the contract: a manager that refuses a disable beside the unpublished new rule. */
    @Test
    void aRehearsalWhoseDisableIsRefusedRecordsItAndStops() {
        manager.fault(DISABLE, 1, SimFault.errorCode("err_validation_failed", "synthetic refusal"));

        assertEquals(JobStatus.STOPPED, run(merge(JOB, true)));

        assertEquals("REFUSED_err_validation_failed", lastReason());
        assertEquals("NO", records.facts.get(JOB + " T6 DISABLED_BESIDE_NEW_RULE"));
        assertEquals(1, count(DISABLE));
        assertEquals(RuleStatus.TAKEN_BACK, records.item(JOB, 1).state());
        assertEquals(RuleStatus.REFUSED, records.item(JOB, 2).state());
        assertEquals(RuleStatus.PLANNED, records.item(JOB, 3).state());
        asItWas();
    }

    /** The manager cuts comments at this length: the merged rule's own, or only the longer ones of the old rules. */
    @ParameterizedTest
    @ValueSource(ints = { 4, 20 })
    void aCommentTheManagerCutsIsDiscarded(int length) {
        manager.close();
        world(new CpBehaviour(CpBehaviour.Comment.LONGER_CUT, length,
                CpBehaviour.LogoutWithChanges.SESSION_AND_LOCKS_STAY));

        assertEquals(JobStatus.STOPPED, run(merge(JOB, true)));

        assertEquals(length == 4 ? "PROOF_NEW_RULE_DIFFERS" : "COMMENT_NOT_KEPT", lastReason());
        assertEquals(length == 4 ? 0 : 1, count(DISABLE));
        asItWas();
    }

    @Test
    void aCancelledMergeDiscardsWhatItsSessionHolds() {
        manager.beforeRequest(DISABLE, 1, leases::cancel);

        assertEquals(JobStatus.CANCELLED, run(merge(JOB, false)));

        assertEquals(1, count(DISCARD));
        asItWas();
    }

    @Test
    void aSwitchTurnedOffAfterTheCreationSendsNothingMoreAndEndsUnclear() {
        manager.beforeRequest(ADD, 1, () -> vendorOn = false);

        assertEquals(JobStatus.UNCLEAR, run(merge(JOB, false)));

        assertEquals(List.of(ADD), changes());
        assertEquals(BEFORE, names());
    }

    // ---- lost answers -----------------------------------------------------------------------------------------------

    static Stream<Arguments> changesThatGetLost() {
        return Stream.of(Arguments.of(ADD, 1, "CREATION_ANSWER_LOST"), Arguments.of(DISABLE, 1, "DISABLE_ANSWER_LOST"),
                Arguments.of(DISABLE, 2, "DISABLE_ANSWER_LOST"));
    }

    /** A read shows the change, but the answer may have held a warning: discarded, never published. */
    @ParameterizedTest
    @MethodSource("changesThatGetLost")
    void aLostAnswerIsSettledByAReadAndDiscarded(RuleChangeRequestKind kind, int which, String reason) {
        manager.fault(kind, which, SimFault.lostAfter());

        assertEquals(JobStatus.STOPPED, run(merge(JOB, false)));

        assertEquals(reason, lastReason());
        assertEquals(which, count(kind));
        assertEquals(0, count(PUBLISH));
        assertEquals(1, count(DISCARD));
        asItWas();
    }

    @ParameterizedTest
    @MethodSource("changesThatGetLost")
    void aLostRequestNoReadShowsIsUnclearAndDiscarded(RuleChangeRequestKind kind, int which, String reason) {
        manager.fault(kind, which, SimFault.lostBefore());

        assertEquals(JobStatus.UNCLEAR, run(merge(JOB, false)));

        assertEquals("WRITE_UNCLEAR", lastReason());
        assertEquals(which, count(kind));
        assertEquals(1, count(DISCARD));
        asItWas();
    }

    private enum Unproven {
        ANSWER_LOST("PUBLISH_UNCLEAR"), PARTLY("PUBLISH_PARTIAL"), NO_END("PUBLISH_END_NOT_SEEN");

        private final String reason;

        Unproven(String reason) {
            this.reason = reason;
        }
    }

    @ParameterizedTest
    @EnumSource(Unproven.class)
    void aPublishThatIsNotProvenIsNeverRepeatedOrDiscarded(Unproven how) {
        manager.fault(PUBLISH, 1, switch (how) {
            case ANSWER_LOST -> SimFault.lostAfter();
            case PARTLY -> SimFault.jobPartly();
            case NO_END -> SimFault.jobNeverEnds();
        });
        ApprovedJob job = merge(JOB, false, List.of("same:host-tango-a", "same:host-tango-b"), Duration.ofSeconds(2));

        assertEquals(JobStatus.UNCLEAR, run(job));

        assertEquals(how.reason, lastReason());
        assertEquals(1, count(PUBLISH));
        assertEquals(0, count(DISCARD));
        states(job, RuleStatus.UNCLEAR);
    }

    @Test
    void aComparisonOfAnUnclearMergeOnlyReads() {
        manager.fault(PUBLISH, 1, SimFault.lostAfter());
        assertEquals(JobStatus.UNCLEAR, run(merge(JOB, false)));
        manager.finishTasks();
        int changed = changing().size();

        records.decide(JOB, Decision.COMPARE);
        execute("engine-" + engineJobs);

        assertEquals(changed, changing().size());
        for (int seq = 1; seq <= 3; seq++) {
            assertEquals("COMPARE_WANTED_STATE", records.item(JOB, seq).note(), "item " + seq);
        }
    }

    // ---- a process that dies ----------------------------------------------------------------------------------------

    /** The merged rule, two disables and the discard or the publish. */
    static Stream<Arguments> ledgerRows() {
        return Stream.of(true, false).flatMap(rehearsal -> IntStream.rangeClosed(1, 4).boxed()
                .flatMap(row -> Stream.of(InMemoryRunRecords.Kill.values())
                        .map(kill -> Arguments.of(rehearsal, row, kill))));
    }

    @ParameterizedTest(name = "rehearsal {0} row {1} {2}")
    @MethodSource("ledgerRows")
    void aCrashAtAnyLedgerRowSendsNothingAgainAndClaimsNothingUnproven(boolean rehearsal, int row,
            InMemoryRunRecords.Kill kill) {
        ApprovedJob job = merge(JOB, rehearsal);
        records.approve("engine-9", job);
        records.killAt(row, kill);
        assertThrows(InMemoryRunRecords.Killed.class, () -> execute("engine-9"));
        int sent = changing().size();
        assertEquals(row - (kill == InMemoryRunRecords.Kill.AFTER_THE_ROW_BEFORE_THE_REQUEST ? 1 : 0), sent);
        manager.finishTasks();

        execute("engine-9");

        assertEquals(sent, changing().size(), "the restart sends nothing that changes");
        JobStatus status = records.job(JOB);
        // Only an accepted publish or discard leaves something a read can prove.
        boolean provable = row == 4 && kill == InMemoryRunRecords.Kill.AFTER_THE_COMPLETION;
        assertEquals(provable ? rehearsal ? JobStatus.STOPPED : JobStatus.DONE : JobStatus.UNCLEAR, status);
        if (count(PUBLISH) == 0) {
            assertEquals(BEFORE, names());
            assertTrue(running("merge-a").enabled() && running("merge-b").enabled());
        }
        for (int seq = 1; seq <= 3; seq++) {
            RuleStatus state = records.item(JOB, seq).state();
            assertFalse(state == RuleStatus.PROVEN && status != JobStatus.DONE, "proven without proof: " + seq);
            assertFalse(state == RuleStatus.TAKEN_BACK && !(rehearsal && provable), "taken back unproven: " + seq);
        }
    }
}
