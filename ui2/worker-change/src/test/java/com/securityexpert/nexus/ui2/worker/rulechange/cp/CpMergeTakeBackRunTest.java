package com.securityexpert.nexus.ui2.worker.rulechange.cp;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.stream.IntStream;
import java.util.stream.Stream;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;

import com.securityexpert.nexus.ui2.testsupport.rulechange.CheckPointSimulator;
import com.securityexpert.nexus.ui2.testsupport.rulechange.RuleChangeRequestKind;
import com.securityexpert.nexus.ui2.testsupport.rulechange.SimFault;
import com.securityexpert.nexus.ui2.worker.rulechange.InMemoryRunRecords;
import com.securityexpert.nexus.ui2.worker.rulechange.run.ApprovedJobs;
import com.securityexpert.nexus.ui2.worker.rulechange.run.ApprovedJobs.ApprovedJob;
import com.securityexpert.nexus.ui2.worker.rulechange.run.RunStates.JobStatus;
import com.securityexpert.nexus.ui2.worker.rulechange.run.RunStates.RuleStatus;

/**
 * The take back of a published merge against the simulated management server (RULE_MERGE_WRITE_CONTRACT_2026_12_30 section
 * 5). The items keep the numbers of the merge: 1 the merged rule, 2 and 3 the old rules.
 */
class CpMergeTakeBackRunTest extends CpMergeFixture {

    private static final String SOURCE = "job-1";
    private static final String JOB = "job-2";
    private static final RuleChangeRequestKind ENABLE = RuleChangeRequestKind.CP_ENABLE;
    private static final RuleChangeRequestKind DELETE = RuleChangeRequestKind.CP_DELETE;
    private static final RuleChangeRequestKind PUBLISH = RuleChangeRequestKind.CP_PUBLISH;
    private static final RuleChangeRequestKind DISCARD = RuleChangeRequestKind.CP_DISCARD;

    /** How many changing requests the merge sent. */
    private int before;

    private ApprovedJob written() {
        ApprovedJob source = merge(SOURCE, false);
        assertEquals(JobStatus.DONE, run(source));
        merged();
        before = changing().size();
        return takeBack(JOB, source);
    }

    private List<RuleChangeRequestKind> sentSince() {
        return changes().subList(before, changes().size());
    }

    @Test
    void theOldRulesAreEnabledWithTheirCommentsBeforeTheMergedRuleIsDeleted() {
        ApprovedJob job = written();
        int from = manager.kinds().size();

        assertEquals(JobStatus.DONE, run(job));

        assertEquals(ApprovedJobs.PUBLISHED, lastReason());
        assertEquals(List.of(ENABLE, ENABLE, DELETE, PUBLISH), sentSince());
        asItWas();
        for (int seq = 1; seq <= 3; seq++) {
            assertEquals(RuleStatus.PROVEN, records.item(JOB, seq).state(), "item " + seq);
            assertEquals(RuleStatus.TAKEN_BACK, records.item(SOURCE, seq).state(), "source item " + seq);
        }
        List<RuleChangeRequestKind> kinds = manager.kinds().subList(from, manager.kinds().size());
        assertTrue(kinds.subList(kinds.lastIndexOf(ENABLE), kinds.indexOf(DELETE))
                .contains(RuleChangeRequestKind.CP_SHOW_RULE), "the enabled rules are read before the delete");
        // Not approved for a take back.
        assertFalse(kinds.contains(RuleChangeRequestKind.CP_SHOW_SESSIONS));
        assertFalse(kinds.contains(RuleChangeRequestKind.CP_SHOW_OBJECT));
    }

    /** What happened on the manager since the merge, and the stop it ends in. */
    private enum Since {
        OLD_RULE_DELETED("OLD_RULE_GONE"), OLD_RULE_ENABLED("OLD_RULE_CHANGED"), OLD_COMMENT("OLD_RULE_CHANGED"),
        OLD_CONTENT("OLD_RULE_CHANGED"), OLD_LOCKED("LOCKED_BY_ANOTHER_SESSION"), OLD_MOVED("OLD_RULE_MOVED"),
        MERGED_DELETED("MERGED_RULE_GONE"), MERGED_COMMENT("MERGED_RULE_CHANGED"),
        MERGED_CONTENT("MERGED_RULE_CHANGED"), MERGED_DISABLED("MERGED_RULE_CHANGED"),
        MERGED_LOCKED("LOCKED_BY_ANOTHER_SESSION"), MERGED_NOT_SHOWN("RULE_CONDITION_NOT_SHOWN");

        private final String reason;

        Since(String reason) {
            this.reason = reason;
        }
    }

    @ParameterizedTest
    @EnumSource(Since.class)
    void aRuleThatIsNotWhatTheMergeLeftStopsTheJobBeforeAnythingIsChanged(Since since) {
        ApprovedJob job = written();
        String merged = running(MERGED).uid();
        CheckPointSimulator.Administrator other = manager.administrator("other-admin", DOMAIN);
        switch (since) {
            case OLD_RULE_DELETED -> assertTrue(other.delete(layer, second));
            case OLD_RULE_ENABLED -> manager.enabled(layer, second, true);
            case OLD_COMMENT -> manager.comment(layer, second, "another note");
            case OLD_CONTENT -> manager.references(layer, second, "service", https, dns);
            case OLD_LOCKED -> assertTrue(other.lock(second));
            case OLD_MOVED -> manager.moveAbove(layer, second, merged);
            case MERGED_DELETED -> assertTrue(other.delete(layer, merged));
            case MERGED_COMMENT -> manager.comment(layer, merged, "another note");
            case MERGED_CONTENT -> manager.references(layer, merged, "source", hostA);
            case MERGED_DISABLED -> manager.enabled(layer, merged, false);
            case MERGED_LOCKED -> assertTrue(other.lock(merged));
            case MERGED_NOT_SHOWN -> manager.omitFromRule(merged, "vpn");
        }
        if (since == Since.OLD_RULE_DELETED || since == Since.MERGED_DELETED) {
            other.publish();
        }

        assertEquals(JobStatus.STOPPED, run(job));

        assertEquals(since.reason, lastReason());
        assertEquals(List.of(), sentSince());
        assertTrue(told(since.name().startsWith("MERGED") ? MERGED : "merge-b"), "the rule is named");
        assertEquals(RuleStatus.PROVEN, records.item(SOURCE, 1).state());
    }

    @Test
    void anotherEnabledRuleBetweenIsAWarning() {
        ApprovedJob job = written();
        manager.moveAbove(layer, above, second);

        assertEquals(JobStatus.DONE, run(job));

        assertTrue(told("other enabled rules stand between"));
        oldRulesEnabled();
        assertFalse(names().contains(MERGED));
    }

    private enum After {
        REFUSED_ENABLE("REFUSED_generic_err_invalid_parameter", 0), WARNED_ENABLE("MANAGER_WARNED", 0),
        REFUSED_DELETE("REFUSED_generic_err_invalid_parameter", 1), WARNED_DELETE("MANAGER_WARNED", 1),
        PUBLISH_FAILED("PUBLISH_FAILED", 1);

        private final String reason;
        private final int deletes;

        After(String reason, int deletes) {
            this.reason = reason;
            this.deletes = deletes;
        }
    }

    @ParameterizedTest
    @EnumSource(After.class)
    void aStopAfterAChangeDiscardsAllAndTheMergeStays(After stop) {
        ApprovedJob job = written();
        SimFault refused = SimFault.errorCode("generic_err_invalid_parameter", "synthetic refusal");
        switch (stop) {
            case REFUSED_ENABLE -> manager.fault(ENABLE, 2, refused);
            case WARNED_ENABLE -> manager.warnChangeOf(second, "warnings");
            case REFUSED_DELETE -> manager.fault(DELETE, 1, refused);
            case WARNED_DELETE -> manager.warnChangeOf(running(MERGED).uid(), "warnings");
            case PUBLISH_FAILED -> manager.fault(PUBLISH, 2, SimFault.jobFails());
        }

        assertEquals(JobStatus.STOPPED, run(job));

        assertEquals(stop.reason, lastReason());
        assertEquals(2, count(ENABLE));
        assertEquals(stop.deletes, count(DELETE));
        assertEquals(1, count(DISCARD));
        merged();
        assertEquals(RuleStatus.PROVEN, records.item(SOURCE, 1).state());
    }

    static Stream<Arguments> changesThatGetLost() {
        return Stream.of(Arguments.of(ENABLE, 2, "ENABLE_ANSWER_LOST"), Arguments.of(DELETE, 1, "DELETE_ANSWER_LOST"));
    }

    @ParameterizedTest
    @MethodSource("changesThatGetLost")
    void aLostAnswerIsSettledByAReadAndDiscarded(RuleChangeRequestKind kind, int which, String reason) {
        ApprovedJob job = written();
        manager.fault(kind, which, SimFault.lostAfter());

        assertEquals(JobStatus.STOPPED, run(job));

        assertEquals(reason, lastReason());
        assertEquals(which, count(kind));
        assertEquals(1, count(DISCARD));
        merged();
    }

    /** Two enables, the delete and the publish. */
    static Stream<Arguments> ledgerRows() {
        return IntStream.rangeClosed(1, 4).boxed().flatMap(row -> Stream.of(InMemoryRunRecords.Kill.values())
                .map(kill -> Arguments.of(row, kill)));
    }

    @ParameterizedTest(name = "row {0} {1}")
    @MethodSource("ledgerRows")
    void aCrashAtAnyLedgerRowSendsNothingAgainAndClaimsNothingUnproven(int row, InMemoryRunRecords.Kill kill) {
        ApprovedJob job = written();
        records.approve("engine-9", job);
        records.killAt(row, kill);
        assertThrows(InMemoryRunRecords.Killed.class, () -> execute("engine-9"));
        int sent = changing().size();
        manager.finishTasks();

        execute("engine-9");

        assertEquals(sent, changing().size(), "the restart sends nothing that changes");
        boolean provable = row == 4 && kill == InMemoryRunRecords.Kill.AFTER_THE_COMPLETION;
        assertEquals(provable ? JobStatus.DONE : JobStatus.UNCLEAR, records.job(JOB));
        assertEquals(provable ? RuleStatus.TAKEN_BACK : RuleStatus.PROVEN, records.item(SOURCE, 1).state());
        if (count(PUBLISH) == 1) {
            // The dead session may still hold its locks; that is why the job is unclear.
            mergePublished();
        }
    }
}
