package com.securityexpert.nexus.ui2.worker.rulechange.cp;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.stream.IntStream;
import java.util.stream.Stream;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeRequestLine;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeVendor;
import com.securityexpert.nexus.ui2.policy.RuleChangeDigest;
import com.securityexpert.nexus.ui2.testsupport.TestTimeouts;
import com.securityexpert.nexus.ui2.testsupport.rulechange.CheckPointSimulator;
import com.securityexpert.nexus.ui2.testsupport.rulechange.RuleChangeRequestKind;
import com.securityexpert.nexus.ui2.testsupport.rulechange.SimFault;
import com.securityexpert.nexus.ui2.testsupport.rulechange.SimulatedManager;
import com.securityexpert.nexus.ui2.worker.rulechange.InMemoryRunRecords;
import com.securityexpert.nexus.ui2.worker.rulechange.run.ApprovedJobs;
import com.securityexpert.nexus.ui2.worker.rulechange.run.ApprovedJobs.Action;
import com.securityexpert.nexus.ui2.worker.rulechange.run.ApprovedJobs.ApprovedBatch;
import com.securityexpert.nexus.ui2.worker.rulechange.run.ApprovedJobs.ApprovedJob;
import com.securityexpert.nexus.ui2.worker.rulechange.run.ApprovedJobs.Decision;
import com.securityexpert.nexus.ui2.worker.rulechange.run.ApprovedJobs.Settings;
import com.securityexpert.nexus.ui2.worker.rulechange.run.ApprovedJobs.TakeBackOrder;
import com.securityexpert.nexus.ui2.worker.rulechange.run.ApprovedJobs.WriteItem;
import com.securityexpert.nexus.ui2.worker.rulechange.run.RunStates.JobStatus;
import com.securityexpert.nexus.ui2.worker.rulechange.run.RunStates.RuleStatus;

/**
 * The take back of a published write job against the simulated management server
 * ({@code RULE_CHANGE_JOBS_CONTRACT_V2} section 5). Items of the write job: 1 the label, 2 to 6 the objects, 7 and 8 the
 * two rules; the take back keeps their numbers.
 */
class CpTakeBackRunTest extends CpWriteFixture {

    private static final String SOURCE = "job-1";
    private static final String JOB = "job-2";

    /** What was sent that changes before the take back started. */
    private int before;

    private ApprovedJob written() {
        records.rehearsed.add(MANAGER);
        ApprovedJob source = job(SOURCE, false, plan());
        assertEquals(JobStatus.DONE, run(source));
        before = changing().size();
        return source;
    }

    /** The job as the service makes it from the records of the write job, and as it is approved. */
    private ApprovedJob takeBack(ApprovedJob source) {
        List<WriteItem> items = new ArrayList<>(source.write().orElseThrow().items());
        List<RuleChangeDigest.CreatedRule> created = items.stream().filter(item -> "RULE".equals(item.kind()))
                .map(item -> new RuleChangeDigest.CreatedRule(records.item(SOURCE, item.seq()).managerUid(),
                        item.name())).toList();
        items.stream().filter(item -> "OBJECT".equals(item.kind())).forEach(item -> records.setItem(JOB, item.seq(),
                RuleStatus.SKIPPED, "STAYS", records.item(SOURCE, item.seq()).managerUid()));
        RuleChangeDigest.TakeBack order = new RuleChangeDigest.TakeBack(MANAGER, DOMAIN, SOURCE, "0".repeat(64), anchor,
                LABEL, created);
        List<RuleChangeRequestLine> lines = Stream.of("C1", "C2", "C5", "C7", "W9").map(RuleChangeRequestLine::valueOf)
                .toList();
        assertTrue(lines.stream().allMatch(line -> line.vendor() == RuleChangeVendor.CHECK_POINT));
        return new ApprovedJob(JOB, Action.TAKE_BACK, RuleChangeVendor.CHECK_POINT, MANAGER, "credential-1",
                new Settings(Optional.empty(), false, TestTimeouts.scaled(Duration.ofSeconds(60)), 5),
                Optional.of(SOURCE), List.of(new ApprovedBatch(1, DOMAIN, List.of())), Optional.empty(),
                Optional.of(new TakeBackOrder(layer, "rule-wide", lines, order, items)));
    }

    private String created(int seq) {
        return records.item(SOURCE, seq).managerUid();
    }

    private List<RuleChangeRequestKind> sentSince() {
        return changing().stream().skip(before).map(SimulatedManager.Request::kind).toList();
    }

    private RuleStatus state(int seq) {
        return records.item(JOB, seq).state();
    }

    private String itemNote(int seq) {
        return records.item(JOB, seq).note();
    }

    private void takenBackCompletely() {
        assertEquals(List.of("rule-above", "rule-wide", "rule-below"), names());
        assertEquals("", running("rule-wide").comments());
        assertFalse(manager.locked(anchor));
    }

    // ---- what is removed --------------------------------------------------------------------------------------------

    @Test
    void theCreatedRulesAreRemovedTheOldCommentIsBackAndTheObjectsStay() {
        ApprovedJob job = takeBack(written());

        assertEquals(JobStatus.DONE, run(job));

        assertEquals(ApprovedJobs.PUBLISHED, lastReason());
        takenBackCompletely();
        assertEquals(List.of(RuleChangeRequestKind.CP_SET_COMMENT, RuleChangeRequestKind.CP_DELETE,
                RuleChangeRequestKind.CP_DELETE, RuleChangeRequestKind.CP_PUBLISH), sentSince());
        assertNotNull(manager.publishedObject("tcp-8443-new"));
        assertNotNull(manager.publishedObject("host-tango-10"));
        for (int seq : new int[] { 1, 7, 8 }) {
            assertEquals(RuleStatus.PROVEN, state(seq), "item " + seq);
            assertEquals(RuleStatus.TAKEN_BACK, records.item(SOURCE, seq).state(), "source item " + seq);
        }
        for (int seq = 2; seq <= 6; seq++) {
            assertEquals("STAYS", itemNote(seq));
            assertEquals(RuleStatus.PROVEN, records.item(SOURCE, seq).state());
        }
        assertEquals("REMOVED", itemNote(7));
    }

    /** What another administrator does to the first new rule, and the word it is left with. */
    private enum Changed {
        COMMENT("COMMENT_CHANGED"), DISABLED("DISABLED"), CONTENT("CONTENT_CHANGED"), DELETED("ALREADY_GONE"),
        LOCKED("LOCKED_BY_ANOTHER_SESSION");

        private final String note;

        Changed(String note) {
            this.note = note;
        }
    }

    @ParameterizedTest
    @EnumSource(Changed.class)
    void aRuleChangedSinceTheWriteIsLeftAndNamedAndTheOthersAreRemoved(Changed how) {
        ApprovedJob source = written();
        String first = created(7);
        String comment = running(FIRST).comments();
        CheckPointSimulator.Administrator other = manager.administrator("other-admin", DOMAIN);
        switch (how) {
            case COMMENT -> {
                other.set(layer, first, true, "seen by a person");
                other.publish();
            }
            case DISABLED -> {
                other.set(layer, first, false, comment);
                other.publish();
            }
            case CONTENT -> manager.references(layer, first, "source", sourceNet);
            case DELETED -> {
                other.delete(layer, first);
                other.publish();
            }
            case LOCKED -> assertTrue(other.lock(first));
        }

        assertEquals(JobStatus.DONE, run(takeBack(source)));

        List<String> left = how == Changed.DELETED ? List.of("rule-above", "rule-wide", "rule-below")
                : List.of("rule-above", FIRST, "rule-wide", "rule-below");
        assertEquals(left, names());
        assertEquals(RuleStatus.SKIPPED, state(7));
        assertEquals(how.note, itemNote(7));
        assertEquals(RuleStatus.PROVEN, state(8));
        assertEquals(RuleStatus.PROVEN, records.item(SOURCE, 7).state(), "what was left is still the write job's");
        assertEquals(RuleStatus.TAKEN_BACK, records.item(SOURCE, 8).state());
        assertEquals("", running("rule-wide").comments());
    }

    @Test
    void theCommentAPersonChangedStays() {
        ApprovedJob source = written();
        CheckPointSimulator.Administrator other = manager.administrator("other-admin", DOMAIN);
        other.set(layer, anchor, true, LABEL + " and more");
        other.publish();

        assertEquals(JobStatus.DONE, run(takeBack(source)));

        assertEquals(LABEL + " and more", running("rule-wide").comments());
        assertEquals(RuleStatus.SKIPPED, state(1));
        assertEquals("COMMENT_CHANGED", itemNote(1));
        assertEquals(List.of("rule-above", "rule-wide", "rule-below"), names());
        assertFalse(sentSince().contains(RuleChangeRequestKind.CP_SET_COMMENT));
    }

    /** The old rule is only warned of. */
    private enum Old {
        DISABLED, CHANGED, GONE
    }

    @ParameterizedTest
    @EnumSource(Old.class)
    void anOldRuleThatIsDisabledChangedOrGoneDoesNotStopTheTakeBack(Old how) {
        ApprovedJob source = written();
        CheckPointSimulator.Administrator other = manager.administrator("other-admin", DOMAIN);
        switch (how) {
            case DISABLED -> {
                other.set(layer, anchor, false, LABEL);
                other.publish();
            }
            case CHANGED -> manager.references(layer, anchor, "service", https);
            case GONE -> {
                other.delete(layer, anchor);
                other.publish();
            }
        }

        assertEquals(JobStatus.DONE, run(takeBack(source)));

        assertFalse(names().contains(FIRST));
        assertFalse(names().contains(SECOND));
        assertEquals(RuleStatus.PROVEN, state(7));
        if (how == Old.GONE) {
            assertEquals("OLD_RULE_GONE", itemNote(1));
        } else {
            assertEquals("", running("rule-wide").comments());
        }
    }

    @Test
    void nothingLeftToRemoveWritesNothing() {
        ApprovedJob source = written();
        CheckPointSimulator.Administrator other = manager.administrator("other-admin", DOMAIN);
        other.delete(layer, created(7));
        other.delete(layer, created(8));
        other.set(layer, anchor, true, "kept by a person");
        other.publish();

        assertEquals(JobStatus.DONE, run(takeBack(source)));

        assertEquals(CpTakeBackRun.NOTHING, lastReason());
        assertEquals(List.of(), sentSince());
    }

    @Test
    void withoutTheCopiesOfTheWriteJobNothingIsSent() {
        ApprovedJob source = written();
        ApprovedJob job = takeBack(source);
        TakeBackOrder order = job.takeBack().orElseThrow();
        RuleChangeDigest.TakeBack wanted = order.order();
        ApprovedJob without = new ApprovedJob(JOB, job.action(), job.vendor(), MANAGER, "credential-1", job.settings(),
                Optional.of("job-without-copies"), job.batches(), Optional.empty(),
                Optional.of(new TakeBackOrder(order.layer(), order.anchorName(), order.requestLines(),
                        new RuleChangeDigest.TakeBack(MANAGER, DOMAIN, "job-without-copies", wanted.sourceDigest(),
                                anchor, LABEL, wanted.rules()), order.items())));
        int requests = manager.requests().size();

        assertEquals(JobStatus.STOPPED, run(without));

        assertEquals("SOURCE_COPY_NOT_FOUND", lastReason());
        assertEquals(requests, manager.requests().size());
    }

    // ---- refusals and lost answers --------------------------------------------------------------------------------

    @Test
    void aRefusedDeleteDiscardsEverything() {
        ApprovedJob job = takeBack(written());
        manager.fault(RuleChangeRequestKind.CP_DELETE, 2,
                SimFault.errorCode("generic_err_invalid_parameter", "synthetic"));

        assertEquals(JobStatus.STOPPED, run(job));

        assertEquals(List.of("rule-above", FIRST, SECOND, "rule-wide", "rule-below"), names());
        assertEquals(5, manager.candidate(layer).size());
        assertEquals(LABEL, running("rule-wide").comments());
        assertEquals(RuleStatus.TAKEN_BACK, state(7));
        assertEquals("DISCARDED", itemNote(7));
        assertEquals(RuleStatus.PROVEN, records.item(SOURCE, 7).state());
    }

    /** The lost answer may have held a warning: the read that shows the change leads to a discard, not to success. */
    @ParameterizedTest
    @EnumSource(value = RuleChangeRequestKind.class, names = { "CP_DELETE", "CP_SET_COMMENT" })
    void aLostAnswerIsNeverTakenAsSuccess(RuleChangeRequestKind kind) {
        ApprovedJob job = takeBack(written());
        boolean delete = kind == RuleChangeRequestKind.CP_DELETE;
        // The write job already set the comment once.
        manager.fault(kind, delete ? 1 : 2, SimFault.lostAfter());

        assertEquals(JobStatus.STOPPED, run(job));

        assertEquals(delete ? "DELETE_ANSWER_LOST" : "COMMENT_ANSWER_LOST", lastReason());
        assertEquals(delete ? List.of(RuleChangeRequestKind.CP_SET_COMMENT, RuleChangeRequestKind.CP_DELETE,
                RuleChangeRequestKind.CP_DISCARD)
                : List.of(RuleChangeRequestKind.CP_SET_COMMENT, RuleChangeRequestKind.CP_DISCARD), sentSince());
        assertEquals(List.of("rule-above", FIRST, SECOND, "rule-wide", "rule-below"), names());
        assertEquals(LABEL, running("rule-wide").comments());
        assertEquals(RuleStatus.TAKEN_BACK, state(1));
        assertEquals(RuleStatus.PROVEN, records.item(SOURCE, 7).state());
    }

    /** The manager says OK and complains in the same answer: the session is discarded and nothing is published. */
    @ParameterizedTest
    @ValueSource(strings = { "warnings", "errors", "blocking-errors" })
    void aWarnedDeleteDiscardsEverything(String list) {
        ApprovedJob job = takeBack(written());
        manager.warnChangeOf(created(8), list);

        assertEquals(JobStatus.STOPPED, run(job));

        assertEquals("MANAGER_WARNED", lastReason());
        assertEquals(List.of(RuleChangeRequestKind.CP_SET_COMMENT, RuleChangeRequestKind.CP_DELETE,
                RuleChangeRequestKind.CP_DELETE, RuleChangeRequestKind.CP_DISCARD), sentSince());
        assertEquals(List.of("rule-above", FIRST, SECOND, "rule-wide", "rule-below"), names());
        assertEquals(5, manager.candidate(layer).size());
        assertEquals(LABEL, running("rule-wide").comments());
        for (int seq : new int[] { 1, 7, 8 }) {
            assertEquals(RuleStatus.TAKEN_BACK, state(seq), "item " + seq);
            assertEquals(RuleStatus.PROVEN, records.item(SOURCE, seq).state(), "source item " + seq);
        }
    }

    @Test
    void aCommentAnswerWithOnlyBlockingErrorsPublishesNothing() {
        ApprovedJob job = takeBack(written());
        manager.warnChangeOf(anchor, "blocking-errors");

        assertEquals(JobStatus.STOPPED, run(job));

        assertEquals("MANAGER_WARNED", lastReason());
        assertEquals(List.of(RuleChangeRequestKind.CP_SET_COMMENT, RuleChangeRequestKind.CP_DISCARD), sentSince());
        assertEquals(List.of("rule-above", FIRST, SECOND, "rule-wide", "rule-below"), names());
        assertEquals(LABEL, running("rule-wide").comments());
    }

    @ParameterizedTest
    @ValueSource(strings = { "source-negate", "time" })
    void aRuleTheManagerDoesNotShowInFullStopsTheJobBeforeAnyChange(String field) {
        ApprovedJob source = written();
        ApprovedJob job = takeBack(source);
        manager.omitFromRule(created(7), field);

        assertEquals(JobStatus.STOPPED, run(job));

        assertEquals("RULE_CONDITION_NOT_SHOWN", lastReason());
        assertEquals(List.of(), sentSince());
        assertEquals(RuleStatus.PROVEN, records.item(SOURCE, 7).state());
    }

    @ParameterizedTest
    @EnumSource(value = RuleChangeRequestKind.class, names = { "CP_DELETE", "CP_SET_COMMENT" })
    void aLostRequestNoReadShowsIsUnclearAndDiscarded(RuleChangeRequestKind kind) {
        ApprovedJob job = takeBack(written());
        manager.fault(kind, kind == RuleChangeRequestKind.CP_DELETE ? 1 : 2, SimFault.lostBefore());

        assertEquals(JobStatus.UNCLEAR, run(job));

        assertEquals(List.of("rule-above", FIRST, SECOND, "rule-wide", "rule-below"), names());
        assertEquals(LABEL, running("rule-wide").comments());
        assertEquals(1, sentSince().stream().filter(kind::equals).count());
        assertFalse(sentSince().contains(RuleChangeRequestKind.CP_PUBLISH));
    }

    @Test
    void aPublishWhoseAnswerIsLostIsUnclearAndAComparisonOnlyReads() {
        ApprovedJob job = takeBack(written());
        manager.fault(RuleChangeRequestKind.CP_PUBLISH, 2, SimFault.lostAfter());

        assertEquals(JobStatus.UNCLEAR, run(job));

        assertEquals(RuleStatus.UNCLEAR, state(7));
        assertEquals(RuleStatus.PROVEN, records.item(SOURCE, 7).state());
        manager.finishTasks();
        int changed = changing().size();
        records.decide(JOB, Decision.COMPARE);
        execute("engine-" + engineJobs);
        assertEquals(changed, changing().size());
        assertEquals("COMPARE_WANTED_STATE", itemNote(7));
        assertEquals("COMPARE_WANTED_STATE", itemNote(1));
    }

    // ---- a process that dies --------------------------------------------------------------------------------------

    /** The comment, two deletes and the publish. */
    static Stream<Arguments> ledgerRows() {
        return IntStream.rangeClosed(1, 4).boxed().flatMap(row -> Stream.of(InMemoryRunRecords.Kill.values())
                .map(kill -> Arguments.of(row, kill)));
    }

    @ParameterizedTest(name = "row {0} {1}")
    @MethodSource("ledgerRows")
    void aCrashAtAnyLedgerRowSendsNothingAgainAndClaimsNothingUnproven(int row, InMemoryRunRecords.Kill kill) {
        ApprovedJob job = takeBack(written());
        records.approve("engine-9", job);
        records.killAt(row, kill);
        assertThrows(InMemoryRunRecords.Killed.class, () -> execute("engine-9"));
        int sent = changing().size();
        manager.finishTasks();

        execute("engine-9");

        assertEquals(sent, changing().size(), "the restart sends nothing that changes");
        JobStatus status = records.job(JOB);
        // Only an accepted publish leaves something a read can prove.
        boolean provable = row == 4 && kill == InMemoryRunRecords.Kill.AFTER_THE_COMPLETION;
        assertEquals(provable ? JobStatus.DONE : JobStatus.UNCLEAR, status);
        for (int seq : new int[] { 1, 7, 8 }) {
            assertFalse(state(seq) == RuleStatus.PROVEN && !provable, "proven without proof: " + seq);
            assertEquals(provable ? RuleStatus.TAKEN_BACK : RuleStatus.PROVEN, records.item(SOURCE, seq).state());
        }
    }
}
