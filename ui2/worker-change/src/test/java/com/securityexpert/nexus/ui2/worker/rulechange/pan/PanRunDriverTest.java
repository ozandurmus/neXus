package com.securityexpert.nexus.ui2.worker.rulechange.pan;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.stream.IntStream;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.capability.GateRegistryPort;
import com.securityexpert.nexus.ui2.capability.GateRow;
import com.securityexpert.nexus.ui2.capability.SignOffState;
import com.securityexpert.nexus.ui2.jobs.JobState;
import com.securityexpert.nexus.ui2.jobs.lease.ClaimedJob;
import com.securityexpert.nexus.ui2.persistence.https.HttpsCertificateTrustRepository.Acceptance;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeLock;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeRequestLine;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeVendor;
import com.securityexpert.nexus.ui2.testsupport.TestTimeouts;
import com.securityexpert.nexus.ui2.testsupport.rulechange.PanBehaviour;
import com.securityexpert.nexus.ui2.testsupport.rulechange.PanoramaSimulator;
import com.securityexpert.nexus.ui2.testsupport.rulechange.RuleChangeRequestKind;
import com.securityexpert.nexus.ui2.testsupport.rulechange.SimFault;
import com.securityexpert.nexus.ui2.testsupport.rulechange.SimulatedManager;
import com.securityexpert.nexus.ui2.worker.rulechange.EngineLeases;
import com.securityexpert.nexus.ui2.worker.rulechange.InMemoryRunRecords;
import com.securityexpert.nexus.ui2.worker.rulechange.RuleChangeClaimLoop;
import com.securityexpert.nexus.ui2.worker.rulechange.RuleChangeRequestGate;
import com.securityexpert.nexus.ui2.worker.rulechange.run.ApprovedJobs.Action;
import com.securityexpert.nexus.ui2.worker.rulechange.run.ApprovedJobs.ApprovedBatch;
import com.securityexpert.nexus.ui2.worker.rulechange.run.ApprovedJobs.ApprovedJob;
import com.securityexpert.nexus.ui2.worker.rulechange.run.ApprovedJobs.ApprovedRule;
import com.securityexpert.nexus.ui2.worker.rulechange.run.ApprovedJobs.Decision;
import com.securityexpert.nexus.ui2.worker.rulechange.run.ApprovedJobs.Settings;
import com.securityexpert.nexus.ui2.worker.rulechange.run.ChangeLedger;
import com.securityexpert.nexus.ui2.worker.rulechange.run.RuleChangeRun;
import com.securityexpert.nexus.ui2.worker.rulechange.run.RunFrame;
import com.securityexpert.nexus.ui2.worker.rulechange.run.RunStates.BatchStatus;
import com.securityexpert.nexus.ui2.worker.rulechange.run.RunStates.JobStatus;
import com.securityexpert.nexus.ui2.worker.rulechange.run.RunStates.RuleStatus;
import com.securityexpert.nexus.ui2.worker.transcript.JobLiveRecorder;

/**
 * The Palo Alto run against the simulated Panorama, contract section 10 item 2. The gate rows, the switches and the job
 * records exist in this test only.
 */
class PanRunDriverTest {

    private static final String DG = "DG-TANGO";
    private static final String ACCOUNT = "svc-change";
    private static final String PASSWORD = "p-" + UUID.randomUUID();
    private static final List<String> NAMES = List.of("rule-a", "rule-b", "rule-c", "rule-d", "rule-e");
    private static final PanBehaviour BEHAVIOUR = new PanBehaviour(PanBehaviour.LockStops.OTHER_ACCOUNTS_EDITS,
            PanBehaviour.CommitCarries.OWN_CHANGES_ONLY, PanBehaviour.RecreatedUuid.NEW,
            PanBehaviour.ChangeSummary.DEVICE_GROUPS_AND_ADMINISTRATORS, PanBehaviour.CandidateMarks.CHANGE_ATTRIBUTES,
            1024);

    private PanoramaSimulator panorama;
    private InMemoryRunRecords records;
    private EngineLeases leases;
    private final List<JobLiveRecorder.Event> live = new ArrayList<>();
    private final Set<RuleChangeRequestLine> missingRows = new LinkedHashSet<>();
    private volatile boolean vendorOn = true;
    private volatile boolean targetAllowed = true;
    private volatile boolean accountAllowed = true;
    private volatile boolean readsPaused;
    private boolean lockEnabled = true;
    private String account = ACCOUNT;
    private String pinned;
    private int engineJobs;

    @BeforeEach
    void start() {
        start(BEHAVIOUR, NAMES);
    }

    private void start(PanBehaviour behaviour, List<String> names) {
        panorama = new PanoramaSimulator(behaviour);
        panorama.account(ACCOUNT, PASSWORD, true);
        panorama.account("svc-read", PASSWORD, false);
        panorama.account("other-admin", PASSWORD, true);
        panorama.deviceGroup(DG);
        names.forEach(name -> panorama.rule(DG, PanoramaSimulator.PRE, name));
        records = new InMemoryRunRecords();
        leases = new EngineLeases();
        pinned = panorama.certificate().fingerprintSha256();
        live.clear();
    }

    private void restartSimulator(PanBehaviour behaviour) {
        panorama.close();
        start(behaviour, NAMES);
    }

    @AfterEach
    void noRequestOutsideTheContract() {
        panorama.close();
    }

    // ---- the four changes -----------------------------------------------------------------------------------------

    @Test
    void aDisableIsWrittenOnceProvenAndItsLedgerRowsAreTheRequestsSent() {
        ApprovedJob job = job("job-1", Action.DISABLE, "rule-b", "rule-c");

        assertEquals(JobStatus.DONE, run(job));

        assertEquals(List.of(false, true, true, false, false), disabled());
        assertEquals("Disabled by job-1", running().get(1).text("description"));
        statuses(job, RuleStatus.PROVEN, RuleStatus.PROVEN);
        assertEquals(Optional.empty(), panorama.configLockHolder(DG));
        assertEquals(JobState.COMPLETED, leases.state);
        assertEquals(List.of("STARTED", "BATCH_COMMITTED", "FINISHED"), records.notices);
        List<String> sent = changingRequests().stream().map(r -> sha256(r.body())).toList();
        assertEquals(sent, records.rows("job-1").stream().map(ChangeLedger.Row::requestSha256).toList(),
                "one row per changing request, in the order sent");
    }

    @Test
    void enableAgainReturnsTheOldStateAndTheOldText() {
        run(job("job-1", Action.DISABLE, "rule-b", "rule-c"));
        List<PanoramaSimulator.Rule> disabled = running();
        ApprovedJob enable = jobFrom("job-2", Action.ENABLE, "job-1", "rule-b", "rule-c");

        assertEquals(JobStatus.DONE, run(enable));

        assertEquals(List.of(false, false, false, false, false), disabled());
        assertEquals(null, running().get(1).text("description"), "the rule had none");
        assertEquals(disabled.get(1).uuid(), running().get(1).uuid());
        statuses(enable, RuleStatus.PROVEN, RuleStatus.PROVEN);
    }

    @Test
    void aDeleteAndACreateAgainPutEveryRuleBackToItsPlace() {
        for (PanBehaviour.RecreatedUuid uuid : PanBehaviour.RecreatedUuid.values()) {
            restartSimulator(new PanBehaviour(BEHAVIOUR.lockStops(), BEHAVIOUR.commitCarries(), uuid,
                    BEHAVIOUR.changeSummary(), BEHAVIOUR.candidateMarks(), 1024));
            ApprovedJob delete = job("job-1", Action.DELETE, "rule-b", "rule-c", "rule-e");
            List<PanoramaSimulator.Rule> before = running();

            assertEquals(JobStatus.DONE, run(delete));
            assertEquals(List.of("rule-a", "rule-d"), running().stream().map(PanoramaSimulator.Rule::name).toList());

            ApprovedJob create = new ApprovedJob("job-2", Action.CREATE, RuleChangeVendor.PALO_ALTO, "manager-1",
                    "credential-1", delete.settings(), Optional.of("job-1"), delete.batches());
            assertEquals(JobStatus.DONE, run(create), uuid.name());
            assertEquals(NAMES, running().stream().map(PanoramaSimulator.Rule::name).toList());
            assertEquals(before.stream().map(PanoramaSimulator.Rule::fields).toList(),
                    running().stream().map(PanoramaSimulator.Rule::fields).toList());
            statuses(create, RuleStatus.PROVEN, RuleStatus.PROVEN, RuleStatus.PROVEN);
        }
    }

    // ---- what is skipped ------------------------------------------------------------------------------------------

    @Test
    void aNameNowOwnedByAnotherUuidAndAChangedRuleAreSkippedByName() {
        ApprovedJob job = job("job-1", Action.DISABLE, "rule-b", "rule-c", "rule-d");
        PanoramaSimulator.Administrator other = panorama.administrator("other-admin");
        other.replaceWithAnotherUuid(DG, PanoramaSimulator.PRE, "rule-b");
        other.set(DG, PanoramaSimulator.PRE, "rule-c", "<action>deny</action>");
        other.commit();

        assertEquals(JobStatus.DONE, run(job));

        statuses(job, RuleStatus.SKIPPED, RuleStatus.SKIPPED, RuleStatus.PROVEN);
        assertEquals("NAME_HAS_ANOTHER_UUID", records.note("job-1", 1, uid(job, 0)));
        assertEquals("CHANGED_SINCE_APPROVAL", records.note("job-1", 1, uid(job, 1)));
    }

    @Test
    void aRuleThatWasEnabledAgainIsNotDeleted() {
        run(job("job-1", Action.DISABLE, "rule-b"));
        ApprovedJob delete = job("job-2", Action.DELETE, "rule-b");
        PanoramaSimulator.Administrator other = panorama.administrator("other-admin");
        other.set(DG, PanoramaSimulator.PRE, "rule-b", "<disabled>no</disabled>");
        other.commit();

        assertEquals(JobStatus.DONE, run(delete));

        statuses(delete, RuleStatus.SKIPPED);
        assertEquals(5, running().size());
        assertEquals(1, count(RuleChangeRequestKind.PAN_COMMIT), "only the disable committed");
    }

    // ---- refusals before anything is changed ----------------------------------------------------------------------

    @Test
    void withoutAGateRowNothingIsSentAtAll() {
        for (RuleChangeRequestLine line : List.of(RuleChangeRequestLine.P1, RuleChangeRequestLine.P2,
                RuleChangeRequestLine.P3, RuleChangeRequestLine.P4, RuleChangeRequestLine.P5,
                RuleChangeRequestLine.P9)) {
            restartSimulator(BEHAVIOUR);
            missingRows.clear();
            missingRows.add(line);
            assertEquals(JobStatus.STOPPED, run(job("job-1", Action.DISABLE, "rule-b")), line.name());
            assertEquals(List.of(), panorama.requests(), line.name());
            assertEquals("COMMAND_GATE_UNAVAILABLE", records.reasons.get(records.reasons.size() - 1));
        }
    }

    @Test
    void eachSwitchThatIsOffStopsBeforeTheSignIn() {
        List<Runnable> off = List.of(() -> lockEnabled = false, () -> vendorOn = false, () -> readsPaused = true,
                () -> targetAllowed = false, () -> accountAllowed = false);
        int number = 0;
        for (Runnable one : off) {
            lockEnabled = true;
            vendorOn = true;
            targetAllowed = true;
            accountAllowed = true;
            readsPaused = false;
            one.run();
            assertEquals(JobStatus.STOPPED, run(job("job-" + ++number, Action.DISABLE, "rule-b")), "switch " + number);
            assertEquals(List.of(), panorama.requests());
        }
    }

    @Test
    void aForeignLockOrPendingChangeStopsBeforeAnyWriteAndLeavesNoLockOfOurs() {
        panorama.administrator("other-admin").commitLock(DG);
        assertEquals(JobStatus.STOPPED, run(job("job-1", Action.DISABLE, "rule-b")));
        panorama.administrator("other-admin").unlock(DG);

        panorama.administrator("other-admin").lock(DG);
        assertEquals(JobStatus.STOPPED, run(job("job-2", Action.DISABLE, "rule-b")));
        panorama.administrator("other-admin").unlock(DG);

        panorama.administrator("other-admin").set(DG, PanoramaSimulator.PRE, "rule-e", "<action>deny</action>");
        assertEquals(JobStatus.STOPPED, run(job("job-3", Action.DISABLE, "rule-b")));

        assertEquals(List.of(), changingRequests());
    }

    @Test
    void anAccountWithoutWriteRightChangesNothing() {
        account = "svc-read";
        ApprovedJob job = job("job-1", Action.DISABLE, "rule-b");

        assertEquals(JobStatus.STOPPED, run(job));

        assertEquals("LOCK_REFUSED", records.reasons.get(records.reasons.size() - 1));
        assertEquals(1, changingRequests().size(), "the refused lock only");
        assertEquals(List.of(false, false, false, false, false), disabled());
    }

    @Test
    void withoutACopyNoRuleIsChanged() {
        records.copiesFail = true;

        assertEquals(JobStatus.STOPPED, run(job("job-1", Action.DISABLE, "rule-b")));

        assertEquals(List.of(RuleChangeRequestKind.PAN_LOCK_ADD, RuleChangeRequestKind.PAN_LOCK_REMOVE),
                changingRequests().stream().map(SimulatedManager.Request::kind).toList());
    }

    // ---- lost answers ---------------------------------------------------------------------------------------------

    @Test
    void aLostAnswerAfterTheChangeIsProvenByAReadAndNeverSentAgain() {
        ApprovedJob job = job("job-1", Action.DISABLE, "rule-b", "rule-c");
        panorama.fault(RuleChangeRequestKind.PAN_DISABLE, 1, SimFault.lostAfter());

        assertEquals(JobStatus.DONE, run(job));

        statuses(job, RuleStatus.PROVEN, RuleStatus.PROVEN);
        assertEquals(2, count(RuleChangeRequestKind.PAN_DISABLE));
    }

    @Test
    void aLostAnswerBeforeTheChangeStaysUnclearAndKeepsTheLock() {
        ApprovedJob job = job("job-1", Action.DISABLE, "rule-b", "rule-c");
        panorama.fault(RuleChangeRequestKind.PAN_DISABLE, 1, SimFault.lostBefore());

        assertEquals(JobStatus.UNCLEAR, run(job));

        statuses(job, RuleStatus.UNCLEAR, RuleStatus.PLANNED);
        assertEquals(1, count(RuleChangeRequestKind.PAN_DISABLE));
        assertEquals(0, count(RuleChangeRequestKind.PAN_COMMIT));
        assertEquals(Optional.of(ACCOUNT), panorama.configLockHolder(DG));
        assertEquals(JobState.OUTCOME_UNKNOWN, leases.state);
    }

    // ---- foreign work during the run ------------------------------------------------------------------------------

    @Test
    void aForeignChangeOrMoveDuringTheRunStopsBeforeTheCommit() {
        List<Runnable> foreign = List.of(
                () -> panorama.administrator("other-admin").set(DG, PanoramaSimulator.PRE, "rule-e",
                        "<action>deny</action>"),
                () -> panorama.administrator("other-admin").move(DG, PanoramaSimulator.PRE, "rule-e", "before",
                        "rule-a"));
        for (Runnable act : foreign) {
            restartSimulator(new PanBehaviour(PanBehaviour.LockStops.NOTHING, BEHAVIOUR.commitCarries(),
                    BEHAVIOUR.recreatedUuid(), BEHAVIOUR.changeSummary(), BEHAVIOUR.candidateMarks(), 1024));
            ApprovedJob job = job("job-1", Action.DISABLE, "rule-b");
            panorama.beforeRequest(firstWriteNumber(), act);

            assertEquals(JobStatus.WAITING_FOR_PERSON, run(job));

            assertEquals("CANDIDATE_DIFFERS", records.reasons.get(records.reasons.size() - 1));
            assertEquals(0, count(RuleChangeRequestKind.PAN_COMMIT));
            assertEquals(Optional.of(ACCOUNT), panorama.configLockHolder(DG));
        }
    }

    // ---- the commit -----------------------------------------------------------------------------------------------

    @Test
    void aFailedCommitWaitsForAPersonAndCommitAgainFinishes() {
        ApprovedJob job = job("job-1", Action.DISABLE, "rule-b", "rule-c");
        panorama.fault(RuleChangeRequestKind.PAN_COMMIT, 1, SimFault.jobFails());

        assertEquals(JobStatus.WAITING_FOR_PERSON, run(job));
        assertEquals(Optional.of(ACCOUNT), panorama.configLockHolder(DG));
        statuses(job, RuleStatus.WRITTEN, RuleStatus.WRITTEN);
        assertEquals(1, records.notices.stream().filter("WAITING_FOR_PERSON"::equals).count(), "one mail");

        records.decide("job-1", Decision.COMMIT_AGAIN);
        assertEquals(JobStatus.DONE, run(job));

        statuses(job, RuleStatus.PROVEN, RuleStatus.PROVEN);
        assertEquals(2, count(RuleChangeRequestKind.PAN_COMMIT));
        assertEquals(2, count(RuleChangeRequestKind.PAN_DISABLE), "no rule is written again");
        assertEquals(Optional.empty(), panorama.configLockHolder(DG));
    }

    @Test
    void takeBackPutsTheWrittenRulesBackAndRemovesTheLock() {
        for (Action action : List.of(Action.DISABLE, Action.DELETE)) {
            restartSimulator(BEHAVIOUR);
            ApprovedJob job = job("job-1", action, "rule-b", "rule-c");
            List<String> names = candidate().stream().map(PanoramaSimulator.Rule::name).toList();
            panorama.fault(RuleChangeRequestKind.PAN_COMMIT, 1, SimFault.jobFails());
            run(job);

            records.decide("job-1", Decision.TAKE_BACK);
            assertEquals(JobStatus.STOPPED, run(job), action.name());

            statuses(job, RuleStatus.TAKEN_BACK, RuleStatus.TAKEN_BACK);
            assertEquals(names, candidate().stream().map(PanoramaSimulator.Rule::name).toList());
            assertEquals(List.of(false, false, false, false, false),
                    candidate().stream().map(PanoramaSimulator.Rule::disabled).toList());
            assertEquals(Optional.empty(), panorama.configLockHolder(DG));
        }
    }

    @Test
    void aPartialOrNeverEndingCommitIsUnclear() {
        ApprovedJob partly = job("job-1", Action.DISABLE, "rule-b", "rule-c");
        panorama.fault(RuleChangeRequestKind.PAN_COMMIT, 1, SimFault.jobPartly());
        assertEquals(JobStatus.UNCLEAR, run(partly));
        statuses(partly, RuleStatus.PROVEN, RuleStatus.UNCLEAR);
        assertEquals(Optional.of(ACCOUNT), panorama.configLockHolder(DG));

        restartSimulator(BEHAVIOUR);
        ApprovedJob endless = job("job-1", Action.DISABLE, Duration.ofSeconds(1), "rule-b");
        panorama.fault(RuleChangeRequestKind.PAN_COMMIT, 1, SimFault.jobNeverEnds());
        assertEquals(JobStatus.UNCLEAR, run(endless));
        statuses(endless, RuleStatus.UNCLEAR);
        assertTrue(live.stream().filter(e -> e.kind() == JobLiveRecorder.Kind.NOTE
                && e.detail().startsWith("commit job")).count() >= 3, "a line while the commit runs");
    }

    @Test
    void aSwitchTurnedOffStopsBeforeTheNextRequest() {
        ApprovedJob job = job("job-1", Action.DISABLE, "rule-b", "rule-c");
        int first = firstWriteNumber();
        panorama.beforeRequest(first, () -> vendorOn = false);

        assertEquals(JobStatus.WAITING_FOR_PERSON, run(job));

        assertEquals(first, panorama.requests().size(), "nothing after the request under way");
        statuses(job, RuleStatus.WRITTEN, RuleStatus.PLANNED);
        assertEquals("VENDOR_SWITCH_OFF", records.reasons.get(records.reasons.size() - 1));
    }

    @Test
    void aCommitThatWasSentIsFollowedToItsEndWithTheSwitchOff() {
        ApprovedJob job = job("job-1", Action.DISABLE, "rule-b");
        int commit = firstWriteNumber() + 3;
        panorama.afterRequest(commit, () -> vendorOn = false);

        assertEquals(JobStatus.WAITING_FOR_PERSON, run(job));

        assertEquals(RuleChangeRequestKind.PAN_COMMIT, panorama.requests().get(commit - 1).kind());
        statuses(job, RuleStatus.PROVEN);
        assertEquals(BatchStatus.DONE, records.batch("job-1", 1));
        assertEquals(Optional.of(ACCOUNT), panorama.configLockHolder(DG), "the removal of the lock is not sent");

        vendorOn = true;
        records.decide("job-1", Decision.CONTINUE);
        assertEquals(JobStatus.DONE, run(job));
        assertEquals(Optional.empty(), panorama.configLockHolder(DG));
    }

    @Test
    void aChangedCertificateEndsTheRunBeforeAnythingElseIsSent() {
        ApprovedJob job = job("job-1", Action.DISABLE, "rule-b", "rule-c");
        int first = firstWriteNumber();
        panorama.afterRequest(first, panorama::presentOtherCertificate);

        assertEquals(JobStatus.WAITING_FOR_PERSON, run(job));

        assertEquals(first, panorama.requests().size());
        statuses(job, RuleStatus.WRITTEN, RuleStatus.PLANNED);
        assertEquals("MANAGER_CERTIFICATE_CHANGED", records.reasons.get(records.reasons.size() - 1));
    }

    @Test
    void aPauseAfterABatchWaitsForAClick() {
        ApprovedJob one = job("job-1", Action.DISABLE, "rule-b", "rule-c");
        List<ApprovedRule> rules = one.batches().get(0).rules();
        ApprovedJob job = new ApprovedJob("job-1", one.action(), one.vendor(), "manager-1", "credential-1",
                new Settings(Optional.empty(), true, TestTimeouts.scaled(Duration.ofSeconds(60)), 5), Optional.empty(),
                List.of(new ApprovedBatch(1, DG, rules.subList(0, 1)), new ApprovedBatch(2, DG, rules.subList(1, 2))));

        assertEquals(JobStatus.WAITING_FOR_PERSON, run(job));
        assertEquals(List.of(false, true, false, false, false), disabled());

        records.decide("job-1", Decision.CONTINUE);
        assertEquals(JobStatus.DONE, run(job));
        assertEquals(List.of(false, true, true, false, false), disabled());
    }

    // ---- after our lock, lost answers on the other requests -------------------------------------------------------

    @Test
    void aForeignLockThatAppearsAfterOursRemovesOursAgainAndChangesNoRule() {
        int lock = requestNumberOf(RuleChangeRequestKind.PAN_LOCK_ADD);
        panorama.afterRequest(lock, () -> panorama.administrator("other-admin").commitLock(DG));

        assertEquals(JobStatus.STOPPED, run(job("job-1", Action.DISABLE, "rule-b")));

        assertEquals("FOREIGN_LOCK", records.reasons.get(records.reasons.size() - 1));
        assertEquals(List.of(RuleChangeRequestKind.PAN_LOCK_ADD, RuleChangeRequestKind.PAN_LOCK_REMOVE),
                changingRequests().stream().map(SimulatedManager.Request::kind).toList());
        assertEquals(Optional.empty(), panorama.configLockHolder(DG));
    }

    @Test
    void aLostAnswerOnTheLockOrItsRemovalIsSettledByReadingTheLocks() {
        for (RuleChangeRequestKind kind : List.of(RuleChangeRequestKind.PAN_LOCK_ADD,
                RuleChangeRequestKind.PAN_LOCK_REMOVE)) {
            restartSimulator(BEHAVIOUR);
            panorama.fault(kind, 1, SimFault.lostAfter());
            assertEquals(JobStatus.DONE, run(job("job-1", Action.DISABLE, "rule-b")), kind.name());
            assertEquals(1, count(kind));

            restartSimulator(BEHAVIOUR);
            panorama.fault(kind, 1, SimFault.lostBefore());
            assertEquals(JobStatus.UNCLEAR, run(job("job-1", Action.DISABLE, "rule-b")), kind.name());
            assertEquals(1, count(kind), "never sent again");
        }
    }

    @Test
    void aLostAnswerToTheCommitIsUnclearAndKeepsTheLock() {
        for (SimFault fault : List.of(SimFault.lostBefore(), SimFault.lostAfter())) {
            restartSimulator(BEHAVIOUR);
            ApprovedJob job = job("job-1", Action.DISABLE, "rule-b");
            panorama.fault(RuleChangeRequestKind.PAN_COMMIT, 1, fault);

            assertEquals(JobStatus.UNCLEAR, run(job));

            statuses(job, RuleStatus.UNCLEAR);
            assertEquals("COMMIT_UNCLEAR", records.reasons.get(records.reasons.size() - 1));
            assertEquals(1, count(RuleChangeRequestKind.PAN_COMMIT));
            assertEquals(Optional.of(ACCOUNT), panorama.configLockHolder(DG));
        }
    }

    // ---- cancellation ---------------------------------------------------------------------------------------------

    @Test
    void aCancellationBeforeTheSignInSendsNothing() {
        ApprovedJob job = job("job-1", Action.DISABLE, "rule-b");
        records.approve("engine-c", job);
        leases.cancel();
        executor().execute(new ClaimedJob("engine-c", 1), () -> true);

        assertEquals(JobStatus.CANCELLED, records.job("job-1"));
        assertEquals(List.of(), panorama.requests());
    }

    @Test
    void aCancellationWithEveryRequestAnsweredLeavesTheLockAndWaits() {
        int lock = requestNumberOf(RuleChangeRequestKind.PAN_LOCK_ADD);
        for (int after : List.of(lock, lock + 7)) {
            restartSimulator(BEHAVIOUR);
            ApprovedJob job = job("job-1", Action.DISABLE, "rule-b", "rule-c");
            panorama.afterRequest(after, leases::cancel);

            assertEquals(JobStatus.WAITING_FOR_PERSON, run(job), "cancelled at request " + after);

            assertEquals("CANCELLED", records.reasons.get(records.reasons.size() - 1));
            assertEquals(after, panorama.requests().size(), "nothing after the request under way");
            assertEquals(Optional.of(ACCOUNT), panorama.configLockHolder(DG));
        }
    }

    @Test
    void aCommitCancelledWhileItRunsIsFollowedToItsEnd() {
        // Counting restarts the simulator: the number comes first, then the hook and the job of the new one.
        int commit = requestNumberOf(RuleChangeRequestKind.PAN_COMMIT);
        panorama.afterRequest(commit, leases::cancel);
        ApprovedJob job = job("job-1", Action.DISABLE, "rule-b");

        assertEquals(JobStatus.WAITING_FOR_PERSON, run(job));

        statuses(job, RuleStatus.PROVEN);
        assertEquals(Optional.of(ACCOUNT), panorama.configLockHolder(DG), "the removal of the lock is not sent");
    }

    @Test
    void aCancelledOrSwitchedOffRunWithAnUnansweredRequestIsUnclear() {
        for (RuleChangeRequestKind kind : List.of(RuleChangeRequestKind.PAN_LOCK_ADD,
                RuleChangeRequestKind.PAN_DISABLE, RuleChangeRequestKind.PAN_LOCK_REMOVE)) {
            for (boolean cancel : List.of(true, false)) {
                int number = requestNumberOf(kind);
                restartSimulator(BEHAVIOUR);
                vendorOn = true;
                panorama.fault(number, SimFault.lostAfter());
                panorama.beforeRequest(number, cancel ? leases::cancel : () -> vendorOn = false);

                assertEquals(JobStatus.UNCLEAR, run(job("job-1", Action.DISABLE, "rule-b")),
                        kind + (cancel ? " cancelled" : " switched off"));
                vendorOn = true;
            }
        }
    }

    @Test
    void aCancelledEngineJobWhoseProcessDiedIsSettledByReadingOnly() {
        ApprovedJob job = job("job-1", Action.DISABLE, "rule-b", "rule-c");
        records.approve("engine-dead", job);
        records.killAt(2, InMemoryRunRecords.Kill.AFTER_THE_COMPLETION);
        assertThrows(InMemoryRunRecords.Killed.class, () -> execute("engine-dead"));
        leases.cancel();
        leases.cancelledJob = "engine-dead";
        int sent = changingRequests().size();

        executor().settleCancelled();

        assertEquals(JobStatus.WAITING_FOR_PERSON, records.job("job-1"), "our lock stands, so a person decides");
        assertEquals(sent, changingRequests().size());
        statuses(job, RuleStatus.WRITTEN, RuleStatus.PLANNED);

        restartSimulator(BEHAVIOUR);
        ApprovedJob early = job("job-1", Action.DISABLE, "rule-b");
        records.approve("engine-early", early);
        records.moveJob("job-1", JobStatus.APPROVED, JobStatus.RUNNING, "STARTED");
        leases.cancel();
        leases.cancelledJob = "engine-early";
        executor().settleCancelled();
        assertEquals(JobStatus.CANCELLED, records.job("job-1"), "nothing was sent, nothing to read");
        assertEquals(List.of(), panorama.requests());
    }

    // ---- the lock is gone while a job waits -----------------------------------------------------------------------

    @Test
    void commitAgainAndTakeBackWithoutOurLockCompareAndEndUnclear() {
        for (Decision decision : List.of(Decision.COMMIT_AGAIN, Decision.TAKE_BACK)) {
            restartSimulator(BEHAVIOUR);
            ApprovedJob job = job("job-1", Action.DISABLE, "rule-b");
            panorama.fault(RuleChangeRequestKind.PAN_COMMIT, 1, SimFault.jobFails());
            assertEquals(JobStatus.WAITING_FOR_PERSON, run(job));
            panorama.administrator("other-admin").unlock(DG);
            int sent = changingRequests().size();

            records.decide("job-1", decision);
            assertEquals(JobStatus.UNCLEAR, run(job), decision.name());

            assertEquals("OUR_LOCK_NOT_LISTED", records.reasons.get(records.reasons.size() - 1));
            assertEquals(sent, changingRequests().size());
            assertTrue(live.stream().anyMatch(e -> String.valueOf(e).contains("compare the candidate")));
        }
    }

    /** The number this kind of request has in a run that starts on a fresh simulator. */
    private int requestNumberOf(RuleChangeRequestKind kind) {
        restartSimulator(BEHAVIOUR);
        run(job("job-probe", Action.DISABLE, "rule-b"));
        int number = panorama.kinds().indexOf(kind) + 1;
        assertTrue(number > 0, kind.name());
        restartSimulator(BEHAVIOUR);
        return number;
    }

    @Test
    void theComparisonOfAnUnclearJobReportsWhatStandsAndDecidesNothing() {
        ApprovedJob job = job("job-1", Action.DISABLE, Duration.ofSeconds(1), "rule-b");
        // The commit outlasts the job's wait and ends afterwards.
        panorama.jobLength(10_000);
        assertEquals(JobStatus.UNCLEAR, run(job));
        panorama.finishJobs();
        int changes = changingRequests().size();

        records.decide("job-1", Decision.COMPARE);
        execute("engine-1");

        assertEquals(JobStatus.UNCLEAR, records.job("job-1"));
        assertEquals("COMPARE_WANTED_STATE", records.note("job-1", 1, job.batches().get(0).rules().get(0).uid()));
        assertEquals(changes, changingRequests().size(), "reads only");
        assertEquals(JobState.COMPLETED, leases.state);
    }

    // ---- kill at every ledger row ---------------------------------------------------------------------------------

    @Test
    void aKillAtEveryLedgerRowNeverSendsTwiceAndNeverEndsDone() {
        for (Action action : List.of(Action.DISABLE, Action.CREATE)) {
            int rows = rowsOfAFullRun(action);
            assertEquals(action == Action.DISABLE ? 5 : 7, rows);
            for (int row = 1; row <= rows; row++) {
                for (InMemoryRunRecords.Kill kill : InMemoryRunRecords.Kill.values()) {
                    String at = action + " row " + row + " " + kill;
                    ApprovedJob job = prepared(action);
                    String engine = "engine-kill-" + ++engineJobs;
                    records.approve(engine, job);
                    int before = changingRequests().size();
                    records.killAt(row, kill);
                    assertThrows(InMemoryRunRecords.Killed.class, () -> execute(engine), at);
                    int sent = changingRequests().size();
                    assertEquals(before + row
                            - (kill == InMemoryRunRecords.Kill.AFTER_THE_ROW_BEFORE_THE_REQUEST ? 1 : 0), sent, at);

                    execute(engine);

                    assertEquals(sent, changingRequests().size(), at + ": the restart sends nothing that changes");
                    JobStatus status = records.job(job.jobId());
                    assertTrue(status == JobStatus.WAITING_FOR_PERSON || status == JobStatus.UNCLEAR, at + " " + status);
                    for (ApprovedRule rule : job.batches().get(0).rules()) {
                        if (records.rule(job.jobId(), 1, rule.uid()) == RuleStatus.PROVEN) {
                            assertTrue(running().stream().anyMatch(r -> r.name().equals(rule.name())
                                    && (action != Action.DISABLE || r.disabled())), at + " proven without proof");
                        }
                    }
                    if (status == JobStatus.UNCLEAR) {
                        assertEquals(JobState.OUTCOME_UNKNOWN, leases.state, at);
                    }
                }
            }
        }
    }

    private int rowsOfAFullRun(Action action) {
        ApprovedJob job = prepared(action);
        assertEquals(JobStatus.DONE, run(job));
        return records.rows(job.jobId()).size();
    }

    /** A fresh manager and records; for a create, after the delete whose copies it restores. */
    private ApprovedJob prepared(Action action) {
        restartSimulator(BEHAVIOUR);
        if (action == Action.DISABLE) {
            return job("job-1", action, "rule-b", "rule-c");
        }
        ApprovedJob delete = job("job-0", Action.DELETE, "rule-b", "rule-c");
        assertEquals(JobStatus.DONE, run(delete));
        return new ApprovedJob("job-1", Action.CREATE, RuleChangeVendor.PALO_ALTO, "manager-1", "credential-1",
                delete.settings(), Optional.of("job-0"), delete.batches());
    }

    // ---- size, live lines, lease ----------------------------------------------------------------------------------

    @Test
    void threeThousandRulesInSevenCommits() {
        List<String> names = IntStream.range(0, 3000).mapToObj(i -> "rule-" + i).toList();
        panorama.close();
        start(BEHAVIOUR, names);
        ApprovedJob all = job("job-1", Action.DISABLE, names.toArray(String[]::new));
        List<ApprovedRule> rules = all.batches().get(0).rules();
        List<ApprovedBatch> batches = new ArrayList<>();
        int from = 0;
        for (int size : new int[] {10, 500, 500, 500, 500, 500, 490}) {
            batches.add(new ApprovedBatch(batches.size() + 1, DG, rules.subList(from, from += size)));
        }
        ApprovedJob job = new ApprovedJob("job-1", all.action(), all.vendor(), "manager-1", "credential-1",
                all.settings(), Optional.empty(), batches);

        assertTimeoutPreemptively(TestTimeouts.scaled(Duration.ofMinutes(5)), () -> {
            assertEquals(JobStatus.DONE, run(job));
        });

        assertEquals(7, count(RuleChangeRequestKind.PAN_COMMIT));
        assertEquals(3000, count(RuleChangeRequestKind.PAN_DISABLE));
        assertTrue(running().stream().allMatch(PanoramaSimulator.Rule::disabled));
    }

    @Test
    void namesStandOnlyInTheTargetOfALiveLine() {
        run(job("job-1", Action.DISABLE, "rule-b", "rule-c"));
        run(job("job-2", Action.DELETE, "rule-d"));

        assertFalse(live.isEmpty());
        for (JobLiveRecorder.Event event : live) {
            String text = event.operation() + " " + event.outcome() + " " + event.detail();
            for (String name : List.of(DG, ACCOUNT, "rule-b", "rule-c", "rule-d")) {
                assertFalse(text.contains(name), text);
            }
        }
    }

    @Test
    void theLeaseIsRenewedWhileACommitIsAwaited() {
        ApprovedJob job = job("job-1", Action.DISABLE, Duration.ofSeconds(3), "rule-b");
        panorama.fault(RuleChangeRequestKind.PAN_COMMIT, 1, SimFault.jobNeverEnds());
        records.approve("engine-lease", job);
        leases.claimable = "engine-lease";
        RuleChangeClaimLoop loop = new RuleChangeClaimLoop("worker", new RuleChangeLock(true), leases, executor(),
                Duration.ofMillis(900), Duration.ofMillis(10), () -> false);

        assertTrue(loop.runSingleIteration());

        assertTrue(leases.heartbeats >= 5, "heartbeats: " + leases.heartbeats);
        assertEquals(JobStatus.UNCLEAR, records.job("job-1"));
    }

    // ---- helpers --------------------------------------------------------------------------------------------------

    private ApprovedJob job(String id, Action action, String... names) {
        return job(id, action, TestTimeouts.scaled(Duration.ofSeconds(60)), Optional.empty(), names);
    }

    private ApprovedJob jobFrom(String id, Action action, String source, String first, String... more) {
        String[] names = new String[more.length + 1];
        names[0] = first;
        System.arraycopy(more, 0, names, 1, more.length);
        return job(id, action, TestTimeouts.scaled(Duration.ofSeconds(60)), Optional.of(source), names);
    }

    private ApprovedJob job(String id, Action action, Duration commitWait, String... names) {
        return job(id, action, commitWait, Optional.empty(), names);
    }

    /** What an approval of the named rules, as the manager has them now, would hold. */
    private ApprovedJob job(String id, Action action, Duration commitWait, Optional<String> source, String[] names) {
        List<PanoramaSimulator.Rule> now = candidate();
        List<ApprovedRule> rules = new ArrayList<>();
        for (String name : names) {
            PanoramaSimulator.Rule rule = now.stream().filter(r -> r.name().equals(name)).findFirst().orElseThrow();
            rules.add(new ApprovedRule(rule.uuid(), name, "pre",
                    PanRule.fromStoredCopy(rule.xml(), 0).comparisonDigest().orElseThrow()));
        }
        return new ApprovedJob(id, action, RuleChangeVendor.PALO_ALTO, "manager-1", "credential-1",
                new Settings(Optional.of("Disabled by " + id), false, commitWait, 5), source,
                List.of(new ApprovedBatch(1, DG, rules)));
    }

    private JobStatus run(ApprovedJob job) {
        String engine = "engine-" + ++engineJobs;
        records.approve(engine, job);
        execute(engine);
        return records.job(job.jobId());
    }

    private void execute(String engineJobId) {
        leases.state = JobState.CLAIMED;
        leases.cancelled = false;
        executor().execute(new ClaimedJob(engineJobId, 1), () -> leases.cancelled);
    }

    /** A new one each time, as a new process would build it. */
    private RuleChangeRun executor() {
        GateRegistryPort gates = key -> java.util.Arrays.stream(RuleChangeRequestLine.values())
                .filter(line -> line.vendor() == RuleChangeVendor.PALO_ALTO && !missingRows.contains(line))
                .filter(line -> PanRequestLine.valueOf(line.name()).gateKey().equals(key))
                .map(line -> new GateRow(line.gateId(), "palo_alto", "panorama", "not_applicable", "PAN_XML_API",
                        line.gateId(), line.actionClass(), SignOffState.SIGNED_OFF, 60, "none", "none", "none", "none",
                        "none", List.of(), "test"))
                .toList();
        RuleChangeRequestGate gate = new RuleChangeRequestGate(new RuleChangeLock(lockEnabled),
                new RuleChangeRequestGate.Switches() {
                    @Override
                    public boolean vendorEnabled(RuleChangeVendor vendor) {
                        return vendorOn;
                    }

                    @Override
                    public boolean managerReadsPaused(String managerDeviceId) {
                        return readsPaused;
                    }

                    @Override
                    public boolean targetAllowed(String managerDeviceId, String targetName) {
                        return targetAllowed;
                    }

                    @Override
                    public boolean accountAllowed(String credentialReferenceId, String managerDeviceId) {
                        return accountAllowed;
                    }
                }, gates);
        Duration bound = TestTimeouts.scaled(Duration.ofSeconds(30));
        PanConnector connector = (job, switchedOn) -> new PanConnector.Connection(
                new PanRuleChangeClient(panorama.host(), panorama.port(), gates, switchedOn,
                        certificate -> pinned.equals(certificate.fingerprintSha256()) ? Acceptance.ACCEPTED
                                : Acceptance.CHANGED,
                        new PanRuleChangeClient.Times(bound, bound, bound, List.of()), time -> {
                        }),
                account, PASSWORD.toCharArray());
        return new RuleChangeRun(leases, gate, records, records, records, records,
                List.of(new PanRunDriver(connector)), id -> event -> {
                    synchronized (live) {
                        live.add(event);
                    }
                }, new RunFrame.Pace(Duration.ofMillis(20), Duration.ofMillis(200)));
    }

    /** The number of the first rule write of a run that starts now: after sign-in, checks, lock and the four reads. */
    private int firstWriteNumber() {
        return panorama.requests().size() + 14;
    }

    private List<PanoramaSimulator.Rule> running() {
        return panorama.running(DG, PanoramaSimulator.PRE);
    }

    private List<PanoramaSimulator.Rule> candidate() {
        return panorama.candidate(DG, PanoramaSimulator.PRE);
    }

    private List<Boolean> disabled() {
        return running().stream().map(PanoramaSimulator.Rule::disabled).toList();
    }

    private List<SimulatedManager.Request> changingRequests() {
        return panorama.requests().stream().filter(r -> r.kind().changes()).toList();
    }

    private long count(RuleChangeRequestKind kind) {
        return panorama.kinds().stream().filter(kind::equals).count();
    }

    private static String uid(ApprovedJob job, int index) {
        return job.batches().get(0).rules().get(index).uid();
    }

    private void statuses(ApprovedJob job, RuleStatus... expected) {
        assertEquals(List.of(expected), job.batches().get(0).rules().stream()
                .map(rule -> records.rule(job.jobId(), 1, rule.uid())).toList());
    }

    private static String sha256(String text) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                    .digest(text.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
