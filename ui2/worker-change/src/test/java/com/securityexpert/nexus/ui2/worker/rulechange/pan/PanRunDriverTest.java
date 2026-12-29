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
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;
import java.util.stream.IntStream;
import java.util.stream.Stream;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import com.securityexpert.nexus.ui2.capability.GateRegistryPort;
import com.securityexpert.nexus.ui2.capability.GateRow;
import com.securityexpert.nexus.ui2.capability.SignOffState;
import com.securityexpert.nexus.ui2.jobs.JobState;
import com.securityexpert.nexus.ui2.jobs.lease.ClaimedJob;
import com.securityexpert.nexus.ui2.persistence.https.HttpsCertificateTrustRepository.Acceptance;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeLock;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeLiveLines;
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
import com.securityexpert.nexus.ui2.worker.rulechange.run.ChangeLedger.Step;
import com.securityexpert.nexus.ui2.worker.rulechange.run.RuleChangeRun;
import com.securityexpert.nexus.ui2.worker.rulechange.run.RunFrame;
import com.securityexpert.nexus.ui2.worker.rulechange.run.RunStates.BatchStatus;
import com.securityexpert.nexus.ui2.worker.rulechange.run.RunStates.JobStatus;
import com.securityexpert.nexus.ui2.worker.rulechange.run.RunStates.LeftExecuting;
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
    /** The section the helpers name and read. */
    private String section = PanoramaSimulator.PRE;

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

    // ---- uncommitted work does not stop a job ---------------------------------------------------------------------

    /** Where somebody's uncommitted work lies when a job starts. */
    private enum Work {
        OTHERS_IN_ANOTHER_GROUP, OTHERS_IN_THE_SAME_GROUP, OWN_ACCOUNT_IN_THE_SAME_GROUP
    }

    static Stream<Arguments> pendingWork() {
        return Stream.of(Action.DISABLE, Action.ENABLE, Action.DELETE, Action.CREATE)
                .flatMap(action -> Stream.of(Work.values()).map(work -> Arguments.of(action, work)));
    }

    @ParameterizedTest(name = "{0} {1}")
    @MethodSource("pendingWork")
    void aJobEndsDoneBesideUncommittedWork(Action action, Work work) {
        ApprovedJob source = null;
        if (action == Action.ENABLE || action == Action.CREATE) {
            source = job("job-0", action == Action.ENABLE ? Action.DISABLE : Action.DELETE, "rule-b", "rule-c");
            assertEquals(JobStatus.DONE, run(source));
        }
        leaveUncommitted(work);
        ApprovedJob job = switch (action) {
            case ENABLE -> jobFrom("job-1", action, "job-0", "rule-b", "rule-c");
            case CREATE -> new ApprovedJob("job-1", action, RuleChangeVendor.PALO_ALTO, "manager-1", "credential-1",
                    source.settings(), Optional.of("job-0"), source.batches());
            default -> job("job-1", action, "rule-b", "rule-c");
        };
        live.clear();

        assertEquals(JobStatus.DONE, run(job), () -> records.reasons.toString());

        statuses(job, RuleStatus.PROVEN, RuleStatus.PROVEN);
        assertEquals(0, count(RuleChangeRequestKind.PAN_CHANGE_SUMMARY), "never asked for");
        assertEquals(Optional.empty(), panorama.configLockHolder(DG));
        assertTrue(window().contains("the manager says pending changes: yes"), window());
        List<String> wanted = switch (action) {
            case DELETE -> List.of("rule-a", "rule-d", "rule-e");
            default -> NAMES;
        };
        switch (work) {
            case OTHERS_IN_ANOTHER_GROUP -> {
                assertEquals(1, panorama.pendingChanges("other-admin"), "their work is still pending");
                assertEquals(wanted, names(running()));
                assertFalse(window().contains("not committed in this device group"), window());
                assertFalse(window().contains("went along"), window());
            }
            case OTHERS_IN_THE_SAME_GROUP -> {
                assertEquals(4, panorama.pendingChanges("other-admin"), "their work is still pending");
                assertEquals(wanted, names(running()), "nothing of theirs was committed");
                assertTrue(window().contains("not committed in this device group before the job: 1 rules changed, "
                        + "1 added, 1 removed, 0 moved"), window());
                assertTrue(window().contains("other rules that went along with the commit: 0"), window());
            }
            case OWN_ACCOUNT_IN_THE_SAME_GROUP -> {
                assertEquals(0, panorama.pendingChanges(ACCOUNT), "it went along");
                assertEquals("deny", running().stream().filter(r -> r.name().equals("rule-e")).findFirst()
                        .orElseThrow().text("action"));
                assertTrue(window().contains("not committed in this device group before the job: 1 rules changed, "
                        + "0 added, 0 removed, 0 moved"), window());
                assertTrue(window().contains("other rules that went along with the commit: 1"), window());
            }
        }
    }

    /** For the same group of others: a change, an added rule, a move of the changed rule and a removal. */
    private void leaveUncommitted(Work work) {
        String deny = "<action>deny</action>";
        switch (work) {
            case OTHERS_IN_ANOTHER_GROUP -> {
                panorama.deviceGroup("DG-SIERRA");
                panorama.rule("DG-SIERRA", PanoramaSimulator.PRE, "rule-s");
                panorama.administrator("other-admin").set("DG-SIERRA", PanoramaSimulator.PRE, "rule-s", deny);
            }
            case OTHERS_IN_THE_SAME_GROUP -> {
                PanoramaSimulator.Administrator other = panorama.administrator("other-admin");
                assertTrue(other.set(DG, PanoramaSimulator.PRE, "rule-e", deny));
                assertTrue(other.move(DG, PanoramaSimulator.PRE, "rule-e", "before", "rule-a"));
                assertTrue(other.add(DG, PanoramaSimulator.PRE, "rule-theirs", "<from><member>zone-a</member></from>"
                        + "<to><member>zone-b</member></to><source><member>any</member></source>"
                        + "<destination><member>any</member></destination>" + deny));
                assertTrue(other.delete(DG, PanoramaSimulator.PRE, "rule-d"));
            }
            case OWN_ACCOUNT_IN_THE_SAME_GROUP ->
                    assertTrue(panorama.administrator(ACCOUNT).set(DG, PanoramaSimulator.PRE, "rule-e", deny));
        }
    }

    @Test
    void anUnclearAnswerAboutPendingChangesIsNotedAndTheJobGoesOn() {
        panorama.answers(RuleChangeRequestKind.PAN_PENDING_CHANGES, "<result>perhaps</result>");

        assertEquals(JobStatus.DONE, run(job("job-1", Action.DISABLE, "rule-b")));

        assertTrue(window().contains("the manager says pending changes: unknown"), window());
        assertEquals(0, count(RuleChangeRequestKind.PAN_CHANGE_SUMMARY));
    }

    @Test
    void aRuleWhoseUncommittedContentIsNotTheApprovedOneIsSkipped() {
        ApprovedJob job = job("job-1", Action.DISABLE, "rule-b", "rule-c");
        panorama.administrator("other-admin").set(DG, PanoramaSimulator.PRE, "rule-b", "<action>deny</action>");

        assertEquals(JobStatus.DONE, run(job));

        statuses(job, RuleStatus.SKIPPED, RuleStatus.PROVEN);
        assertEquals("CHANGED_SINCE_APPROVAL", records.note("job-1", 1, uid(job, 0)));
        assertEquals("allow", running().get(1).text("action"), "their change is not committed");
    }

    @Test
    void aDifferenceInRunningThatNeitherEarlierViewExplainsIsNeverProven() {
        PanoramaSimulator.Administrator[] other = new PanoramaSimulator.Administrator[1];
        List<Runnable> unexplained = List.of(
                () -> other[0].set(DG, PanoramaSimulator.PRE, "rule-e", "<action>drop</action>"),
                () -> other[0].move(DG, PanoramaSimulator.PRE, "rule-e", "before", "rule-b"),
                () -> other[0].delete(DG, PanoramaSimulator.PRE, "rule-d"),
                () -> other[0].add(DG, PanoramaSimulator.PRE, "rule-new", "<from><member>zone-a</member></from>"
                        + "<to><member>zone-b</member></to><source><member>any</member></source>"
                        + "<destination><member>any</member></destination><action>deny</action>"));
        for (Runnable change : unexplained) {
            restartSimulator(new PanBehaviour(PanBehaviour.LockStops.NOTHING, BEHAVIOUR.commitCarries(),
                    BEHAVIOUR.recreatedUuid(), BEHAVIOUR.changeSummary(), BEHAVIOUR.candidateMarks(), 1024));
            other[0] = panorama.administrator("other-admin");
            // Work that is pending before the job, so both earlier views are not the same.
            other[0].set(DG, PanoramaSimulator.PRE, "rule-e", "<action>deny</action>");
            ApprovedJob job = job("job-1", Action.DISABLE, "rule-b");
            // Somebody changes and commits after our commit was taken in.
            panorama.afterRequest(firstWriteNumber() + 4, () -> {
                change.run();
                other[0].commit();
            });

            assertEquals(JobStatus.UNCLEAR, run(job));

            assertEquals("RUNNING_DIFFERS", records.reasons.get(records.reasons.size() - 1));
            statuses(job, RuleStatus.PROVEN);
        }
    }

    @Test
    void takeBackBesideUncommittedWorkOfOthersKeepsItAndLeavesTheCandidateAsBefore() {
        for (Action action : List.of(Action.DISABLE, Action.DELETE)) {
            restartSimulator(BEHAVIOUR);
            leaveUncommitted(Work.OTHERS_IN_THE_SAME_GROUP);
            List<PanoramaSimulator.Rule> before = candidate();
            ApprovedJob job = job("job-1", action, "rule-b", "rule-c");
            panorama.fault(RuleChangeRequestKind.PAN_COMMIT, 1, SimFault.jobFails());
            assertEquals(JobStatus.WAITING_FOR_PERSON, run(job), action.name());

            records.decide("job-1", Decision.TAKE_BACK);
            assertEquals(JobStatus.STOPPED, run(job), action.name());

            statuses(job, RuleStatus.TAKEN_BACK, RuleStatus.TAKEN_BACK);
            assertEquals(names(before), names(candidate()), action.name());
            assertEquals("deny", candidate().get(0).text("action"), "their change is kept");
            assertEquals(NAMES, names(running()), "nothing was committed");
            assertEquals(4, panorama.pendingChanges("other-admin"), action.name());
        }
    }

    private static List<String> names(List<PanoramaSimulator.Rule> rules) {
        return rules.stream().map(PanoramaSimulator.Rule::name).toList();
    }

    // ---- our own lock: how it is recognised, and that it is not left behind ----------------------------------------

    private static final String LOCK_TEXT = "Overwatch rule change job job-1";

    private static String groupPath(String group) {
        return "/config/devices/entry[@name='localhost.localdomain']/device-group/entry[@name='" + group + "']";
    }

    private static String listedLock(String holder, String place, String comment) {
        return "<entry name=\"" + holder + "\">" + (place == null ? "" : "<vsys>" + place + "</vsys>")
                + "<comment>" + comment + "</comment></entry>";
    }

    /** A fresh manager that answers the configuration lock list, from the accepted add on, with exactly this. */
    private void listsAfterTheAdd(String inside) {
        int lock = requestNumberOf(RuleChangeRequestKind.PAN_LOCK_ADD);
        panorama.afterRequest(lock, () -> panorama.answers(RuleChangeRequestKind.PAN_CONFIG_LOCKS,
                "<result><config-locks>" + inside + "</config-locks></result>"));
    }

    private String lastReason() {
        return records.reasons.get(records.reasons.size() - 1);
    }

    static Stream<Arguments> ourPlaces() {
        return Stream.of(Arguments.of("the group", DG, null),
                Arguments.of("no place", null, "our lock is listed without a place"),
                Arguments.of("a path", groupPath(DG), "our lock is listed with its place in another form"));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("ourPlaces")
    void ourLockIsOursByHolderAndTextAndItsPlaceIsSaidWhenNotTheName(String what, String place, String said) {
        listsAfterTheAdd(listedLock(ACCOUNT, place, LOCK_TEXT));
        ApprovedJob job = job("job-1", Action.DISABLE, "rule-b");

        assertEquals(JobStatus.DONE, run(job), () -> records.reasons.toString());

        statuses(job, RuleStatus.PROVEN);
        assertEquals(1, count(RuleChangeRequestKind.PAN_LOCK_REMOVE));
        assertEquals(Optional.empty(), panorama.configLockHolder(DG));
        if (said == null) {
            assertFalse(window().contains("taken as ours"), window());
        } else {
            assertTrue(window().contains(said), window());
        }
    }

    @Test
    void aLockOfAnotherHolderWithOurTextIsNotOursAndOursIsRemoved() {
        listsAfterTheAdd(listedLock("other-admin", DG, LOCK_TEXT));
        ApprovedJob job = job("job-1", Action.DISABLE, "rule-b");

        assertEquals(JobStatus.STOPPED, run(job));

        assertEquals("LOCK_NOT_LISTED_REMOVED", lastReason());
        assertOnlyOurLockWasSent();
        assertEquals(Optional.empty(), panorama.configLockHolder(DG));
        assertTrue(window().contains("1 listed, 0 of our account; first entry: place given, this device group, "
                + "comment given, the job's text, elements: vsys, comment"), window());
        assertFalse(window().contains("other-admin"), window());
    }

    @Test
    void aLockOfOurAccountWithAnotherTextIsNotOurs() {
        listsAfterTheAdd(listedLock(ACCOUNT, null, "work by hand"));

        assertEquals(JobStatus.STOPPED, run(job("job-1", Action.DISABLE, "rule-b")));

        assertEquals("LOCK_NOT_LISTED_REMOVED", lastReason());
        assertTrue(window().contains("1 listed, 1 of our account; first entry of our account: no place given, "
                + "comment given, another text, elements: comment"), window());
        assertFalse(window().contains("work by hand"), window());
    }

    @Test
    void anEmptyListAfterAnAcceptedAddRemovesTheLockAndStops() {
        listsAfterTheAdd("");
        ApprovedJob job = job("job-1", Action.DISABLE, "rule-b");

        assertEquals(JobStatus.STOPPED, run(job));

        assertEquals("LOCK_NOT_LISTED_REMOVED", lastReason());
        assertEquals(BatchStatus.STOPPED, records.batch("job-1", 1));
        statuses(job, RuleStatus.PLANNED);
        assertOnlyOurLockWasSent();
        assertEquals(Optional.empty(), panorama.configLockHolder(DG));
        assertTrue(window().contains("0 listed, 0 of our account"), window());
        assertTrue(window().contains("our lock is removed and no rule of this batch was changed"), window());
    }

    @Test
    void aRefusedRemovalStaysUnclearAndSaysThatALockMayStand() {
        listsAfterTheAdd("");
        panorama.fault(RuleChangeRequestKind.PAN_LOCK_REMOVE, 1, SimFault.errorCode("14", "refused"));

        assertEquals(JobStatus.UNCLEAR, run(job("job-1", Action.DISABLE, "rule-b")));

        assertEquals("UNLOCK_UNCLEAR", lastReason());
        assertEquals(1, count(RuleChangeRequestKind.PAN_LOCK_REMOVE), "sent once");
        assertEquals(Optional.of(ACCOUNT), panorama.configLockHolder(DG));
        assertTrue(window().contains("a lock may stand"), window());
    }

    @Test
    void aLockOfThisJobThatIsStillListedElsewhereAfterTheRemovalIsUnclear() {
        for (String place : List.of("shared", groupPath("DG-SIERRA"))) {
            listsAfterTheAdd(listedLock(ACCOUNT, place, LOCK_TEXT));

            assertEquals(JobStatus.UNCLEAR, run(job("job-1", Action.DISABLE, "rule-b")), place);

            assertEquals("UNLOCK_UNCLEAR", lastReason(), place);
            assertOnlyOurLockWasSent();
        }
    }

    @Test
    void anUnreadableListAfterTheAddStillRemovesTheLock() {
        listsAfterTheAdd("DG-SIERRA-SECRET");

        assertEquals(JobStatus.STOPPED, run(job("job-1", Action.DISABLE, "rule-b")));

        assertEquals("NO_CLEAR_ANSWER_TO_A_READ", lastReason());
        assertOnlyOurLockWasSent();
        assertEquals(Optional.empty(), panorama.configLockHolder(DG));
        assertFalse(window().contains("SECRET"), window());
    }

    @Test
    void aSwitchTurnedOffAfterTheAddSendsNoRemovalAndWaits() {
        int lock = requestNumberOf(RuleChangeRequestKind.PAN_LOCK_ADD);
        panorama.afterRequest(lock, () -> vendorOn = false);

        assertEquals(JobStatus.WAITING_FOR_PERSON, run(job("job-1", Action.DISABLE, "rule-b")));

        assertEquals("VENDOR_SWITCH_OFF", lastReason());
        assertEquals(lock, panorama.requests().size(), "nothing after the request under way");
        assertEquals(Optional.of(ACCOUNT), panorama.configLockHolder(DG));
        assertTrue(window().contains("a lock may stand"), window());
    }

    // ---- what the window says of an unreadable answer -------------------------------------------------------------

    @Test
    void aLockListOfAnUnknownShapeStopsTheRunAndSaysItsShape() {
        panorama.answers(RuleChangeRequestKind.PAN_COMMIT_LOCKS,
                "<result><commit-locks>DG-SIERRA-SECRET</commit-locks></result>");

        List<String> logged = new ArrayList<>();
        java.util.logging.Logger log = java.util.logging.Logger.getLogger(PanRunDriver.class.getName());
        java.util.logging.Handler handler = handler(logged);
        log.addHandler(handler);
        try {
            run(job("job-1", Action.DISABLE, "rule-b"));
        } finally {
            log.removeHandler(handler);
        }

        assertEquals("NO_CLEAR_ANSWER_TO_A_READ", records.reasons.get(records.reasons.size() - 1));
        assertTrue(window().contains("UNREADABLE_ANSWER, shape: elements: commit-locks"), window());
        assertFalse(window().contains("SECRET"), window());
        assertTrue(String.join("\n", logged).contains("elements: commit-locks"), logged.toString());
        assertFalse(String.join("\n", logged).contains("SECRET"), logged.toString());
        assertEquals(List.of(), changingRequests());
    }

    private String window() {
        return String.join("\n", live.stream().map(Object::toString).toList());
    }

    private static java.util.logging.Handler handler(List<String> into) {
        return new java.util.logging.Handler() {
            @Override
            public void publish(java.util.logging.LogRecord record) {
                into.add(record.getMessage());
            }

            @Override
            public void flush() {
            }

            @Override
            public void close() {
            }
        };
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
    void aRuleWhoseLogSettingScheduleOrTargetChangedAfterTheApprovalIsSkipped() {
        ApprovedJob job = job("job-1", Action.DISABLE, "rule-b", "rule-c", "rule-d", "rule-e");
        PanoramaSimulator.Administrator other = panorama.administrator("other-admin");
        other.set(DG, PanoramaSimulator.PRE, "rule-b", "<log-setting>forward-tango</log-setting>");
        other.set(DG, PanoramaSimulator.PRE, "rule-c", "<schedule>night-tango</schedule>");
        other.set(DG, PanoramaSimulator.PRE, "rule-d",
                "<target><devices><entry name=\"device-tango\"/></devices></target>");
        other.commit();

        assertEquals(JobStatus.DONE, run(job));

        statuses(job, RuleStatus.SKIPPED, RuleStatus.SKIPPED, RuleStatus.SKIPPED, RuleStatus.PROVEN);
        for (int index = 0; index < 3; index++) {
            assertEquals("CHANGED_SINCE_APPROVAL", records.note("job-1", 1, uid(job, index)), "rule " + index);
        }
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

    @Test
    void aRuleEnabledAgainByOurOwnJobIsNotDeletedByTheFollowUpOfItsDisable() {
        ApprovedJob disable = job("job-1", Action.DISABLE, "rule-b");
        assertEquals(JobStatus.DONE, run(disable));
        String provenDisabled = records.proven.get(uid(disable, 0));
        assertEquals(JobStatus.DONE, run(jobFrom("job-2", Action.ENABLE, "job-1", "rule-b")));
        ApprovedJob delete = new ApprovedJob("job-3", Action.DELETE, RuleChangeVendor.PALO_ALTO, "manager-1",
                "credential-1", disable.settings(), Optional.of("job-1"), List.of(new ApprovedBatch(1, DG,
                        List.of(new ApprovedRule(uid(disable, 0), "rule-b", "pre", provenDisabled)))));

        assertEquals(JobStatus.DONE, run(delete));

        statuses(delete, RuleStatus.SKIPPED);
        assertEquals("CHANGED_SINCE_APPROVAL", records.note("job-3", 1, uid(delete, 0)));
        assertEquals(0, count(RuleChangeRequestKind.PAN_DELETE));
        assertEquals(NAMES, running().stream().map(PanoramaSimulator.Rule::name).toList());
    }

    @Test
    void aCreateAgainOfANameThatAnotherRuleNowHasIsSkipped() {
        Prepared create = prepared(Scenario.CREATE);
        PanoramaSimulator.Administrator other = panorama.administrator("other-admin");
        other.add(DG, PanoramaSimulator.PRE, "rule-b",
                "<from><member>zone-a</member></from><to><member>zone-b</member></to><source><member>any</member></source>"
                        + "<destination><member>any</member></destination><action>deny</action>");
        other.commit();
        String theirs = running().stream().filter(r -> r.name().equals("rule-b")).findFirst().orElseThrow().uuid();

        execute(create.engine());

        assertEquals(JobStatus.DONE, records.job("job-1"));
        statuses(create.job(), RuleStatus.SKIPPED, RuleStatus.PROVEN);
        assertEquals("NAME_IN_USE", records.note("job-1", 1, uid(create.job(), 0)));
        assertEquals(theirs, running().stream().filter(r -> r.name().equals("rule-b")).findFirst().orElseThrow().uuid());
    }

    // ---- a section that is not there ------------------------------------------------------------------------------

    @Test
    void aGroupWithOnlyAPreSectionIsChangedAndProven() {
        assertEquals(List.of(), panorama.candidate(DG, PanoramaSimulator.POST));
        ApprovedJob job = job("job-1", Action.DISABLE, "rule-b");

        assertEquals(JobStatus.DONE, run(job));

        statuses(job, RuleStatus.PROVEN);
    }

    @Test
    void aGroupWithOnlyAPostSectionIsChangedAndProven() {
        panorama.close();
        start(BEHAVIOUR, List.of());
        section = PanoramaSimulator.POST;
        NAMES.forEach(name -> panorama.rule(DG, section, name));
        ApprovedJob disable = job("job-1", Action.DISABLE, "rule-b", "rule-c");

        assertEquals(JobStatus.DONE, run(disable));
        statuses(disable, RuleStatus.PROVEN, RuleStatus.PROVEN);

        ApprovedJob delete = job("job-2", Action.DELETE, "rule-b", "rule-c");
        assertEquals(JobStatus.DONE, run(delete));
        statuses(delete, RuleStatus.PROVEN, RuleStatus.PROVEN);
        assertEquals(List.of("rule-a", "rule-d", "rule-e"),
                running().stream().map(PanoramaSimulator.Rule::name).toList());
    }

    @Test
    void theDeleteOfTheLastRulesOfASectionIsProvenAndTheyCanBeCreatedAgain() {
        ApprovedJob delete = job("job-1", Action.DELETE, NAMES.toArray(String[]::new));

        assertEquals(JobStatus.DONE, run(delete));

        assertEquals(List.of(), running());
        statuses(delete, RuleStatus.PROVEN, RuleStatus.PROVEN, RuleStatus.PROVEN, RuleStatus.PROVEN,
                RuleStatus.PROVEN);
        assertEquals(Optional.empty(), panorama.configLockHolder(DG));

        ApprovedJob create = new ApprovedJob("job-2", Action.CREATE, RuleChangeVendor.PALO_ALTO, "manager-1",
                "credential-1", delete.settings(), Optional.of("job-1"), delete.batches());
        assertEquals(JobStatus.DONE, run(create));

        assertEquals(NAMES, running().stream().map(PanoramaSimulator.Rule::name).toList());
        statuses(create, RuleStatus.PROVEN, RuleStatus.PROVEN, RuleStatus.PROVEN, RuleStatus.PROVEN,
                RuleStatus.PROVEN);
    }

    @Test
    void aFailedCommitOfTheDeleteOfAWholeSectionCanBeCommittedAgainOrTakenBack() {
        for (Decision decision : List.of(Decision.COMMIT_AGAIN, Decision.TAKE_BACK)) {
            restartSimulator(BEHAVIOUR);
            ApprovedJob delete = job("job-1", Action.DELETE, NAMES.toArray(String[]::new));
            panorama.fault(RuleChangeRequestKind.PAN_COMMIT, 1, SimFault.jobFails());
            assertEquals(JobStatus.WAITING_FOR_PERSON, run(delete), decision.name());

            records.decide("job-1", decision);
            boolean again = decision == Decision.COMMIT_AGAIN;
            assertEquals(again ? JobStatus.DONE : JobStatus.STOPPED, run(delete), decision.name());

            RuleStatus end = again ? RuleStatus.PROVEN : RuleStatus.TAKEN_BACK;
            statuses(delete, end, end, end, end, end);
            assertEquals(again ? List.of() : NAMES, candidate().stream().map(PanoramaSimulator.Rule::name).toList());
            assertEquals(Optional.empty(), panorama.configLockHolder(DG));
        }
    }

    @Test
    void aListedRuleOfASectionThatIsNotThereIsNeverWritten() {
        ApprovedJob pre = job("job-1", Action.DELETE, "rule-b");
        ApprovedRule listed = pre.batches().get(0).rules().get(0);
        ApprovedJob job = new ApprovedJob("job-1", Action.DELETE, pre.vendor(), "manager-1", "credential-1",
                pre.settings(), Optional.empty(), List.of(new ApprovedBatch(1, DG,
                        List.of(new ApprovedRule(listed.uid(), listed.name(), "post", listed.contentDigest())))));

        assertEquals(JobStatus.DONE, run(job));

        statuses(job, RuleStatus.SKIPPED);
        assertEquals("NOT_FOUND", records.note("job-1", 1, listed.uid()));
        assertOnlyOurLockWasSent();
    }

    @Test
    void aRunningSectionThatIsNotThereBeforeTheWritesCountsAsUncommittedAndDoesNotStop() {
        ApprovedJob job = job("job-1", Action.DELETE, "rule-b");
        panorama.fault(RuleChangeRequestKind.PAN_RULES_RUNNING, 1, SimFault.errorCode("7", "No such node"));

        assertEquals(JobStatus.DONE, run(job));

        statuses(job, RuleStatus.PROVEN);
        assertTrue(window().contains("0 rules changed, 5 added, 0 removed, 0 moved"), window());
    }

    @Test
    void aDisableEnableOrCreateThatTheRunningSectionDoesNotShowIsNeverProven() {
        for (Scenario scenario : List.of(Scenario.DISABLE, Scenario.ENABLE, Scenario.CREATE)) {
            Prepared prepared = prepared(scenario);
            // Two running reads before the writes; the third is the proof of the pre rulebase.
            panorama.fault(RuleChangeRequestKind.PAN_RULES_RUNNING,
                    (int) count(RuleChangeRequestKind.PAN_RULES_RUNNING) + 3,
                    SimFault.errorCode("7", "No such node"));

            execute(prepared.engine());

            assertEquals(List.of(), panorama.unfiredFaults(), scenario.name());
            assertEquals(JobStatus.UNCLEAR, records.job("job-1"), scenario.name());
            assertEquals("RUNNING_DIFFERS", records.reasons.get(records.reasons.size() - 1), scenario.name());
            statuses(prepared.job(), RuleStatus.UNCLEAR, RuleStatus.UNCLEAR);
        }
    }

    @Test
    void aDeviceGroupThatDoesNotHoldTheListedRulesGetsNoRuleWrite() {
        for (Action action : List.of(Action.DISABLE, Action.ENABLE, Action.DELETE)) {
            restartSimulator(BEHAVIOUR);
            panorama.deviceGroup("DG-OTHER");
            if (action == Action.ENABLE) {
                assertEquals(JobStatus.DONE, run(job("job-0", Action.DISABLE, "rule-b")));
            }
            int before = changingRequests().size();
            ApprovedJob right = action == Action.ENABLE ? jobFrom("job-1", action, "job-0", "rule-b")
                    : job("job-1", action, "rule-b");
            for (String group : List.of("DG-OTHER", "DG-NOBODY")) {
                ApprovedJob wrong = new ApprovedJob(group, action, right.vendor(), "manager-1", "credential-1",
                        right.settings(), right.sourceJobId(),
                        List.of(new ApprovedBatch(1, group, right.batches().get(0).rules())));
                JobStatus end = run(wrong);
                // A group the manager does not know is refused at the lock; one without the rules skips every rule.
                assertEquals(group.equals("DG-OTHER") ? JobStatus.DONE : JobStatus.STOPPED, end, action.name());
            }
            assertEquals(List.of(RuleChangeRequestKind.PAN_LOCK_ADD, RuleChangeRequestKind.PAN_LOCK_REMOVE,
                    RuleChangeRequestKind.PAN_LOCK_ADD),
                    changingRequests().stream().skip(before).map(SimulatedManager.Request::kind).toList(),
                    action.name());
        }
    }

    private void assertOnlyOurLockWasSent() {
        assertEquals(List.of(RuleChangeRequestKind.PAN_LOCK_ADD, RuleChangeRequestKind.PAN_LOCK_REMOVE),
                changingRequests().stream().map(SimulatedManager.Request::kind).toList());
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
    void aForeignLockThatStaysStopsBeforeAnyWriteAndLeavesNoLockOfOurs() {
        panorama.administrator("other-admin").commitLock(DG);
        assertEquals(JobStatus.STOPPED, run(job("job-1", Action.DISABLE, Duration.ofSeconds(1), "rule-b")));
        assertEquals("COMMIT_LOCK_STAYED", records.reasons.get(records.reasons.size() - 1));
        assertTrue(records.reasons.contains("WAITING_FOR_COMMIT_LOCK"), records.reasons.toString());
        panorama.administrator("other-admin").unlock(DG);

        panorama.administrator("other-admin").lock(DG);
        assertEquals(JobStatus.STOPPED, run(job("job-2", Action.DISABLE, Duration.ofSeconds(1), "rule-b")));
        assertEquals("CONFIG_LOCK_STAYED", records.reasons.get(records.reasons.size() - 1));
        assertEquals(Optional.of("other-admin"), panorama.configLockHolder(DG), "their lock is never removed");
        panorama.administrator("other-admin").unlock(DG);

        assertEquals(List.of(), changingRequests());
    }

    // ---- waiting and asking ---------------------------------------------------------------------------------------

    @Test
    void aForeignCommitLockThatGoesIsWaitedForAndItsHolderStandsOnlyInTheTarget() {
        panorama.administrator("other-admin").commitLock(DG);
        panorama.beforeRequest(RuleChangeRequestKind.PAN_COMMIT_LOCKS, 3,
                () -> panorama.administrator("other-admin").unlock(DG));

        assertEquals(JobStatus.DONE, run(job("job-1", Action.DISABLE, "rule-b")));

        assertTrue(records.reasons.contains("WAITING_FOR_COMMIT_LOCK"), records.reasons.toString());
        List<JobLiveRecorder.Event> warnings = live.stream()
                .filter(e -> e.kind() == JobLiveRecorder.Kind.WARNING && "other-admin".equals(e.target())).toList();
        assertEquals(1, warnings.size(), "each holder once: " + warnings);
        assertEquals(RuleChangeLiveLines.LOCK_HOLDER, warnings.get(0).operation());
        assertFalse(warnings.get(0).detail().contains("other-admin"));
    }

    @Test
    void aCommitOfAnotherAdministratorThatIsRunningIsWaitedBehind() {
        panorama.administrator("other-admin").commitRunningFor(6);

        assertEquals(JobStatus.DONE, run(job("job-1", Action.DISABLE, "rule-b")));

        assertTrue(records.reasons.contains("WAITING_FOR_ANOTHER_COMMIT"), records.reasons.toString());
        assertEquals(1, count(RuleChangeRequestKind.PAN_COMMIT), "our commit is sent once");
    }

    @Test
    void aCommitStillQueuedWhenTheWaitEndsIsUnclearAndSaysSo() {
        panorama.administrator("other-admin").commitRunningFor(100_000);
        ApprovedJob job = job("job-1", Action.DISABLE, Duration.ofSeconds(1), "rule-b");

        assertEquals(JobStatus.UNCLEAR, run(job));

        assertEquals("COMMIT_STILL_QUEUED", records.reasons.get(records.reasons.size() - 1));
        statuses(job, RuleStatus.UNCLEAR);
    }

    @Test
    void aRefusedPartialCommitAsksAndNothingIsCommittedInFullWithoutTheDecision() {
        for (Decision decision : List.of(Decision.COMMIT_ALL, Decision.TAKE_BACK)) {
            restartSimulator(BEHAVIOUR);
            panorama.administrator("other-admin").set(DG, PanoramaSimulator.PRE, "rule-e", "<action>deny</action>");
            ApprovedJob job = job("job-1", Action.DISABLE, "rule-b");
            panorama.fault(RuleChangeRequestKind.PAN_COMMIT, 1, SimFault.errorCode("13", "partial commit refused"));

            assertEquals(JobStatus.WAITING_FOR_PERSON, run(job), decision.name());

            assertEquals("FULL_COMMIT_NEEDED", records.reasons.get(records.reasons.size() - 1));
            assertEquals(Integer.valueOf(1), records.pendingRules.get("job-1/1"), "their one changed rule");
            assertEquals(0, count(RuleChangeRequestKind.PAN_COMMIT_ALL), "nothing in full before the decision");
            assertEquals(Optional.of(ACCOUNT), panorama.configLockHolder(DG));

            records.decide("job-1", decision);
            boolean all = decision == Decision.COMMIT_ALL;
            assertEquals(all ? JobStatus.DONE : JobStatus.STOPPED, run(job), decision.name());

            assertEquals(all ? 1 : 0, count(RuleChangeRequestKind.PAN_COMMIT_ALL));
            assertEquals(all ? 0 : 1, panorama.pendingChanges("other-admin"), "their change");
            statuses(job, all ? RuleStatus.PROVEN : RuleStatus.TAKEN_BACK);
            assertEquals(Optional.empty(), panorama.configLockHolder(DG));
        }
    }

    @Test
    void aRefusedCommitOfEverythingWaitsForThePersonAgain() {
        ApprovedJob job = job("job-1", Action.DISABLE, "rule-b");
        panorama.fault(RuleChangeRequestKind.PAN_COMMIT, 1, SimFault.errorCode("13", "partial commit refused"));
        panorama.fault(RuleChangeRequestKind.PAN_COMMIT_ALL, 1, SimFault.errorCode("13", "commit refused"));
        assertEquals(JobStatus.WAITING_FOR_PERSON, run(job));

        records.decide("job-1", Decision.COMMIT_ALL);
        assertEquals(JobStatus.WAITING_FOR_PERSON, run(job));

        assertEquals("FULL_COMMIT_REFUSED", records.reasons.get(records.reasons.size() - 1));
        statuses(job, RuleStatus.WRITTEN);
        assertEquals(Optional.of(ACCOUNT), panorama.configLockHolder(DG));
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

    /** Every kind of rule write a run sends, forward and as a take back. */
    static Stream<Arguments> ruleWrites() {
        return Stream.of(
                Arguments.of(Scenario.DISABLE, RuleChangeRequestKind.PAN_DISABLE),
                Arguments.of(Scenario.ENABLE, RuleChangeRequestKind.PAN_ENABLE),
                Arguments.of(Scenario.ENABLE, RuleChangeRequestKind.PAN_REMOVE_DESCRIPTION),
                Arguments.of(Scenario.DELETE, RuleChangeRequestKind.PAN_DELETE),
                Arguments.of(Scenario.CREATE, RuleChangeRequestKind.PAN_CREATE),
                Arguments.of(Scenario.CREATE, RuleChangeRequestKind.PAN_MOVE),
                Arguments.of(Scenario.TAKE_BACK_DISABLE, RuleChangeRequestKind.PAN_ENABLE),
                Arguments.of(Scenario.TAKE_BACK_DISABLE, RuleChangeRequestKind.PAN_REMOVE_DESCRIPTION),
                Arguments.of(Scenario.TAKE_BACK_ENABLE, RuleChangeRequestKind.PAN_DISABLE),
                Arguments.of(Scenario.TAKE_BACK_DELETE, RuleChangeRequestKind.PAN_CREATE),
                Arguments.of(Scenario.TAKE_BACK_DELETE, RuleChangeRequestKind.PAN_MOVE),
                Arguments.of(Scenario.TAKE_BACK_CREATE, RuleChangeRequestKind.PAN_DELETE));
    }

    @ParameterizedTest
    @MethodSource("ruleWrites")
    void anAnswerLostAfterAnyRuleWriteIsSettledByAReadAndNeverSentAgain(Scenario scenario,
            RuleChangeRequestKind kind) {
        Prepared prepared = prepared(scenario);
        int already = (int) count(kind);
        panorama.fault(kind, already + 1, SimFault.lostAfter());

        execute(prepared.engine());

        boolean takeBack = scenario.decision == Decision.TAKE_BACK;
        assertEquals(takeBack ? JobStatus.STOPPED : JobStatus.DONE, records.job("job-1"));
        RuleStatus end = takeBack ? RuleStatus.TAKEN_BACK : RuleStatus.PROVEN;
        statuses(prepared.job(), end, end);
        assertEquals(already + 2, count(kind), "one for each of the two rules");
        assertEquals(Optional.empty(), panorama.configLockHolder(DG));
    }

    @ParameterizedTest
    @MethodSource("ruleWrites")
    void anAnswerLostBeforeAnyRuleWriteStaysUnclearAndKeepsTheLock(Scenario scenario, RuleChangeRequestKind kind) {
        Prepared prepared = prepared(scenario);
        int already = (int) count(kind);
        long commits = count(RuleChangeRequestKind.PAN_COMMIT);
        panorama.fault(kind, already + 1, SimFault.lostBefore());

        execute(prepared.engine());

        assertEquals(JobStatus.UNCLEAR, records.job("job-1"));
        assertEquals(RuleStatus.UNCLEAR, records.rule("job-1", 1, uid(prepared.job(), 0)));
        assertEquals(already + 1, count(kind), "never sent again, and nothing for the next rule");
        assertEquals(commits, count(RuleChangeRequestKind.PAN_COMMIT));
        assertEquals(Optional.of(ACCOUNT), panorama.configLockHolder(DG));
        assertEquals(JobState.OUTCOME_UNKNOWN, leases.state);
    }

    /** A move whose answer was lost and that a read proves leaves nothing open: a later stop waits, it is not unclear. */
    @Test
    void aMoveProvenByAReadLeavesNothingUnsettled() {
        Prepared create = prepared(Scenario.CREATE);
        panorama.fault(RuleChangeRequestKind.PAN_MOVE, 1, SimFault.lostAfter());
        panorama.fault(RuleChangeRequestKind.PAN_COMMIT, (int) count(RuleChangeRequestKind.PAN_COMMIT) + 1,
                SimFault.jobFails());

        execute(create.engine());

        assertEquals("COMMIT_FAILED", records.reasons.get(records.reasons.size() - 1));
        assertEquals(JobStatus.WAITING_FOR_PERSON, records.job("job-1"));
        statuses(create.job(), RuleStatus.WRITTEN, RuleStatus.WRITTEN);
    }

    // ---- foreign work during the run ------------------------------------------------------------------------------

    @Test
    void aForeignChangeOrMoveDuringTheRunStopsBeforeTheCommit() {
        List<Runnable> foreign = List.of(
                () -> panorama.administrator("other-admin").set(DG, PanoramaSimulator.PRE, "rule-e",
                        "<action>deny</action>"),
                () -> panorama.administrator("other-admin").move(DG, PanoramaSimulator.PRE, "rule-e", "before",
                        "rule-a"),
                () -> panorama.administrator("other-admin").replaceWithAnotherUuid(DG, PanoramaSimulator.PRE,
                        "rule-b"));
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

    // ---- the program dies while the job waits for a person --------------------------------------------------------

    @Test
    void aProcessThatDiedAfterAFailedCommitIsSettledOnceAndTheDecisionRuns() {
        ApprovedJob job = job("job-1", Action.DISABLE, "rule-b", "rule-c");
        panorama.fault(RuleChangeRequestKind.PAN_COMMIT, 1, SimFault.jobFails());
        leases.diesBeforeTheEnd = true;
        assertThrows(InMemoryRunRecords.Killed.class, () -> run(job));

        settleLeftByTheDeadProcess(job);

        records.decide("job-1", Decision.COMMIT_AGAIN);
        assertEquals(JobStatus.DONE, run(job));
        assertEquals(JobState.COMPLETED, leases.state);
        statuses(job, RuleStatus.PROVEN, RuleStatus.PROVEN);
    }

    @Test
    void aProcessThatDiedDuringADecisionsRunIsSettledOnceAndTheNextDecisionRuns() {
        ApprovedJob job = job("job-1", Action.DISABLE, "rule-b", "rule-c");
        panorama.fault(RuleChangeRequestKind.PAN_COMMIT, 1, SimFault.jobFails());
        panorama.fault(RuleChangeRequestKind.PAN_COMMIT, 2, SimFault.jobFails());
        assertEquals(JobStatus.WAITING_FOR_PERSON, run(job));
        records.decide("job-1", Decision.COMMIT_AGAIN);
        leases.diesBeforeTheEnd = true;
        assertThrows(InMemoryRunRecords.Killed.class, () -> run(job));
        assertEquals(2, count(RuleChangeRequestKind.PAN_COMMIT));

        settleLeftByTheDeadProcess(job);

        records.decide("job-1", Decision.TAKE_BACK);
        assertEquals(JobStatus.STOPPED, run(job));
        statuses(job, RuleStatus.TAKEN_BACK, RuleStatus.TAKEN_BACK);
        assertEquals(Optional.empty(), panorama.configLockHolder(DG));
    }

    /** Two cycles over what the newest run left: ended once, and neither the job nor the manager is touched. */
    private void settleLeftByTheDeadProcess(ApprovedJob job) {
        assertEquals(JobState.EXECUTING, leases.state);
        assertEquals(JobStatus.WAITING_FOR_PERSON, records.job(job.jobId()));
        String engine = "engine-" + engineJobs;
        int sent = panorama.requests().size();
        List<ChangeLedger.Row> rows = records.rows(job.jobId());
        BatchStatus batch = records.batch(job.jobId(), 1);
        records.leftExecuting.add(new LeftExecuting(engine, 1, records.job(job.jobId()), false,
                records.reason(job.jobId()), records.takeBackRun(engine)));

        executor().settleLeftExecuting();
        executor().settleLeftExecuting();

        assertEquals("COMPLETED WAITING_FOR_PERSON:" + records.reason(job.jobId()), records.ended.get(engine));
        assertEquals(List.of(), records.leftExecuting());
        assertEquals(sent, panorama.requests().size(), "no request to the manager");
        assertEquals(JobStatus.WAITING_FOR_PERSON, records.job(job.jobId()));
        assertEquals(batch, records.batch(job.jobId(), 1));
        assertEquals(rows, records.rows(job.jobId()));
        statuses(job, RuleStatus.WRITTEN, RuleStatus.WRITTEN);
        assertEquals(Optional.of(ACCOUNT), panorama.configLockHolder(DG));
    }

    @Test
    void takeBackPutsTheWrittenRulesBackAndRemovesTheLock() {
        for (Scenario scenario : List.of(Scenario.TAKE_BACK_DISABLE, Scenario.TAKE_BACK_ENABLE,
                Scenario.TAKE_BACK_DELETE, Scenario.TAKE_BACK_CREATE)) {
            Prepared prepared = prepared(scenario);
            long commits = count(RuleChangeRequestKind.PAN_COMMIT);

            execute(prepared.engine());

            assertEquals(JobStatus.STOPPED, records.job("job-1"), scenario.name());
            statuses(prepared.job(), RuleStatus.TAKEN_BACK, RuleStatus.TAKEN_BACK);
            assertEquals(prepared.before().stream().map(PanoramaSimulator.Rule::name).toList(),
                    candidate().stream().map(PanoramaSimulator.Rule::name).toList(), scenario.name());
            for (PanoramaSimulator.Rule was : prepared.before()) {
                assertAsBefore(prepared.before(), was.name(), scenario.name());
            }
            assertEquals(commits, count(RuleChangeRequestKind.PAN_COMMIT), "a take back commits nothing");
            assertEquals(JobState.COMPLETED, leases.state, scenario.name());
            assertEquals("TAKEN_BACK", leases.reason, scenario.name());
            assertEquals(Optional.empty(), panorama.configLockHolder(DG));
        }
    }

    /** P8 is two requests: a rule that was set again but not moved is not taken back, and a second decision can move it. */
    @Test
    void aTakeBackInterruptedBetweenCreateAndMoveIsNotTakenForDoneAndCanBeRepeated() {
        Prepared prepared = prepared(Scenario.TAKE_BACK_DELETE);
        records.killAt(1, InMemoryRunRecords.Kill.AFTER_THE_COMPLETION);
        assertThrows(InMemoryRunRecords.Killed.class, () -> execute(prepared.engine()));

        execute(prepared.engine());

        assertEquals(JobStatus.WAITING_FOR_PERSON, records.job("job-1"));
        statuses(prepared.job(), RuleStatus.WRITTEN, RuleStatus.WRITTEN);

        records.decide("job-1", Decision.TAKE_BACK);
        execute(prepared.engine());

        assertEquals(JobStatus.STOPPED, records.job("job-1"));
        statuses(prepared.job(), RuleStatus.TAKEN_BACK, RuleStatus.TAKEN_BACK);
        assertEquals(NAMES, candidate().stream().map(PanoramaSimulator.Rule::name).toList());
        assertEquals(Optional.empty(), panorama.configLockHolder(DG));
    }

    @Test
    void aRefusedMoveWhileTakingBackLeavesTheRuleNotTakenBack() {
        Prepared prepared = prepared(Scenario.TAKE_BACK_DELETE);
        panorama.fault(RuleChangeRequestKind.PAN_MOVE, 1, SimFault.errorCode("12", "move refused"));

        execute(prepared.engine());

        assertEquals("MOVE_REFUSED", records.reasons.get(records.reasons.size() - 1));
        assertEquals(JobStatus.WAITING_FOR_PERSON, records.job("job-1"));
        statuses(prepared.job(), RuleStatus.WRITTEN, RuleStatus.WRITTEN);
        // A take back that stopped before its end is not completed, though the job waits for a person.
        assertEquals(JobState.FAILED, leases.state);
        assertEquals("STOPPED:MOVE_REFUSED", leases.reason);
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
        int commit = firstWriteNumber() + 4;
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

    // ---- the release of the lock an ended job left ---------------------------------------------------------------

    /** A job whose own removal never reached the manager: unclear, then settled, its lock still on the device group. */
    private ApprovedJob endedWithOurLock() {
        panorama.fault(RuleChangeRequestKind.PAN_LOCK_REMOVE, 1, SimFault.lostBefore());
        ApprovedJob job = job("job-1", Action.DISABLE, "rule-b");
        assertEquals(JobStatus.UNCLEAR, run(job));
        assertTrue(records.moveJob("job-1", JobStatus.UNCLEAR, JobStatus.STOPPED, "SETTLED"));
        assertEquals(Optional.of(ACCOUNT), panorama.configLockHolder(DG));
        live.clear();
        return job;
    }

    private void release(ApprovedJob job) {
        records.askRelease("engine-release-" + ++engineJobs, job);
        execute("engine-release-" + engineJobs);
        assertEquals(JobStatus.STOPPED, records.job("job-1"), "a release changes no job state");
    }

    private List<RuleChangeRequestKind> changedSince(int before) {
        return changingRequests().stream().skip(before).map(SimulatedManager.Request::kind).toList();
    }

    @Test
    void aReleaseRemovesOurListedLockOnceAndWritesItsOwnLedgerRow() {
        ApprovedJob job = endedWithOurLock();
        int changes = changingRequests().size();
        int rows = records.rows("job-1").size();

        release(job);

        assertEquals(List.of(RuleChangeRequestKind.PAN_LOCK_REMOVE), changedSince(changes), "no rule and no commit");
        assertEquals(Optional.empty(), panorama.configLockHolder(DG));
        ChangeLedger.Row own = records.rows("job-1").get(rows);
        assertEquals(Step.LOCK_REMOVE, own.key().step());
        assertEquals(Optional.of(ChangeLedger.Outcome.ACCEPTED), own.outcome());
        assertEquals(rows + 1, records.rows("job-1").size());
        assertEquals(JobState.COMPLETED, leases.state);
        assertTrue(window().contains("released: the manager accepted the removal"), window());

        // Nothing is left on record, so a second one sends nothing.
        release(job);
        assertEquals(changes + 1, changingRequests().size());
        assertTrue(window().contains("the ledger shows no lock of this job"), window());
    }

    @Test
    void aReleaseOfALockTheListDoesNotShowSendsTheRemovalOnceAllTheSame() {
        ApprovedJob job = endedWithOurLock();
        panorama.answers(RuleChangeRequestKind.PAN_CONFIG_LOCKS, "<result><config-locks></config-locks></result>");
        int changes = changingRequests().size();

        release(job);

        assertEquals(List.of(RuleChangeRequestKind.PAN_LOCK_REMOVE), changedSince(changes));
        assertEquals(Optional.empty(), panorama.configLockHolder(DG));
        assertTrue(window().contains("sent once for the device group without the lock being listed"), window());
        assertTrue(window().contains("it was not listed before the removal either"), window());
    }

    @Test
    void aReleaseOfALockThatIsGoneSaysItWasNotThereAndTouchesNoOtherLock() {
        ApprovedJob job = endedWithOurLock();
        panorama.administrator("other-admin").unlock(DG);
        panorama.administrator("other-admin").lock(DG);
        int changes = changingRequests().size();

        release(job);

        assertEquals(List.of(RuleChangeRequestKind.PAN_LOCK_REMOVE), changedSince(changes));
        assertEquals(Optional.of("other-admin"), panorama.configLockHolder(DG));
        assertTrue(window().contains("was not there"), window());
        assertEquals(JobState.FAILED, leases.state);
        assertFalse(window().contains("other-admin"), window());
    }

    @Test
    void aReleaseTheManagerRefusesSaysTheLockIsStillListed() {
        ApprovedJob job = endedWithOurLock();
        panorama.fault(RuleChangeRequestKind.PAN_LOCK_REMOVE, 2, SimFault.errorCode("14", "refused"));

        release(job);

        assertEquals(Optional.of(ACCOUNT), panorama.configLockHolder(DG));
        assertTrue(window().contains("still listed: the manager refused the removal, code 14"), window());
        assertEquals(JobState.FAILED, leases.state);
    }

    @Test
    void anAcceptedRemovalAfterWhichTheLockIsStillListedIsNotReleased() {
        ApprovedJob job = endedWithOurLock();
        panorama.answers(RuleChangeRequestKind.PAN_CONFIG_LOCKS,
                "<result><config-locks>" + listedLock(ACCOUNT, DG, LOCK_TEXT) + "</config-locks></result>");

        release(job);

        assertTrue(window().contains("still listed: the manager accepted the removal"), window());
        assertEquals(JobState.FAILED, leases.state);
    }

    @Test
    void aLockOfOurAccountWithAnotherTextIsNotRemoved() {
        ApprovedJob job = endedWithOurLock();
        panorama.administrator("other-admin").unlock(DG);
        panorama.administrator(ACCOUNT).lock(DG);
        int changes = changingRequests().size();

        release(job);

        assertEquals(changes, changingRequests().size(), "nothing was sent");
        assertEquals(Optional.of(ACCOUNT), panorama.configLockHolder(DG));
        assertTrue(window().contains("with another text"), window());
        assertEquals(JobState.FAILED, leases.state);
    }

    @Test
    void aReleaseSendsNothingBesideAnotherJobWithASwitchOffOrWhenClaimedAgain() {
        ApprovedJob job = endedWithOurLock();
        int changes = changingRequests().size();

        records.anotherAtWork = true;
        release(job);
        assertTrue(window().contains("another rule change job of this manager"), window());
        records.anotherAtWork = false;

        vendorOn = false;
        release(job);
        vendorOn = true;
        assertEquals(changes, changingRequests().size());
        assertEquals(JobState.FAILED, leases.state);

        // The decision is taken before anything is sent: the same engine job run again sends nothing.
        execute("engine-release-" + engineJobs);
        assertEquals(JobState.REJECTED, leases.state);
        assertEquals("NO_RELEASE_ASKED", leases.reason);
        assertEquals(changes, changingRequests().size());
        assertEquals(Optional.of(ACCOUNT), panorama.configLockHolder(DG));
    }

    // ---- after our lock, lost answers on the other requests -------------------------------------------------------

    @Test
    void aForeignLockThatAppearsAfterOursRemovesOursAgainAndChangesNoRule() {
        int lock = requestNumberOf(RuleChangeRequestKind.PAN_LOCK_ADD);
        panorama.afterRequest(lock, () -> panorama.administrator("other-admin").commitLock(DG));

        assertEquals(JobStatus.STOPPED, run(job("job-1", Action.DISABLE, Duration.ofSeconds(1), "rule-b")));

        assertEquals("COMMIT_LOCK_STAYED", records.reasons.get(records.reasons.size() - 1));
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
    void aCancellationBeforeTheFirstWriteRemovesOurLockOnce() {
        int lock = requestNumberOf(RuleChangeRequestKind.PAN_LOCK_ADD);
        // After the lock, then after the last rulebase read before the first write (one lock read fewer since 2026-12-29).
        for (int after : List.of(lock, lock + 6)) {
            restartSimulator(BEHAVIOUR);
            ApprovedJob job = job("job-1", Action.DISABLE, "rule-b", "rule-c");
            panorama.afterRequest(after, leases::cancel);

            assertEquals(JobStatus.CANCELLED, run(job), "cancelled at request " + after);

            assertEquals("CANCELLED", records.reasons.get(records.reasons.size() - 1));
            assertEquals(after + 1, panorama.requests().size(), "only the removal after the request under way");
            assertEquals(RuleChangeRequestKind.PAN_LOCK_REMOVE, panorama.kinds().get(after));
            assertEquals(Optional.empty(), panorama.configLockHolder(DG));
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
        ApprovedRule rule = job.batches().get(0).rules().get(0);
        assertEquals("COMPARE_WANTED_STATE", records.note("job-1", 1, rule.uid()));
        statuses(job, RuleStatus.PROVEN);
        assertEquals(changes, changingRequests().size(), "reads only");
        assertEquals(JobState.COMPLETED, leases.state);

        // Settled, then compared once more: the job stays stopped and nothing is sent.
        assertTrue(records.moveJob("job-1", JobStatus.UNCLEAR, JobStatus.STOPPED, "SETTLED"));
        records.decide("job-1", Decision.COMPARE);
        execute("engine-1");
        assertEquals(JobStatus.STOPPED, records.job("job-1"));
        assertEquals(changes, changingRequests().size(), "reads only");
        assertEquals(JobState.COMPLETED, leases.state);

        // The unclear job left its lock on the device group; a person removes it on the manager before the next job.
        assertEquals(Optional.of(ACCOUNT), panorama.configLockHolder(DG));
        panorama.administrator("other-admin").unlock(DG);

        // The follow-up is approved with what the comparison read. Its commit ends in time again.
        panorama.jobLength(1);
        ApprovedJob enable = new ApprovedJob("job-2", Action.ENABLE, RuleChangeVendor.PALO_ALTO, "manager-1",
                "credential-1", new Settings(Optional.empty(), false, TestTimeouts.scaled(Duration.ofSeconds(60)), 5),
                Optional.of("job-1"), List.of(new ApprovedBatch(1, DG,
                        List.of(new ApprovedRule(rule.uid(), rule.name(), rule.rulebase(),
                                records.proven.get(rule.uid()))))));
        assertEquals(JobStatus.DONE, run(enable));
        assertEquals(List.of(false, false, false, false, false), disabled());
        statuses(enable, RuleStatus.PROVEN);
    }

    // ---- crash at every ledger row --------------------------------------------------------------------------------

    /** A run that writes ledger rows: its action, the decision it follows, and every row it writes, in order. */
    private enum Scenario {
        DISABLE(Action.DISABLE, null, Step.LOCK_ADD, Step.RULE_DISABLE, Step.RULE_DISABLE, Step.COMMIT,
                Step.LOCK_REMOVE),
        ENABLE(Action.ENABLE, null, Step.LOCK_ADD, Step.RULE_ENABLE, Step.RULE_REMOVE_DESCRIPTION, Step.RULE_ENABLE,
                Step.RULE_REMOVE_DESCRIPTION, Step.COMMIT, Step.LOCK_REMOVE),
        DELETE(Action.DELETE, null, Step.LOCK_ADD, Step.RULE_DELETE, Step.RULE_DELETE, Step.COMMIT, Step.LOCK_REMOVE),
        CREATE(Action.CREATE, null, Step.LOCK_ADD, Step.RULE_CREATE, Step.RULE_MOVE, Step.RULE_CREATE, Step.RULE_MOVE,
                Step.COMMIT, Step.LOCK_REMOVE),
        TWO_BATCHES(Action.DISABLE, null, Step.LOCK_ADD, Step.RULE_DISABLE, Step.COMMIT, Step.LOCK_REMOVE,
                Step.LOCK_ADD, Step.RULE_DISABLE, Step.COMMIT, Step.LOCK_REMOVE),
        COMMIT_AGAIN(Action.DISABLE, Decision.COMMIT_AGAIN, Step.COMMIT, Step.LOCK_REMOVE),
        TAKE_BACK_DISABLE(Action.DISABLE, Decision.TAKE_BACK, Step.RULE_ENABLE, Step.RULE_REMOVE_DESCRIPTION,
                Step.RULE_ENABLE, Step.RULE_REMOVE_DESCRIPTION, Step.LOCK_REMOVE),
        TAKE_BACK_ENABLE(Action.ENABLE, Decision.TAKE_BACK, Step.RULE_DISABLE, Step.RULE_DISABLE, Step.LOCK_REMOVE),
        TAKE_BACK_DELETE(Action.DELETE, Decision.TAKE_BACK, Step.RULE_CREATE, Step.RULE_MOVE, Step.RULE_CREATE,
                Step.RULE_MOVE, Step.LOCK_REMOVE),
        TAKE_BACK_CREATE(Action.CREATE, Decision.TAKE_BACK, Step.RULE_DELETE, Step.RULE_DELETE, Step.LOCK_REMOVE);

        private final Action action;
        private final Decision decision;
        private final List<Step> rows;

        Scenario(Action action, Decision decision, Step... rows) {
            this.action = action;
            this.decision = decision;
            this.rows = List.of(rows);
        }
    }

    /**
     * @param engine the engine job whose next execution is the run of the scenario
     * @param before the candidate rulebase before the job changed anything
     */
    private record Prepared(ApprovedJob job, String engine, List<PanoramaSimulator.Rule> before) {
    }

    /** A fresh manager and records, brought up to the run of the scenario. */
    private Prepared prepared(Scenario scenario) {
        restartSimulator(BEHAVIOUR);
        ApprovedJob job = switch (scenario.action) {
            case DISABLE -> job("job-1", Action.DISABLE, "rule-b", "rule-c");
            case DELETE -> job("job-1", Action.DELETE, "rule-b", "rule-c");
            case ENABLE -> {
                assertEquals(JobStatus.DONE, run(job("job-0", Action.DISABLE, "rule-b", "rule-c")));
                yield jobFrom("job-1", Action.ENABLE, "job-0", "rule-b", "rule-c");
            }
            case CREATE -> {
                ApprovedJob delete = job("job-0", Action.DELETE, "rule-b", "rule-c");
                assertEquals(JobStatus.DONE, run(delete));
                yield new ApprovedJob("job-1", Action.CREATE, RuleChangeVendor.PALO_ALTO, "manager-1", "credential-1",
                        delete.settings(), Optional.of("job-0"), delete.batches());
            }
            case WRITE, TAKE_BACK -> throw new IllegalStateException("Panorama writes no new rules");
        };
        if (scenario == Scenario.TWO_BATCHES) {
            List<ApprovedRule> rules = job.batches().get(0).rules();
            job = new ApprovedJob("job-1", job.action(), job.vendor(), "manager-1", "credential-1", job.settings(),
                    Optional.empty(), List.of(new ApprovedBatch(1, DG, rules.subList(0, 1)),
                            new ApprovedBatch(2, DG, rules.subList(1, 2))));
        }
        List<PanoramaSimulator.Rule> before = candidate();
        String engine = "engine-" + ++engineJobs;
        records.approve(engine, job);
        if (scenario.decision != null) {
            panorama.fault(RuleChangeRequestKind.PAN_COMMIT, (int) count(RuleChangeRequestKind.PAN_COMMIT) + 1,
                    SimFault.jobFails());
            execute(engine);
            assertEquals(JobStatus.WAITING_FOR_PERSON, records.job("job-1"));
            records.decide("job-1", scenario.decision);
        }
        return new Prepared(job, engine, before);
    }

    /** Row 0 is the run without a crash: it shows that the rows listed for the scenario are all there are. */
    static Stream<Arguments> ledgerRows() {
        return Stream.of(Scenario.values()).flatMap(scenario -> Stream.concat(
                Stream.of(Arguments.of(scenario, 0, null)),
                IntStream.rangeClosed(1, scenario.rows.size()).boxed().flatMap(row -> Stream
                        .of(InMemoryRunRecords.Kill.values()).map(kill -> Arguments.of(scenario, row, kill)))));
    }

    @ParameterizedTest(name = "{0} row {1} {2}")
    @MethodSource("ledgerRows")
    void aCrashAtAnyLedgerRowSendsNothingAgainAndClaimsNothingUnproven(Scenario scenario, int row,
            InMemoryRunRecords.Kill kill) {
        Prepared prepared = prepared(scenario);
        int written = records.rows("job-1").size();
        int before = changingRequests().size();
        if (row == 0) {
            execute(prepared.engine());
            assertEquals(scenario.rows, records.rows("job-1").stream().skip(written).map(r -> r.key().step()).toList());
            return;
        }
        records.killAt(row, kill);
        assertThrows(InMemoryRunRecords.Killed.class, () -> execute(prepared.engine()));
        int sent = changingRequests().size();
        assertEquals(before + row - (kill == InMemoryRunRecords.Kill.AFTER_THE_ROW_BEFORE_THE_REQUEST ? 1 : 0), sent);

        execute(prepared.engine());

        assertEquals(sent, changingRequests().size(), "the restart sends nothing that changes");
        JobStatus status = records.job("job-1");
        assertTrue(status == JobStatus.WAITING_FOR_PERSON || status == JobStatus.UNCLEAR, status.name());
        if (status == JobStatus.UNCLEAR) {
            assertEquals(JobState.OUTCOME_UNKNOWN, leases.state);
        }
        for (ApprovedBatch batch : prepared.job().batches()) {
            for (ApprovedRule rule : batch.rules()) {
                RuleStatus state = records.rule("job-1", batch.number(), rule.uid());
                if (status == JobStatus.WAITING_FOR_PERSON) {
                    assertTrue(state != RuleStatus.UNCLEAR, rule.name());
                }
                if (state == RuleStatus.PROVEN) {
                    Optional<PanoramaSimulator.Rule> now = running().stream()
                            .filter(r -> r.name().equals(rule.name())).findFirst();
                    assertTrue(switch (scenario.action) {
                        case DISABLE -> now.map(PanoramaSimulator.Rule::disabled).orElse(false);
                        case ENABLE -> now.map(r -> !r.disabled()).orElse(false);
                        case DELETE -> now.isEmpty();
                        case CREATE -> now.isPresent();
                        case WRITE, TAKE_BACK -> false;
                    }, rule.name() + " proven without proof");
                }
                if (state == RuleStatus.TAKEN_BACK) {
                    assertAsBefore(prepared.before(), rule.name(), "taken back");
                }
            }
        }
    }

    /** The rule in the candidate: there or not as before, with the same state and text, and between the same rules. */
    private void assertAsBefore(List<PanoramaSimulator.Rule> before, String name, String at) {
        Optional<PanoramaSimulator.Rule> was = before.stream().filter(r -> r.name().equals(name)).findFirst();
        Optional<PanoramaSimulator.Rule> now = candidate().stream().filter(r -> r.name().equals(name)).findFirst();
        assertEquals(was.isPresent(), now.isPresent(), at + ": " + name);
        if (was.isEmpty()) {
            return;
        }
        assertEquals(was.get().disabled(), now.get().disabled(), at + ": " + name);
        assertTrue(Objects.equals(was.get().text("description"), now.get().text("description")), at + ": " + name);
        List<String> order = candidate().stream().map(PanoramaSimulator.Rule::name).toList();
        if (name.equals("rule-b") || name.equals("rule-c")) {
            assertTrue(order.indexOf("rule-a") < order.indexOf(name) && order.indexOf(name) < order.indexOf("rule-d"),
                    at + ": " + name + " is not at its place in " + order);
        }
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

    /**
     * Speed note 2026-12-29 (RULE_CHANGE_JOBS_SPEED_2026_12_29.md): a disable of 50 rules in one batch sends exactly these
     * requests. Before that note step 2 read the configuration locks twice, once for our lock and once for a foreign one
     * (4 in all, 70 requests); one read answers both (3 in all, 69 requests). One write per rule, the whole rulebases read
     * before and after, the commit job followed: as before.
     */
    @Test
    void aDisableOfFiftyRulesReadsTheConfigurationLocksOnceAfterTheLock() {
        List<String> names = IntStream.range(0, 50).mapToObj(i -> "speed-" + i).toList();
        panorama.close();
        start(BEHAVIOUR, names);
        ApprovedJob job = job("job-1", Action.DISABLE, names.toArray(String[]::new));

        assertEquals(JobStatus.DONE, run(job));

        Map<RuleChangeRequestKind, Long> sent = panorama.kinds().stream()
                .filter(kind -> kind != RuleChangeRequestKind.PAN_JOB)
                .collect(Collectors.groupingBy(kind -> kind, Collectors.counting()));
        assertEquals(Map.ofEntries(Map.entry(RuleChangeRequestKind.PAN_KEYGEN, 1L),
                Map.entry(RuleChangeRequestKind.PAN_PENDING_CHANGES, 1L),
                Map.entry(RuleChangeRequestKind.PAN_CONFIG_LOCKS, 3L),
                Map.entry(RuleChangeRequestKind.PAN_COMMIT_LOCKS, 3L),
                Map.entry(RuleChangeRequestKind.PAN_LOCK_ADD, 1L),
                Map.entry(RuleChangeRequestKind.PAN_RULES_CANDIDATE, 4L),
                Map.entry(RuleChangeRequestKind.PAN_RULES_RUNNING, 4L),
                Map.entry(RuleChangeRequestKind.PAN_DISABLE, 50L),
                Map.entry(RuleChangeRequestKind.PAN_COMMIT, 1L),
                Map.entry(RuleChangeRequestKind.PAN_LOCK_REMOVE, 1L)), sent);
        assertEquals(69L, sent.values().stream().mapToLong(Long::longValue).sum(),
                "70 before the speed note; the change summary is not asked since pending work stops nothing; the commit "
                        + "locks are asked once more right before the commit");
        statuses(job, java.util.Collections.nCopies(50, RuleStatus.PROVEN).toArray(RuleStatus[]::new));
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
            rules.add(new ApprovedRule(rule.uuid(), name, section,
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

    /**
     * The number of the first rule write of a run that starts now: after sign-in (1), the checks (3), the lock and its
     * two lock reads (3) and the four rulebase reads (4).
     */
    private int firstWriteNumber() {
        return panorama.requests().size() + 12;
    }

    private List<PanoramaSimulator.Rule> running() {
        return panorama.running(DG, section);
    }

    private List<PanoramaSimulator.Rule> candidate() {
        return panorama.candidate(DG, section);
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
