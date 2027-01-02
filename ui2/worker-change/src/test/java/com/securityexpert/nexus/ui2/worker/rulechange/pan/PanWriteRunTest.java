package com.securityexpert.nexus.ui2.worker.rulechange.pan;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.capability.GateRegistryPort;
import com.securityexpert.nexus.ui2.capability.GateRow;
import com.securityexpert.nexus.ui2.capability.SignOffState;
import com.securityexpert.nexus.ui2.jobs.JobState;
import com.securityexpert.nexus.ui2.jobs.lease.ClaimedJob;
import com.securityexpert.nexus.ui2.persistence.https.HttpsCertificateTrustRepository.Acceptance;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeLiveLines;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeLock;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeRequestLine;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeRequestLines;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeVendor;
import com.securityexpert.nexus.ui2.policy.PanRehearsalFacts;
import com.securityexpert.nexus.ui2.policy.RuleChangeDigest;
import com.securityexpert.nexus.ui2.testsupport.TestTimeouts;
import com.securityexpert.nexus.ui2.testsupport.rulechange.PanBehaviour;
import com.securityexpert.nexus.ui2.testsupport.rulechange.PanoramaSimulator;
import com.securityexpert.nexus.ui2.testsupport.rulechange.RuleChangeRequestKind;
import com.securityexpert.nexus.ui2.testsupport.rulechange.SimFault;
import com.securityexpert.nexus.ui2.worker.rulechange.EngineLeases;
import com.securityexpert.nexus.ui2.worker.rulechange.InMemoryRunRecords;
import com.securityexpert.nexus.ui2.worker.rulechange.RuleChangeRequestGate;
import com.securityexpert.nexus.ui2.worker.rulechange.run.ApprovedJobs;
import com.securityexpert.nexus.ui2.worker.rulechange.run.ApprovedJobs.Action;
import com.securityexpert.nexus.ui2.worker.rulechange.run.ApprovedJobs.ApprovedBatch;
import com.securityexpert.nexus.ui2.worker.rulechange.run.ApprovedJobs.ApprovedJob;
import com.securityexpert.nexus.ui2.worker.rulechange.run.ApprovedJobs.Settings;
import com.securityexpert.nexus.ui2.worker.rulechange.run.ApprovedJobs.WriteItem;
import com.securityexpert.nexus.ui2.worker.rulechange.run.ApprovedJobs.WriteOrder;
import com.securityexpert.nexus.ui2.worker.rulechange.run.RuleChangeRun;
import com.securityexpert.nexus.ui2.worker.rulechange.run.RunFrame;
import com.securityexpert.nexus.ui2.worker.rulechange.run.RunStates.JobStatus;
import com.securityexpert.nexus.ui2.worker.rulechange.run.RunStates.RuleStatus;
import com.securityexpert.nexus.ui2.worker.transcript.JobLiveRecorder;

/**
 * The rehearsal of a Palo Alto write job against the Panorama simulator
 * (docs/design/RULE_WRITING_PALO_ALTO_REQUESTS_2026_12_27.md section 5), the real run
 * with its switch on and off, and the take back of a committed one.
 */
class PanWriteRunTest {

    private static final String ACCOUNT = "svc-change";
    private static final String PASSWORD = "p-" + "w-1";
    private static final String PARENT = "DG-ROMEO";
    private static final String DG = "DG-TANGO";
    private static final String CHILD = "DG-SIERRA";
    private static final String OLD = "rule-wide";
    private static final String OLD_TEXT = "old text";
    private static final String LABEL = "old text TO-NARROW";
    private static final String NUMBER = "OCO123456";
    private static final PanBehaviour BEHAVIOUR = new PanBehaviour(PanBehaviour.LockStops.OTHER_ACCOUNTS_EDITS,
            PanBehaviour.CommitCarries.OWN_CHANGES_ONLY, PanBehaviour.RecreatedUuid.NEW,
            PanBehaviour.ChangeSummary.DEVICE_GROUPS_AND_ADMINISTRATORS, PanBehaviour.CandidateMarks.CHANGE_ATTRIBUTES,
            1024);

    private PanoramaSimulator panorama;
    private InMemoryRunRecords records;
    private EngineLeases leases;
    private final List<JobLiveRecorder.Event> live = new ArrayList<>();
    private String anchorUid;
    private String pinned;
    private int engineJobs;

    @BeforeEach
    void start() {
        estate("<member>SVC-LOW</member><member>SVC-DNS</member>");
    }

    /** The synthetic estate; the narrowed rule holds these service members. */
    private void estate(String services) {
        estate(services, "GRP-SOURCES", "");
    }

    private void estate(String services, String source, String extra) {
        panorama = new PanoramaSimulator(BEHAVIOUR);
        panorama.account(ACCOUNT, PASSWORD, true);
        panorama.account("other-admin", PASSWORD, true);
        panorama.deviceGroup(PARENT);
        panorama.deviceGroup(DG, PARENT);
        panorama.deviceGroup(CHILD, DG);
        panorama.object(PanoramaSimulator.SHARED, "address", "OBJ-SERVER-01", "<ip-netmask>198.51.100.10/32</ip-netmask>");
        panorama.object(PanoramaSimulator.SHARED, "service", "SVC-LOW",
                "<protocol><tcp><port>1-1023</port></tcp></protocol>");
        panorama.object(PARENT, "service", "SVC-DNS", "<protocol><udp><port>53</port></udp></protocol>");
        panorama.object(PanoramaSimulator.SHARED, "address", "NET-EXCLUDED", "<ip-netmask>203.0.113.0/24</ip-netmask>");
        panorama.object(DG, "address", "NET-WIDE", "<ip-netmask>192.0.2.0/24</ip-netmask>");
        panorama.object(DG, "address-group", "GRP-SOURCES", "<static><member>NET-WIDE</member></static>");
        panorama.rule(DG, PanoramaSimulator.PRE, "rule-above");
        anchorUid = panorama.rule(DG, PanoramaSimulator.PRE, OLD, "<to><member>zone-b</member></to>"
                + "<from><member>zone-a</member></from><source><member>" + source + "</member></source>" + extra
                + "<destination><member>OBJ-SERVER-01</member></destination><application><member>any</member></application>"
                + "<service>" + services + "</service><action>allow</action>"
                + "<description>" + OLD_TEXT + "</description>");
        panorama.rule(DG, PanoramaSimulator.PRE, "rule-below");
        records = new InMemoryRunRecords();
        leases = new EngineLeases();
        pinned = panorama.certificate().fingerprintSha256();
        live.clear();
    }

    @AfterEach
    void noRequestOutsideTheList() {
        panorama.close();
    }

    // ---- the rehearsal --------------------------------------------------------------------------------------------

    @Test
    void aRehearsalWritesReadsBackTakesEverythingBackAndReleasesItsLockWithoutACommit() {
        List<PanoramaSimulator.Rule> before = panorama.candidate(DG, PanoramaSimulator.PRE);
        Order order = order();
        ApprovedJob job = job("job-1", true, order);

        assertEquals(JobStatus.DONE, run(job), () -> records.reasons + " " + window());

        assertEquals("REHEARSAL_NOT_PUBLISHED", records.reasons.get(records.reasons.size() - 1));
        asBefore(before);
        assertEquals(Optional.empty(), panorama.configLockHolder(DG));
        assertEquals(0, count(RuleChangeRequestKind.PAN_COMMIT));
        assertEquals(3, count(RuleChangeRequestKind.PAN_ADD_ADDRESS) + count(RuleChangeRequestKind.PAN_ADD_RANGE)
                + count(RuleChangeRequestKind.PAN_ADD_SERVICE), "host, range and service");
        assertEquals(2, count(RuleChangeRequestKind.PAN_CREATE));
        assertEquals(2, count(RuleChangeRequestKind.PAN_MOVE));
        assertEquals(3, count(RuleChangeRequestKind.PAN_DELETE_OBJECT));
        assertEquals(2, count(RuleChangeRequestKind.PAN_DELETE));
        assertEquals(0, count(RuleChangeRequestKind.PAN_REVERT), "nothing is ever reverted");
        assertEquals(0, count(RuleChangeRequestKind.PAN_CHANGE_SUMMARY));
        assertEquals(1, count(RuleChangeRequestKind.PAN_VALIDATE));
        for (int seq = 1; seq <= 6; seq++) {
            assertEquals(RuleStatus.TAKEN_BACK, records.item("job-1", seq).state(), "item " + seq);
        }
        // One rehearsal closes every fact of its order.
        Map<String, String> facts = new LinkedHashMap<>();
        records.facts.forEach((key, value) -> facts.put(key.substring("job-1 ".length()), value));
        assertEquals(18, PanRehearsalFacts.needed(order.write()).size());
        assertEquals(List.of(), PanRehearsalFacts.open(order.write(), facts));
        String window = window();
        for (String line : List.of("P1", "P2", "P3", "P4", "P6", "P7", "Q1", "Q2", "Q3", "Q4", "Q5", "A1", "A2", "A3",
                "A4", "A5", "A6", "A7", "V2")) {
            assertTrue(window.contains(line + " (to be proven) sent: "), line);
        }
        assertFalse(window.contains("P9 (to be proven)"), "the commit is never sent");
        assertFalse(window.contains("V1 (to be proven)"), "the revert is never sent");
    }

    @Test
    void aRehearsalRunsThroughOtherAdministratorsPendingWorkAndLeavesItAlone() {
        otherAdministratorWorks();
        List<PanoramaSimulator.Rule> before = panorama.candidate(DG, PanoramaSimulator.PRE);

        assertEquals(JobStatus.DONE, run(job("job-1", true, order())), () -> records.reasons + " " + window());

        assertEquals("REHEARSAL_NOT_PUBLISHED", records.reasons.get(records.reasons.size() - 1));
        assertEquals(before, panorama.candidate(DG, PanoramaSimulator.PRE), "their uncommitted rules are still there");
        assertTrue(panorama.candidateObjects(DG, "address").containsKey("OBJ-THEIRS"));
        assertTrue(panorama.pendingChanges("other-admin") > 0);
        assertEquals(0, count(RuleChangeRequestKind.PAN_REVERT));
        assertEquals(0, count(RuleChangeRequestKind.PAN_COMMIT));
        assertEquals("YES", records.facts.get("job-1 T7 TAKE_BACK_PROVEN"));
        assertTrue(window().contains("the manager holds changes that are not committed"), window());
        assertTrue(window().contains("1 rules changed, 1 added"), window());
    }

    @Test
    void theSessionLogSaysElementNamesAndNoValue() {
        assertEquals(JobStatus.DONE, run(job("job-1", true, order())));

        List<String> said = live.stream().map(JobLiveRecorder.Event::detail)
                .filter(text -> text != null && text.contains("to be proven")).toList();
        assertFalse(said.isEmpty());
        said.forEach(text -> {
            for (String value : List.of("192.0.2", "198.51.100", "OBJ-SERVER", "NET-WIDE", "H_", "RULE-A", OLD_TEXT,
                    ACCOUNT, DG)) {
                assertFalse(text.contains(value), value + " in: " + text);
            }
        });
    }

    @Test
    void aWarnedValidationThatThePersonDoesNotAcceptTakesEverythingBack() {
        panorama.validationWarns("something to look at");
        records.answerValidation("job-1", false, "person-one", "not wanted");

        takenBackAndStopped("VALIDATE_WARNING_TAKEN_BACK");
        assertEquals("NO", records.facts.get("job-1 T10 VALIDATE_OK"));
        // The lock list showed the lock gone on the stop path too, so that fact is recorded.
        assertEquals("YES", records.facts.get("job-1 T3 LOCK_REMOVED"));
        assertEquals("YES", records.facts.get("job-1 T7 TAKE_BACK_PROVEN"));
        List<String> notes = notes();
        int about = notes.indexOf(RuleChangeLiveLines.VALIDATION_WARNING_ABOUT + "1 of 1: it cannot be told from the "
                + "text whether it concerns what this job wrote: no name of a new rule, a new object, the narrowed rule "
                + "or the device group was found in it");
        assertTrue(about >= 0, window());
        assertEquals(RuleChangeLiveLines.MANAGER_WARNING + "something to look at", notes.get(about + 1));
    }

    @Test
    void aWarningLineThatNamesWhatTheJobWroteIsSaidToNameIt() {
        String rule = order().write().rules().get(0).name();
        panorama.validationWarns("Rule " + rule + " of " + DG + " is shadowed.");
        records.answerValidation("job-1", false, "person-one", "not wanted");

        takenBackAndStopped("VALIDATE_WARNING_TAKEN_BACK");

        assertTrue(notes().contains(RuleChangeLiveLines.VALIDATION_WARNING_ABOUT
                + "1 of 1: it names a new rule of this job, the device group"), window());
    }

    @Test
    void aWarnedValidationWaitsWithItsLockSendsNothingAndGoesOnAsWarnedNotAsClean() {
        panorama.validationWarns("something to look at");
        List<PanoramaSimulator.Rule> before = panorama.candidate(DG, PanoramaSimulator.PRE);
        List<String> seenWhileWaiting = new ArrayList<>();
        records.whenAsked = () -> {
            seenWhileWaiting.add(records.job("job-1") + " " + records.reason("job-1") + " " + panorama.requests().size()
                    + " " + panorama.configLockHolder(DG).orElse("no lock") + " "
                    + panorama.candidate(DG, PanoramaSimulator.PRE).size());
            if (seenWhileWaiting.size() == 3) {
                records.answerValidation("job-1", true, "person-one", "the warning is known");
            }
        };
        Order order = order();

        assertEquals(JobStatus.DONE, run(job("job-1", true, order)), () -> records.reasons + " " + window());

        assertEquals("REHEARSAL_NOT_PUBLISHED", records.reasons.get(records.reasons.size() - 1));
        assertEquals(3, seenWhileWaiting.size(), () -> seenWhileWaiting.toString());
        assertEquals(1, seenWhileWaiting.stream().distinct().count(), () -> "nothing moves while it waits: "
                + seenWhileWaiting);
        assertTrue(seenWhileWaiting.get(0).startsWith("WAITING_FOR_PERSON WAITING_FOR_VALIDATION_ANSWER "));
        assertTrue(seenWhileWaiting.get(0).endsWith(" " + ACCOUNT + " " + (before.size() + 2)),
                seenWhileWaiting.get(0));
        assertTrue(records.notices.contains("WAITING_FOR_PERSON"), () -> records.notices.toString());
        asBefore(before);
        assertEquals(Optional.empty(), panorama.configLockHolder(DG));
        assertEquals(0, count(RuleChangeRequestKind.PAN_COMMIT));
        assertEquals(PanRehearsalFacts.WARNED_ACCEPTED, records.facts.get("job-1 T10 VALIDATE_OK"));
        assertEquals("YES", records.facts.get("job-1 T7 TAKE_BACK_PROVEN"));
        assertTrue(notes().contains(RuleChangeLiveLines.DECISION_REASON + "the warning is known"), window());
        // It is recorded as warned, never as clean, and opens the real run like a clean one (PO 2027-01-01).
        Map<String, String> facts = new LinkedHashMap<>();
        records.facts.forEach((key, value) -> facts.put(key.substring("job-1 ".length()), value));
        assertEquals(List.of(), PanRehearsalFacts.open(order.write(), facts));
        facts.put(PanRehearsalFacts.VALIDATED.key(), "NO");
        assertEquals(1, PanRehearsalFacts.open(order.write(), facts).size());
        facts.put(PanRehearsalFacts.VALIDATED.key(), "YES");
        facts.put(PanRehearsalFacts.LOCK_REMOVED.key(), PanRehearsalFacts.WARNED_ACCEPTED);
        assertEquals(1, PanRehearsalFacts.open(order.write(), facts).size(), "only the validation can be warned");
    }

    @Test
    void aValidationWarningNobodyAnswersInTimeTakesEverythingBack() {
        panorama.validationWarns("something to look at");
        List<PanoramaSimulator.Rule> before = panorama.candidate(DG, PanoramaSimulator.PRE);
        ApprovedJob job = job("job-1", true, order(), TestTimeouts.scaled(Duration.ofSeconds(3)));

        assertEquals(JobStatus.STOPPED, run(job), () -> records.reasons + " " + window());

        assertEquals("VALIDATE_WARNING_NOT_ANSWERED", records.reasons.get(records.reasons.size() - 1));
        asBefore(before);
        assertEquals(Optional.empty(), panorama.configLockHolder(DG));
        assertEquals(0, count(RuleChangeRequestKind.PAN_COMMIT));
        assertEquals("NO", records.facts.get("job-1 T10 VALIDATE_OK"));
    }

    @Test
    void aProcessThatDiesWhileItWaitsForTheAnswerOnlyReadsAfterwards() {
        panorama.validationWarns("something to look at");
        records.whenAsked = () -> {
            throw new ProcessDied();
        };
        ApprovedJob job = job("job-1", true, order());
        assertThrows(ProcessDied.class, () -> run(job));
        assertEquals(JobStatus.WAITING_FOR_PERSON, records.job("job-1"));
        records.whenAsked = () -> { };
        long changes = changes();

        assertEquals(JobStatus.UNCLEAR, run(job), () -> records.reasons + " " + window());

        assertEquals(changes, changes(), "nothing is written or taken back after a restart");
        assertEquals(Optional.of(ACCOUNT), panorama.configLockHolder(DG));
    }

    /** An {@link Error}, so no handler of the run takes it: the process is gone. */
    private static final class ProcessDied extends Error {
        private static final long serialVersionUID = 1L;
    }

    private long changes() {
        return count(RuleChangeRequestKind.PAN_CREATE) + count(RuleChangeRequestKind.PAN_DELETE)
                + count(RuleChangeRequestKind.PAN_DELETE_OBJECT) + count(RuleChangeRequestKind.PAN_COMMIT)
                + count(RuleChangeRequestKind.PAN_LOCK_REMOVE);
    }

    @Test
    void anErrorLineStopsAndTakesEverythingBackWithoutAsking() {
        panorama.validationNamesError("something is broken");

        takenBackAndStopped("VALIDATE_FAILED");

        assertFalse(records.reasons.contains("WAITING_FOR_VALIDATION_ANSWER"), () -> records.reasons.toString());
    }

    @Test
    void theSwitchedOnRunCommitsAfterAWarningThatThePersonAccepted() {
        ApprovedJob job = rehearsedRealJob();
        panorama.validationWarns("something to look at");
        records.answerValidation("job-1", true, "person-one", "the warning is known");

        assertEquals(JobStatus.DONE, runSwitchedOn(job), () -> records.reasons + " " + window());

        assertEquals(1, count(RuleChangeRequestKind.PAN_COMMIT));
        assertEquals(List.of("rule-above", "RULE-A", "RULE-B", OLD, "rule-below"), runningNames());
    }

    private List<String> notes() {
        synchronized (live) {
            return live.stream().map(JobLiveRecorder.Event::detail).filter(java.util.Objects::nonNull).toList();
        }
    }

    @Test
    void aFailedValidationTakesEverythingBack() {
        panorama.validationFails();

        takenBackAndStopped("VALIDATE_FAILED");
    }

    @Test
    void aRefusedCreationTakesEverythingBack() {
        panorama.fault(RuleChangeRequestKind.PAN_CREATE, 2, SimFault.errorCode("12", "refused"));

        takenBackAndStopped("REFUSED_12");
    }

    @Test
    void aLostAnswerOfACreationIsSettledByOneReadAndTheRunGoesOn() {
        panorama.fault(RuleChangeRequestKind.PAN_ADD_ADDRESS, 1, SimFault.lostAfter());

        assertEquals(JobStatus.DONE, run(job("job-1", true, order())), () -> records.reasons + " " + window());

        assertEquals(1, count(RuleChangeRequestKind.PAN_ADD_ADDRESS), "never sent again");
        assertEquals(Optional.empty(), panorama.configLockHolder(DG));
    }

    @Test
    void aTakeBackThatIsNotProvenEndsUnclearWithTheLockStanding() {
        panorama.fault(RuleChangeRequestKind.PAN_DELETE_OBJECT, 1, SimFault.errorCode("12", "refused"));

        assertEquals(JobStatus.UNCLEAR, run(job("job-1", true, order())));

        assertEquals("TAKE_BACK_NOT_PROVEN", records.reasons.get(records.reasons.size() - 1));
        assertEquals(Optional.of(ACCOUNT), panorama.configLockHolder(DG));
        assertEquals("NO", records.facts.get("job-1 T7 TAKE_BACK_PROVEN"));
        assertFalse(records.facts.containsKey("job-1 T3 LOCK_REMOVED"), "the lock stands");
    }

    @Test
    void aRuleThatIsNotWhatTheJobWroteIsLeftAndNamed() {
        panorama.beforeRequest(RuleChangeRequestKind.PAN_VALIDATE, 1, () -> panorama.administrator(ACCOUNT)
                .set(DG, PanoramaSimulator.PRE, "RULE-A", "<action>deny</action>"));

        assertEquals(JobStatus.UNCLEAR, run(job("job-1", true, order())), () -> records.reasons + " " + window());

        // Nothing is reverted: what differs from what the job wrote stays, is named and keeps the lock.
        assertTrue(window().contains("left: differs from what the job wrote"), window());
        assertEquals(1, count(RuleChangeRequestKind.PAN_DELETE));
        assertEquals("TAKE_BACK_NOT_PROVEN", records.reasons.get(records.reasons.size() - 1));
        assertEquals(Optional.of(ACCOUNT), panorama.configLockHolder(DG));
    }

    // ---- stops before the first change ----------------------------------------------------------------------------

    @Test
    void aForeignLockStopsBeforeOurLock() {
        panorama.administrator("other-admin").lock(DG);

        nothingWritten("CONFIG_LOCKED", job("job-1", true, order()));
        assertEquals(0, count(RuleChangeRequestKind.PAN_LOCK_ADD));
    }

    @Test
    void anObjectAChildGroupDefinesOtherwiseStopsWithTheLockRemoved() {
        ApprovedJob job = job("job-1", true, order());
        panorama.object(CHILD, "address", "OBJ-SERVER-01", "<ip-netmask>198.51.100.99/32</ip-netmask>");

        nothingWritten("OBJECT_CHANGED", job);
        assertEquals("YES", records.facts.get("job-1 T3 LOCK_REMOVED"));
    }

    @Test
    void aNameInUseStopsWithTheLockRemoved() {
        ApprovedJob job = job("job-1", true, order());
        panorama.object(PARENT, "address", "H_192.0.2.10", "<ip-netmask>192.0.2.10/32</ip-netmask>");

        nothingWritten("NAME_TAKEN", job);
    }

    @Test
    void aChangedHierarchyStopsWithTheLockRemoved() {
        ApprovedJob job = job("job-1", true, order());
        panorama.deviceGroup("DG-NOVEMBER", DG);

        nothingWritten("HIERARCHY_CHANGED", job);
    }

    @Test
    void aRuleThatWouldBeWiderIsNeverWritten() {
        nothingWritten("WOULD_BE_WIDER_SOURCE", job("job-1", true, order("203.0.113.10")));
    }

    // ---- the real run ---------------------------------------------------------------------------------------------

    @Test
    void withTheSwitchOffARealRunSendsNothing() {
        assertEquals(JobStatus.STOPPED, run(job("job-1", false, order())));

        assertEquals("PAN_REAL_RUN_OFF", records.reasons.get(records.reasons.size() - 1));
        assertEquals(List.of(), panorama.kinds());
    }

    @Test
    void theRealRunCommitsOnceAfterItsRehearsalAndProvesWhatRuns() {
        ApprovedJob job = rehearsedRealJob();

        assertEquals(JobStatus.DONE, runSwitchedOn(job), () -> records.reasons + " " + window());

        assertEquals(1, count(RuleChangeRequestKind.PAN_COMMIT));
        assertEquals(List.of("rule-above", "RULE-A", "RULE-B", OLD, "rule-below"), runningNames());
        assertEquals(LABEL, panorama.running(DG, PanoramaSimulator.PRE).get(3).text("description"));
        assertEquals(Optional.empty(), panorama.configLockHolder(DG));
        // The take back finds the new rules by the UUID they run with; an object of Panorama has none.
        assertEquals(panorama.running(DG, PanoramaSimulator.PRE).get(1).uuid(), records.item("job-1", 5).managerUid());
        assertEquals(panorama.running(DG, PanoramaSimulator.PRE).get(2).uuid(), records.item("job-1", 6).managerUid());
        assertEquals(RuleStatus.PROVEN, records.item("job-1", 2).state());
    }

    @Test
    void theRealRunAsksAgainOnAWarningAndTakesEverythingBackWhenItIsNotAccepted() {
        ApprovedJob job = rehearsedRealJob();
        records.rehearsalFacts.put(PanRehearsalFacts.VALIDATED.key(), PanRehearsalFacts.WARNED_ACCEPTED);
        List<PanoramaSimulator.Rule> before = panorama.candidate(DG, PanoramaSimulator.PRE);
        panorama.validationWarns("something to look at");
        records.answerValidation("job-1", false, "person-one", "not wanted");

        assertEquals(JobStatus.STOPPED, runSwitchedOn(job), () -> records.reasons + " " + window());

        assertTrue(records.reasons.contains("WAITING_FOR_VALIDATION_ANSWER"), () -> records.reasons.toString());
        assertEquals("VALIDATE_WARNING_TAKEN_BACK", records.reasons.get(records.reasons.size() - 1));
        asBefore(before);
        assertEquals(0, count(RuleChangeRequestKind.PAN_COMMIT));
        assertEquals(Optional.empty(), panorama.configLockHolder(DG));
    }

    @Test
    void anErrorOfTheValidationTakesTheRealRunBackWithoutAsking() {
        ApprovedJob job = rehearsedRealJob();
        List<PanoramaSimulator.Rule> before = panorama.candidate(DG, PanoramaSimulator.PRE);
        panorama.validationNamesError("something is broken");

        assertEquals(JobStatus.STOPPED, runSwitchedOn(job), () -> records.reasons + " " + window());

        assertEquals("VALIDATE_FAILED", records.reasons.get(records.reasons.size() - 1));
        assertFalse(records.reasons.contains("WAITING_FOR_VALIDATION_ANSWER"), () -> records.reasons.toString());
        asBefore(before);
        assertEquals(0, count(RuleChangeRequestKind.PAN_COMMIT));
    }

    // ---- the take back of a committed job ----------------------------------------------------------------------------

    @Test
    void theTakeBackPutsTheDescriptionBackDeletesTheRulesCommitsOnceAndLeavesTheObjects() {
        ApprovedJob written = committed();
        ApprovedJob back = takeBack(written);
        int creations = (int) count(RuleChangeRequestKind.PAN_CREATE);

        assertEquals(JobStatus.DONE, run(back), () -> records.reasons + " " + window());

        assertEquals("PUBLISHED_NOT_INSTALLED", records.reasons.get(records.reasons.size() - 1));
        assertEquals(List.of("rule-above", OLD, "rule-below"), runningNames());
        assertEquals(OLD_TEXT, panorama.running(DG, PanoramaSimulator.PRE).get(1).text("description"));
        assertEquals(panorama.running(DG, PanoramaSimulator.PRE), panorama.candidate(DG, PanoramaSimulator.PRE));
        assertEquals(2, count(RuleChangeRequestKind.PAN_COMMIT), "the write and its take back");
        assertEquals(2, count(RuleChangeRequestKind.PAN_DELETE));
        assertEquals(0, count(RuleChangeRequestKind.PAN_DELETE_OBJECT), "objects stay");
        assertTrue(panorama.candidateObjects(DG, "address").containsKey("H_192.0.2.10"));
        assertEquals(creations, count(RuleChangeRequestKind.PAN_CREATE));
        assertEquals(0, count(RuleChangeRequestKind.PAN_REVERT));
        assertEquals(Optional.empty(), panorama.configLockHolder(DG));
        for (int seq : List.of(1, 5, 6)) {
            assertEquals(RuleStatus.PROVEN, records.item("job-2", seq).state(), "item " + seq);
            assertEquals(RuleStatus.TAKEN_BACK, records.item("job-1", seq).state(), "item " + seq);
        }
        assertEquals(RuleStatus.PROVEN, records.item("job-1", 2).state(), "the object is still there");
    }

    @Test
    void theTakeBackGoesThroughOtherAdministratorsPendingWorkAndLeavesItAlone() {
        ApprovedJob back = takeBack(committed());
        otherAdministratorWorks();

        assertEquals(JobStatus.DONE, run(back), () -> records.reasons + " " + window());

        assertEquals(List.of("rule-above", OLD, "rule-below"), runningNames());
        assertTrue(panorama.pendingChanges("other-admin") > 0, "their work is neither committed nor reverted");
    }

    @Test
    void theTakeBackLeavesAndNamesWhatChangedSinceTheWrite() {
        ApprovedJob back = takeBack(committed());
        var other = panorama.administrator("other-admin");
        assertTrue(other.set(DG, PanoramaSimulator.PRE, "RULE-A", "<action>deny</action>"));
        assertTrue(other.set(DG, PanoramaSimulator.PRE, OLD, "<description>their text</description>"));

        assertEquals(JobStatus.DONE, run(back), () -> records.reasons + " " + window());

        assertEquals("CONTENT_CHANGED", records.item("job-2", 5).note());
        assertEquals("COMMENT_CHANGED", records.item("job-2", 1).note());
        assertEquals(RuleStatus.SKIPPED, records.item("job-2", 5).state());
        assertEquals(RuleStatus.PROVEN, records.item("job-2", 6).state());
        assertEquals(RuleStatus.PROVEN, records.item("job-1", 5).state(), "it is still there");
        assertEquals(List.of("rule-above", "RULE-A", OLD, "rule-below"), runningNames());
        assertEquals(LABEL, panorama.running(DG, PanoramaSimulator.PRE).get(2).text("description"));
    }

    @Test
    void aSecondTakeBackFindsNothingWritesNothingAndRemovesItsLock() {
        ApprovedJob written = committed();
        ApprovedJob again = takeBack(written, "job-3");
        assertEquals(JobStatus.DONE, run(takeBack(written)), () -> records.reasons + " " + window());

        assertEquals(JobStatus.DONE, run(again), () -> records.reasons + " " + window());

        assertEquals("NOTHING_TO_TAKE_BACK", records.reasons.get(records.reasons.size() - 1));
        assertEquals("ALREADY_GONE", records.item("job-3", 5).note());
        assertEquals(2, count(RuleChangeRequestKind.PAN_COMMIT));
        assertEquals(Optional.empty(), panorama.configLockHolder(DG));
    }

    @Test
    void aTakeBackWhoseFirstChangeIsRefusedStopsWithItsLockRemoved() {
        ApprovedJob back = takeBack(committed());
        List<PanoramaSimulator.Rule> before = panorama.candidate(DG, PanoramaSimulator.PRE);
        // The first one is the write job's label.
        panorama.fault(RuleChangeRequestKind.PAN_SET_DESCRIPTION, 2, SimFault.errorCode("12", "refused"));

        assertEquals(JobStatus.STOPPED, run(back), () -> records.reasons + " " + window());

        assertEquals("REFUSED_12", records.reasons.get(records.reasons.size() - 1));
        assertEquals(before, panorama.candidate(DG, PanoramaSimulator.PRE));
        assertEquals(1, count(RuleChangeRequestKind.PAN_COMMIT), "only the write job's");
        assertEquals(Optional.empty(), panorama.configLockHolder(DG));
    }

    @Test
    void aTakeBackRefusedAfterItsFirstChangeIsUnclearAndKeepsItsLock() {
        ApprovedJob back = takeBack(committed());
        panorama.fault(RuleChangeRequestKind.PAN_DELETE, 2, SimFault.errorCode("12", "refused"));

        assertEquals(JobStatus.UNCLEAR, run(back), () -> records.reasons + " " + window());

        assertEquals("REFUSED_12", records.reasons.get(records.reasons.size() - 1));
        assertEquals(List.of("rule-above", "RULE-A", "RULE-B", OLD, "rule-below"), runningNames(), "nothing is committed");
        assertEquals(1, count(RuleChangeRequestKind.PAN_COMMIT));
        assertEquals(Optional.of(ACCOUNT), panorama.configLockHolder(DG));
        assertEquals(RuleStatus.PROVEN, records.item("job-1", 5).state(), "nothing counts as taken back");
    }

    @Test
    void aLostAnswerOfADeleteIsSettledByOneReadAndTheTakeBackGoesOn() {
        ApprovedJob back = takeBack(committed());
        panorama.fault(RuleChangeRequestKind.PAN_DELETE, 1, SimFault.lostAfter());

        assertEquals(JobStatus.DONE, run(back), () -> records.reasons + " " + window());

        assertEquals(2, count(RuleChangeRequestKind.PAN_DELETE), "never sent again");
        assertEquals(List.of("rule-above", OLD, "rule-below"), runningNames());
    }

    @Test
    void theSwitchedOnRunProvesWhatRunsBesideOtherAdministratorsPendingWork() {
        otherAdministratorWorks();

        assertEquals(JobStatus.DONE, runSwitchedOn(rehearsedRealJob()), () -> records.reasons + " " + window());

        assertEquals(List.of("rule-above", "RULE-A", "RULE-B", OLD, "rule-below"), runningNames());
        assertTrue(panorama.pendingChanges("other-admin") > 0, "their work is neither committed nor reverted");
    }

    @Test
    void aRunningRuleThatNeitherEarlierViewHoldsIsNotProven() {
        ApprovedJob job = rehearsedRealJob();
        panorama.beforeRequest(RuleChangeRequestKind.PAN_COMMIT, 1, () -> panorama.administrator(ACCOUNT)
                .set(DG, PanoramaSimulator.PRE, "rule-below", "<action>deny</action>"));

        assertEquals(JobStatus.UNCLEAR, runSwitchedOn(job), () -> records.reasons + " " + window());

        assertEquals("RUNNING_DIFFERS", records.reasons.get(records.reasons.size() - 1));
    }

    @Test
    void moreNewRulesThanTheDayNumberWarnsAndTheRunGoesOn() {
        records.dayLimit = 1;

        assertEquals(JobStatus.DONE, runSwitchedOn(rehearsedRealJob()), () -> records.reasons + " " + window());

        assertTrue(window().contains("the day number of 1 new rules is passed"), window());
        assertEquals(1, count(RuleChangeRequestKind.PAN_COMMIT));
    }

    @Test
    void moreNewRulesThanTheJobNumberWarnsAndTheRunGoesOn() {
        records.jobLimit = 1;

        assertEquals(JobStatus.DONE, runSwitchedOn(rehearsedRealJob()), () -> records.reasons + " " + window());

        assertTrue(window().contains("the number of 1 new rules one job writes on this manager is passed"), window());
        assertEquals(1, count(RuleChangeRequestKind.PAN_COMMIT));
    }

    @Test
    void anOpenFactOfTheRehearsalStopsTheRealRunAndIsSaidInWords() {
        ApprovedJob job = rehearsedRealJob();
        records.rehearsalFacts.remove(PanRehearsalFacts.LOCK_REMOVED.key());

        assertEquals(JobStatus.STOPPED, runSwitchedOn(job), () -> records.reasons + " " + window());

        assertEquals("REHEARSAL_FACT_OPEN", records.reasons.get(records.reasons.size() - 1));
        assertTrue(window().contains("Open fact P4: The configuration lock is removed again"), window());
        assertEquals(List.of(), panorama.kinds());
    }

    // ---- a narrowed rule with an excluded (NOT) source -----------------------------------------------------------------

    @Test
    void aNegatedSourceIsReplacedByPlainAddressesAndTheOldRuleKeepsItsNot() {
        panorama.close();
        estate("<member>SVC-LOW</member><member>SVC-DNS</member>", "NET-EXCLUDED", "<negate-source>yes</negate-source>");

        assertEquals(JobStatus.DONE, runSwitchedOn(rehearsedRealJob()), () -> records.reasons + " " + window());

        List<PanoramaSimulator.Rule> rules = panorama.running(DG, PanoramaSimulator.PRE);
        assertEquals(List.of("rule-above", "RULE-A", "RULE-B", OLD, "rule-below"), runningNames());
        assertEquals("no", rules.get(1).text("negate-source"));
        assertEquals("no", rules.get(2).text("negate-source"));
        assertEquals("yes", rules.get(3).text("negate-source"));
    }

    @Test
    void aNewRuleWithAnExcludedAddressIsNeverWritten() {
        panorama.close();
        estate("<member>SVC-LOW</member><member>SVC-DNS</member>", "GRP-SOURCES", "<negate-source>yes</negate-source>");

        nothingWritten("WOULD_BE_WIDER_SOURCE", job("job-1", true, order()));
    }

    // ---- predefined services --------------------------------------------------------------------------------------

    @Test
    void aPredefinedServiceNoScopeHoldsCountsAsTheFixedList() {
        panorama.close();
        estate("<member>service-https</member><member>SVC-DNS</member>");

        assertEquals(JobStatus.DONE, run(job("job-1", true, order())), () -> records.reasons + " " + window());
    }

    @Test
    void anObjectOfTheSameNameWinsOverThePredefinedService() {
        panorama.close();
        estate("<member>service-https</member><member>SVC-DNS</member>");
        panorama.object(PARENT, "service", "service-https", "<protocol><tcp><port>8443</port></tcp></protocol>");

        nothingWritten("WOULD_BE_WIDER_SERVICE", job("job-1", true, order()));
    }

    // ---- what a test sets up --------------------------------------------------------------------------------------

    /** Another administrator's uncommitted work in the group: a changed rule, a new rule and a new object. */
    private void otherAdministratorWorks() {
        var other = panorama.administrator("other-admin");
        assertTrue(other.set(DG, PanoramaSimulator.PRE, "rule-below", "<action>deny</action>"));
        assertTrue(other.add(DG, PanoramaSimulator.PRE, "rule-theirs", "<action>deny</action>"));
        assertTrue(other.addObject(DG, "address", "OBJ-THEIRS", "<ip-netmask>198.51.100.77/32</ip-netmask>"));
    }

    private ApprovedJob rehearsedRealJob() {
        records.rehearsed.add("manager-1");
        Order order = order();
        PanRehearsalFacts.needed(order.write()).forEach(fact -> records.rehearsalFacts.put(fact.key(), "YES"));
        return job("job-1", false, order);
    }

    /** A write job that ran for real and committed. */
    private ApprovedJob committed() {
        ApprovedJob job = rehearsedRealJob();
        assertEquals(JobStatus.DONE, runSwitchedOn(job), () -> records.reasons + " " + window());
        return job;
    }

    private ApprovedJob takeBack(ApprovedJob written) {
        return takeBack(written, "job-2");
    }

    /** The take back as the service makes it from the proven items of the write job. */
    private ApprovedJob takeBack(ApprovedJob written, String id) {
        WriteOrder order = written.write().orElseThrow();
        List<RuleChangeDigest.CreatedRule> rules = order.items().stream().filter(item -> "RULE".equals(item.kind()))
                .map(item -> new RuleChangeDigest.CreatedRule(records.item(written.jobId(), item.seq()).managerUid(),
                        item.name())).toList();
        var back = new RuleChangeDigest.TakeBack("manager-1", DG, written.jobId(), "d".repeat(64), anchorUid, LABEL, rules);
        return new ApprovedJob(id, Action.TAKE_BACK, RuleChangeVendor.PALO_ALTO, "manager-1", "credential-1",
                written.settings(), Optional.of(written.jobId()), List.of(new ApprovedBatch(1, DG, List.of())),
                Optional.empty(), Optional.of(new ApprovedJobs.TakeBackOrder("Pre rules", OLD,
                        lines(RuleChangeRequestLines.panTakeBack(true)), back, order.items())));
    }

    private static List<RuleChangeRequestLine> lines(List<String> gateIds) {
        return gateIds.stream().map(gateId -> RuleChangeRequestLine
                .valueOf(gateId.substring("rule_change_".length()).toUpperCase(Locale.ROOT))).toList();
    }

    private JobStatus runSwitchedOn(ApprovedJob job) {
        records.approve("engine-on", job);
        leases.state = JobState.CLAIMED;
        executor(true).execute(new ClaimedJob("engine-on", 1), () -> false);
        return records.job(job.jobId());
    }

    private List<String> runningNames() {
        return panorama.running(DG, PanoramaSimulator.PRE).stream().map(PanoramaSimulator.Rule::name).toList();
    }

    private void takenBackAndStopped(String reason) {
        List<PanoramaSimulator.Rule> before = panorama.candidate(DG, PanoramaSimulator.PRE);

        assertEquals(JobStatus.STOPPED, run(job("job-1", true, order())), () -> records.reasons + " " + window());

        assertEquals(reason, records.reasons.get(records.reasons.size() - 1));
        asBefore(before);
        assertEquals(Optional.empty(), panorama.configLockHolder(DG));
        assertEquals(0, count(RuleChangeRequestKind.PAN_COMMIT));
    }

    private void asBefore(List<PanoramaSimulator.Rule> before) {
        assertEquals(before, panorama.candidate(DG, PanoramaSimulator.PRE));
        assertEquals(Map.of("NET-WIDE", "<ip-netmask>192.0.2.0/24</ip-netmask>"),
                panorama.candidateObjects(DG, "address"));
        assertEquals(Map.of(), panorama.candidateObjects(DG, "service"));
    }

    private void nothingWritten(String reason, ApprovedJob job) {
        assertEquals(JobStatus.STOPPED, run(job), () -> records.reasons + " " + window());

        assertEquals(reason, records.reasons.get(records.reasons.size() - 1));
        assertEquals(Optional.empty(), panorama.configLockHolder(DG).filter(ACCOUNT::equals));
        assertEquals(0, count(RuleChangeRequestKind.PAN_CREATE) + count(RuleChangeRequestKind.PAN_ADD_ADDRESS)
                + count(RuleChangeRequestKind.PAN_SET_DESCRIPTION));
    }

    private record Order(RuleChangeDigest.Write write, List<WriteItem> items) {
    }

    private Order order() {
        return order("192.0.2.10");
    }

    /** Two rules: a new host to the shared server on a new tcp port, and a new range on the parent's udp service. */
    private Order order(String host) {
        var reused = List.of(
                new RuleChangeDigest.WriteObject("host", "OBJ-SERVER-01", "198.51.100.10", "uid-server"),
                new RuleChangeDigest.WriteObject("service-udp", "SVC-DNS", "53", "uid-dns"));
        var created = List.of(
                new RuleChangeDigest.WriteObject("host", "H_" + host, host, null),
                new RuleChangeDigest.WriteObject("address-range", "R_192.0.2.20-30", "192.0.2.20-192.0.2.30", null),
                new RuleChangeDigest.WriteObject("service-tcp", "TCP_443", "443", null));
        var rules = List.of(
                new RuleChangeDigest.NewRule("RULE-A", anchorUid, NUMBER, List.of("new:H_" + host),
                        List.of("uid:uid-server"), List.of("new:TCP_443"), "allow", List.of(), List.of()),
                new RuleChangeDigest.NewRule("RULE-B", anchorUid, NUMBER, List.of("new:R_192.0.2.20-30"),
                        List.of("same:OBJ-SERVER-01"), List.of("uid:uid-dns"), "allow", List.of(), List.of()));
        List<RuleChangeDigest.WriteObject> objects = new ArrayList<>(created);
        objects.addAll(reused);
        PanoramaSimulator.Rule anchor = panorama.candidate(DG, PanoramaSimulator.PRE).get(1);
        var write = new RuleChangeDigest.Write("manager-1", DG, NUMBER, anchorUid,
                PanRule.fromStoredCopy(anchor.xml(), 0).comparisonDigest().orElseThrow(), rules, objects, "TO-NARROW",
                LABEL, List.of(), 6, RuleChangeDigest.scopes(List.of(PARENT, DG), List.of(CHILD)));
        List<WriteItem> items = new ArrayList<>();
        items.add(new WriteItem(1, "LABEL", OLD));
        created.forEach(object -> items.add(new WriteItem(items.size() + 1, "OBJECT", object.name())));
        rules.forEach(rule -> items.add(new WriteItem(items.size() + 1, "RULE", rule.name())));
        return new Order(write, items);
    }

    private ApprovedJob job(String id, boolean rehearsal, Order order) {
        return job(id, rehearsal, order, TestTimeouts.scaled(Duration.ofSeconds(60)));
    }

    private ApprovedJob job(String id, boolean rehearsal, Order order, Duration wait) {
        List<RuleChangeRequestLine> lines = lines(
                RuleChangeRequestLines.panWrite(List.of("A1", "A2", "A3", "A4", "A6"), rehearsal));
        return new ApprovedJob(id, Action.WRITE, RuleChangeVendor.PALO_ALTO, "manager-1", "credential-1",
                new Settings(Optional.empty(), false, wait, 5), Optional.empty(),
                List.of(new ApprovedBatch(1, DG, List.of())),
                Optional.of(new WriteOrder(rehearsal, "Pre rules", "policy-tango", OLD, lines, order.write(),
                        order.items())));
    }

    private JobStatus run(ApprovedJob job) {
        String engine = "engine-" + ++engineJobs;
        records.approve(engine, job);
        leases.state = JobState.CLAIMED;
        leases.cancelled = false;
        executor(false).execute(new ClaimedJob(engine, 1), () -> leases.cancelled);
        return records.job(job.jobId());
    }

    private RuleChangeRun executor(boolean switchedOn) {
        GateRegistryPort gates = key -> java.util.Arrays.stream(RuleChangeRequestLine.values())
                .filter(line -> line.vendor() == RuleChangeVendor.PALO_ALTO)
                .filter(line -> PanRequestLine.valueOf(line.name()).gateKey().equals(key))
                .map(line -> new GateRow(line.gateId(), "palo_alto", "panorama", "not_applicable", "PAN_XML_API",
                        line.gateId(), line.actionClass(), SignOffState.SIGNED_OFF, 60, "none", "none", "none", "none",
                        "none", List.of(), "test"))
                .toList();
        RuleChangeRequestGate gate = new RuleChangeRequestGate(new RuleChangeLock(true),
                new RuleChangeRequestGate.Switches() {
                    @Override
                    public boolean vendorEnabled(RuleChangeVendor vendor) {
                        return true;
                    }

                    @Override
                    public boolean managerReadsPaused(String managerDeviceId) {
                        return false;
                    }

                    @Override
                    public boolean targetAllowed(String managerDeviceId, String targetName) {
                        return true;
                    }

                    @Override
                    public boolean accountAllowed(String credentialReferenceId, String managerDeviceId) {
                        return true;
                    }
                }, gates);
        Duration bound = TestTimeouts.scaled(Duration.ofSeconds(30));
        PanConnector connector = (job, on) -> new PanConnector.Connection(
                new PanRuleChangeClient(panorama.host(), panorama.port(), gates, on,
                        certificate -> pinned.equals(certificate.fingerprintSha256()) ? Acceptance.ACCEPTED
                                : Acceptance.CHANGED,
                        new PanRuleChangeClient.Times(bound, bound, bound, List.of()), time -> {
                        }),
                ACCOUNT, PASSWORD.toCharArray());
        return new RuleChangeRun(leases, gate, records, records, records, records,
                List.of(new PanRunDriver(connector, records, switchedOn)), id -> event -> {
                    synchronized (live) {
                        live.add(event);
                    }
                }, new RunFrame.Pace(Duration.ofMillis(20), Duration.ofMillis(200)));
    }

    private long count(RuleChangeRequestKind kind) {
        return panorama.kinds().stream().filter(kind::equals).count();
    }

    private String window() {
        synchronized (live) {
            return String.join("\n", live.stream().map(Object::toString).toList());
        }
    }
}
