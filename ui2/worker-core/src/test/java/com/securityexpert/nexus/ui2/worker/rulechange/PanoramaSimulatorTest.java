package com.securityexpert.nexus.ui2.worker.rulechange;

import static com.securityexpert.nexus.ui2.testsupport.rulechange.RuleChangeRequestKind.*;
import static com.securityexpert.nexus.ui2.testsupport.rulechange.PanoramaSimulator.PRE;
import static com.securityexpert.nexus.ui2.worker.rulechange.SimCalls.entry;
import static com.securityexpert.nexus.ui2.worker.rulechange.SimCalls.rules;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.UncheckedIOException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.testsupport.TestTimeouts;
import com.securityexpert.nexus.ui2.testsupport.rulechange.PanBehaviour;
import com.securityexpert.nexus.ui2.testsupport.rulechange.PanoramaSimulator;
import com.securityexpert.nexus.ui2.testsupport.rulechange.SimFault;

/** One test per Panorama request and per fault of the simulator, and the request order of contract 6.1. */
class PanoramaSimulatorTest {

    private static final String DG = "DG-TANGO";
    private static final PanBehaviour BEHAVIOUR = new PanBehaviour(PanBehaviour.LockStops.OTHER_ACCOUNTS_EDITS,
            PanBehaviour.CommitCarries.OWN_CHANGES_ONLY, PanBehaviour.RecreatedUuid.NEW,
            PanBehaviour.ChangeSummary.DEVICE_GROUPS_AND_ADMINISTRATORS, PanBehaviour.CandidateMarks.CHANGE_ATTRIBUTES, 64);

    private PanoramaSimulator panorama;
    private SimCalls calls;

    @BeforeEach
    void start() {
        start(BEHAVIOUR);
    }

    private void start(PanBehaviour behaviour) {
        panorama = new PanoramaSimulator(behaviour);
        panorama.account("svc-change", SimCalls.PASSWORD, true);
        panorama.account("svc-read", SimCalls.PASSWORD, false);
        panorama.account("other-admin", SimCalls.PASSWORD, true);
        panorama.deviceGroup(DG);
        for (String rule : List.of("rule-a", "rule-b", "rule-c")) {
            panorama.rule(DG, PRE, rule);
        }
        calls = new SimCalls(panorama);
    }

    @AfterEach
    void noRequestOutsideTheContract() {
        panorama.close();
    }

    private void signedIn() {
        assertTrue(calls.signIn("svc-change").ok());
    }

    private static boolean disabled(List<PanoramaSimulator.Rule> rules, String name) {
        return rules.stream().filter(rule -> rule.name().equals(name)).findFirst().orElseThrow().disabled();
    }

    private static List<String> names(List<PanoramaSimulator.Rule> rules) {
        return rules.stream().map(PanoramaSimulator.Rule::name).toList();
    }

    // ---- one per request ----------------------------------------------------------------------------------------

    @Test
    void p1SignInGivesAKeyAndAWrongPasswordNone() {
        signedIn();
        assertEquals(32, calls.token.length());
        calls.token = null;
        assertEquals(403, calls.pan("type", "keygen", "user", "svc-change", "password", "wrong").status());
        calls.token = "not-a-key";
        assertEquals(403, calls.systemInfo().status());
    }

    @Test
    void p2ReadsSystemInfoPendingChangesSummaryAndLocks() {
        signedIn();
        assertTrue(calls.systemInfo().body().contains("<sw-version>"));
        assertTrue(calls.pendingChanges().body().contains("<result>no</result>"));
        assertTrue(calls.changeSummary().body().contains("<summary/>"));
        assertTrue(calls.configLocks().body().contains("<config-locks/>"));
        assertTrue(calls.commitLocks().body().contains("<commit-locks/>"));

        panorama.administrator("other-admin").set(DG, PRE, "rule-b", "<disabled>yes</disabled>");
        panorama.administrator("other-admin").commitLock(DG);
        assertTrue(calls.pendingChanges().body().contains("<result>yes</result>"));
        String summary = calls.changeSummary().body();
        assertTrue(summary.contains("<member>DG-TANGO</member>") && summary.contains("<member>other-admin</member>"), summary);
        assertTrue(calls.commitLocks().body().contains("<entry name=\"other-admin\">"));
        assertEquals("7", calls.job(9).body().replaceAll(".*code=\"(\\d+)\".*", "$1"));
    }

    @Test
    void p3ReadsCandidateAndRunningWithOrderUuidAndChangeMarks() {
        signedIn();
        String before = calls.candidate(rules(DG)).body();
        assertTrue(before.indexOf("rule-a") < before.indexOf("rule-b") && before.indexOf("rule-b") < before.indexOf("rule-c"));
        assertTrue(before.contains("uuid=\"" + panorama.running(DG, PRE).get(0).uuid() + "\""));
        assertFalse(before.contains("dirtyId"));

        assertTrue(calls.disable(DG, "rule-b", "note").ok());
        assertTrue(calls.candidate(entry(DG, "rule-b")).body().contains("<disabled admin=\"svc-change\" dirtyId="));
        assertFalse(calls.running(entry(DG, "rule-b")).body().contains("disabled"));
        assertTrue(calls.candidate(entry(DG, "nobody")).body().contains("code=\"7\""));
        assertTrue(calls.running(entry(DG, "nobody")).body().contains("status=\"error\" code=\"7\""));
    }

    @Test
    void p4LockIsAddedListedAndRemovedOnlyByItsHolder() {
        signedIn();
        assertTrue(calls.lockAdd(DG, "job 1 <&>").ok());
        assertEquals("svc-change", panorama.configLockHolder(DG).orElseThrow());
        assertTrue(calls.configLocks().body().contains("<comment>job 1 &lt;&amp;&gt;</comment>"));
        assertFalse(calls.lockAdd(DG, "again").ok(), "a lock of our own account is refused too");
        assertTrue(calls.lockRemove(DG).ok());
        assertFalse(calls.lockRemove(DG).ok());

        panorama.administrator("other-admin").lock(DG);
        assertFalse(calls.lockAdd(DG, "job 1").ok());
        assertFalse(calls.lockRemove(DG).ok());
        assertEquals("other-admin", panorama.configLockHolder(DG).orElseThrow());
    }

    @Test
    void p5DisableChangesTheCandidateOnly() {
        signedIn();
        assertTrue(calls.disable(DG, "rule-a", "Disabled by job 1").ok());
        assertTrue(disabled(panorama.candidate(DG, PRE), "rule-a"));
        assertFalse(disabled(panorama.running(DG, PRE), "rule-a"));
        assertEquals("Disabled by job 1", panorama.candidate(DG, PRE).get(0).text("description"));
        assertEquals(1, panorama.pendingChanges("svc-change"));
        assertFalse(calls.disable(DG, "rule-a", "x".repeat(65)).ok(), "longer than the description limit");
        assertFalse(calls.disable(DG, "nobody", "note").ok(), "a set never creates a half rule");
    }

    @Test
    void p6EnableAndTheRemovalOfADescriptionThatWasNotThere() {
        signedIn();
        calls.disable(DG, "rule-a", "note");
        assertTrue(calls.enable(DG, "rule-a").ok());
        assertTrue(calls.removeDescription(DG, "rule-a").ok());
        assertFalse(disabled(panorama.candidate(DG, PRE), "rule-a"));
        assertEquals(null, panorama.candidate(DG, PRE).get(0).text("description"));
        assertEquals(List.of(PAN_KEYGEN, PAN_DISABLE, PAN_ENABLE, PAN_REMOVE_DESCRIPTION), panorama.kinds());
    }

    @Test
    void p7DeleteTakesOneRuleOut() {
        signedIn();
        assertTrue(calls.delete(DG, "rule-b").ok());
        assertEquals(List.of("rule-a", "rule-c"), names(panorama.candidate(DG, PRE)));
        assertEquals(List.of("rule-a", "rule-b", "rule-c"), names(panorama.running(DG, PRE)));
        assertFalse(calls.delete(DG, "rule-b").ok());
    }

    @Test
    void p8CreateAgainAndMoveToTheOldPlaceUnderBothUuidBehaviours() {
        for (PanBehaviour.RecreatedUuid uuid : PanBehaviour.RecreatedUuid.values()) {
            panorama.close();
            start(new PanBehaviour(BEHAVIOUR.lockStops(), BEHAVIOUR.commitCarries(), uuid, BEHAVIOUR.changeSummary(),
                    BEHAVIOUR.candidateMarks(), 64));
            signedIn();
            PanoramaSimulator.Rule stored = panorama.running(DG, PRE).get(1);
            calls.delete(DG, "rule-b");
            assertTrue(calls.set(DG, "rule-b", stored.fields()).ok());
            assertEquals(List.of("rule-a", "rule-c", "rule-b"), names(panorama.candidate(DG, PRE)));
            assertTrue(calls.move(DG, "rule-b", "before", "rule-c").ok());

            PanoramaSimulator.Rule again = panorama.candidate(DG, PRE).get(1);
            assertEquals(stored.fields(), again.fields());
            if (uuid == PanBehaviour.RecreatedUuid.THE_STORED_ONE) {
                assertEquals(stored.uuid(), again.uuid());
            } else {
                assertNotEquals(stored.uuid(), again.uuid());
            }
            assertTrue(calls.move(DG, "rule-b", "after", "rule-c").ok());
            assertEquals(List.of("rule-a", "rule-c", "rule-b"), names(panorama.candidate(DG, PRE)));
            assertFalse(calls.move(DG, "rule-b", "after", "nobody").ok());
        }
    }

    @Test
    void p9PartialCommitPublishesOurChangesAndKeepsTheOthersPending() {
        signedIn();
        assertTrue(calls.commit("svc-change", DG).body().contains("no changes to commit"));
        panorama.administrator("other-admin").set(DG, PRE, "rule-c", "<disabled>yes</disabled>");
        calls.disable(DG, "rule-a", "note");

        assertTrue(calls.commit("svc-change", DG).body().contains("<job>1</job>"));
        assertTrue(calls.job(1).body().contains("<status>ACT</status><result>PEND</result>"));
        assertFalse(disabled(panorama.running(DG, PRE), "rule-a"));
        assertTrue(calls.job(1).body().contains("<status>FIN</status><result>OK</result>"));
        assertTrue(disabled(panorama.running(DG, PRE), "rule-a"));
        assertFalse(disabled(panorama.running(DG, PRE), "rule-c"));
        assertEquals(0, panorama.pendingChanges("svc-change"));
        assertEquals(1, panorama.pendingChanges("other-admin"));
    }

    @Test
    void whetherAPartialCommitCarriesAnotherAdministratorsMoveIsASwitch() {
        for (PanBehaviour.CommitCarries carries : PanBehaviour.CommitCarries.values()) {
            panorama.close();
            start(new PanBehaviour(PanBehaviour.LockStops.NOTHING, carries, BEHAVIOUR.recreatedUuid(),
                    BEHAVIOUR.changeSummary(), BEHAVIOUR.candidateMarks(), 64));
            signedIn();
            calls.lockAdd(DG, "job 1");
            calls.disable(DG, "rule-a", "note");
            assertTrue(panorama.administrator("other-admin").move(DG, PRE, "rule-c", "before", "rule-a"),
                    "under NOTHING the lock stops nobody");
            calls.commit("svc-change", DG);
            panorama.finishJobs();
            assertEquals(carries == PanBehaviour.CommitCarries.ALSO_OTHERS_MOVES_AND_DELETES
                    ? List.of("rule-c", "rule-a", "rule-b") : List.of("rule-a", "rule-b", "rule-c"),
                    names(panorama.running(DG, PRE)));
        }
    }

    // ---- the order of a disable run, contract 6.1 ---------------------------------------------------------------

    @Test
    void aDisableRunOfContract61() {
        signedIn();
        calls.systemInfo();
        calls.pendingChanges();
        calls.changeSummary();
        calls.configLocks();
        calls.commitLocks();
        calls.lockAdd(DG, "rule change job 1");
        calls.configLocks();
        calls.candidate(rules(DG));
        calls.running(rules(DG));
        List<PanoramaSimulator.Rule> step3 = panorama.candidate(DG, PRE);
        assertTrue(calls.disable(DG, "rule-a", "note").ok());
        assertTrue(calls.disable(DG, "rule-c", "note").ok());
        calls.candidate(rules(DG));
        assertTrue(calls.commit("svc-change", DG).ok());
        calls.job(1);
        calls.job(1);
        calls.running(rules(DG));
        assertTrue(calls.lockRemove(DG).ok());

        assertEquals(List.of(PAN_KEYGEN, PAN_SYSTEM_INFO, PAN_PENDING_CHANGES, PAN_CHANGE_SUMMARY, PAN_CONFIG_LOCKS,
                PAN_COMMIT_LOCKS, PAN_LOCK_ADD, PAN_CONFIG_LOCKS, PAN_RULES_CANDIDATE, PAN_RULES_RUNNING, PAN_DISABLE,
                PAN_DISABLE, PAN_RULES_CANDIDATE, PAN_COMMIT, PAN_JOB, PAN_JOB, PAN_RULES_RUNNING, PAN_LOCK_REMOVE),
                panorama.kinds());
        assertTrue(disabled(panorama.running(DG, PRE), "rule-a") && disabled(panorama.running(DG, PRE), "rule-c"));
        assertEquals(step3.get(1), panorama.running(DG, PRE).get(1), "the untouched rule is unchanged");
        assertTrue(panorama.configLockHolder(DG).isEmpty());
        assertEquals(1, panorama.requests().get(0).number());
    }

    @Test
    void afterAFailedCommitTheLockStaysAndBothDecisionsWork() {
        signedIn();
        calls.lockAdd(DG, "job 1");
        calls.disable(DG, "rule-a", "note");
        panorama.fault(PAN_COMMIT, 1, SimFault.jobFails());
        calls.commit("svc-change", DG);
        calls.job(1);
        assertTrue(calls.job(1).body().contains("<result>FAIL</result>"));
        assertEquals("svc-change", panorama.configLockHolder(DG).orElseThrow());
        assertTrue(disabled(panorama.candidate(DG, PRE), "rule-a"));
        assertFalse(disabled(panorama.running(DG, PRE), "rule-a"));

        // commit again
        calls.commit("svc-change", DG);
        panorama.finishJobs();
        assertTrue(disabled(panorama.running(DG, PRE), "rule-a"));

        // take back
        calls.enable(DG, "rule-a");
        calls.removeDescription(DG, "rule-a");
        assertFalse(disabled(panorama.candidate(DG, PRE), "rule-a"));
    }

    // ---- one per fault ------------------------------------------------------------------------------------------

    private void disableFails(SimFault fault) {
        signedIn();
        panorama.fault(2, fault);
        assertThrows(UncheckedIOException.class, () -> calls.disable(DG, "rule-a", "note"));
        assertEquals(List.of(PAN_KEYGEN, PAN_DISABLE), panorama.kinds(), "the client sent it once");
        assertTrue(panorama.unfiredFaults().isEmpty());
    }

    @Test
    void answerLostBeforeTheChange() {
        disableFails(SimFault.lostBefore());
        assertFalse(disabled(panorama.candidate(DG, PRE), "rule-a"));
    }

    @Test
    void answerLostAfterTheChange() {
        disableFails(SimFault.lostAfter());
        assertTrue(disabled(panorama.candidate(DG, PRE), "rule-a"));
    }

    @Test
    void slowAnswerAfterTheChange() {
        signedIn();
        calls.timeout = TestTimeouts.scaled(Duration.ofSeconds(1));
        panorama.fault(2, SimFault.slow(TestTimeouts.scaled(Duration.ofSeconds(60))));
        assertThrows(UncheckedIOException.class, () -> calls.disable(DG, "rule-a", "note"));
        assertTrue(disabled(panorama.candidate(DG, PRE), "rule-a"));
    }

    @Test
    void httpErrorBeforeAndAfterTheChange() {
        signedIn();
        panorama.fault(2, SimFault.httpError(500));
        panorama.fault(3, SimFault.httpErrorAfter(502));
        assertEquals(500, calls.disable(DG, "rule-a", "note").status());
        assertFalse(disabled(panorama.candidate(DG, PRE), "rule-a"));
        assertEquals(502, calls.disable(DG, "rule-a", "note").status());
        assertTrue(disabled(panorama.candidate(DG, PRE), "rule-a"));
    }

    @Test
    void errorCodeOfTheVendor() {
        signedIn();
        panorama.fault(2, SimFault.errorCode("14", "Operation not possible"));
        assertTrue(calls.disable(DG, "rule-a", "note").body().startsWith("<response status=\"error\" code=\"14\">"));
        assertFalse(disabled(panorama.candidate(DG, PRE), "rule-a"));
    }

    @Test
    void brokenBodyBeforeAndAfterTheChange() {
        signedIn();
        panorama.fault(2, SimFault.brokenBodyBefore());
        panorama.fault(3, SimFault.brokenBodyAfter());
        assertFalse(calls.disable(DG, "rule-a", "note").body().endsWith("</response>"));
        assertFalse(disabled(panorama.candidate(DG, PRE), "rule-a"));
        assertFalse(calls.disable(DG, "rule-a", "note").body().endsWith("</response>"));
        assertTrue(disabled(panorama.candidate(DG, PRE), "rule-a"));
    }

    @Test
    void commitPartlyCarriedStillSaysOkSoOnlyTheRunningReadShowsIt() {
        signedIn();
        calls.disable(DG, "rule-a", "note");
        calls.disable(DG, "rule-b", "note");
        panorama.fault(PAN_COMMIT, 1, SimFault.jobPartly());
        calls.commit("svc-change", DG);
        calls.job(1);
        String end = calls.job(1).body();
        assertTrue(end.contains("<result>OK</result>") && end.contains("Some changes were not committed"), end);
        assertTrue(disabled(panorama.running(DG, PRE), "rule-a"));
        assertFalse(disabled(panorama.running(DG, PRE), "rule-b"));
    }

    @Test
    void commitThatNeverEnds() {
        signedIn();
        calls.disable(DG, "rule-a", "note");
        panorama.fault(PAN_COMMIT, 1, SimFault.jobNeverEnds());
        calls.commit("svc-change", DG);
        for (int poll = 0; poll < 5; poll++) {
            assertTrue(calls.job(1).body().contains("<status>ACT</status>"));
        }
        panorama.finishJobs();
        assertFalse(disabled(panorama.running(DG, PRE), "rule-a"));
    }

    @Test
    void foreignLockAndForeignEditAtAGivenRequest() {
        signedIn();
        panorama.beforeRequest(2, () -> panorama.administrator("other-admin").lock(DG));
        assertFalse(calls.lockAdd(DG, "job 1").ok());
        panorama.administrator("other-admin").unlock(DG);

        PanoramaSimulator.Administrator other = panorama.administrator("other-admin");
        List<Boolean> accepted = new ArrayList<>();
        panorama.beforeRequest(3, () -> accepted.add(other.set(DG, PRE, "rule-b", "<action>deny</action>")));
        panorama.afterRequest(4, () -> accepted.add(other.set(DG, PRE, "rule-b", "<action>drop</action>")));
        calls.candidate(rules(DG));
        assertEquals("deny", panorama.candidate(DG, PRE).get(1).text("action"));
        calls.lockAdd(DG, "job 1");
        assertEquals(List.of(true, false), accepted, "our lock stops the second edit");
        assertFalse(other.delete(DG, PRE, "rule-b"));
        assertFalse(other.replaceWithAnotherUuid(DG, PRE, "rule-b"));
    }

    @Test
    void aForeignCommitLockStopsOurCommit() {
        signedIn();
        calls.disable(DG, "rule-a", "note");
        panorama.administrator("other-admin").commitLock(DG);
        assertFalse(calls.commit("svc-change", DG).ok());
        assertFalse(disabled(panorama.running(DG, PRE), "rule-a"));
    }

    @Test
    void aNameTakenOverByAnotherUuid() {
        signedIn();
        String uuid = panorama.running(DG, PRE).get(0).uuid();
        assertTrue(panorama.administrator("other-admin").replaceWithAnotherUuid(DG, PRE, "rule-a"));
        assertNotEquals(uuid, panorama.candidate(DG, PRE).get(0).uuid());
    }

    @Test
    void anAccountWithoutWriteRightReadsAndChangesNothing() {
        assertTrue(calls.signIn("svc-read").ok());
        assertTrue(calls.candidate(rules(DG)).ok());
        for (SimCalls.Reply reply : List.of(calls.lockAdd(DG, "job"), calls.disable(DG, "rule-a", "n"),
                calls.delete(DG, "rule-a"), calls.commit("svc-read", DG))) {
            assertTrue(reply.body().contains("code=\"16\""), reply.body());
        }
        assertEquals(3, panorama.candidate(DG, PRE).size());
    }

    @Test
    void anotherCertificateEndsTheHandshakeBeforeAnyRequest() {
        signedIn();
        String first = panorama.certificate().fingerprintSha256();
        panorama.presentOtherCertificate();
        assertNotEquals(first, panorama.certificate().fingerprintSha256());
        assertThrows(UncheckedIOException.class, () -> calls.systemInfo());
        assertEquals(1, panorama.requests().size());
    }

    @Test
    void theStateSurvivesTheClient() {
        signedIn();
        calls.lockAdd(DG, "job 1");
        calls.disable(DG, "rule-a", "note");
        SimCalls restarted = new SimCalls(panorama);
        assertTrue(restarted.signIn("svc-change").ok());
        assertTrue(restarted.configLocks().body().contains("job 1"));
        assertTrue(restarted.candidate(entry(DG, "rule-a")).body().contains(">yes</disabled>"));
    }

    // ---- anything else is a violation ---------------------------------------------------------------------------

    @Test
    void everyOtherRequestIsRecordedAsAViolationAndFailsTheTest() {
        signedIn();
        calls.op("<show><devices><all/></devices></show>");
        calls.pan("type", "commit", "action", "all", "cmd", "<commit-all></commit-all>");
        calls.candidate("/config/shared/pre-rulebase/security/rules");
        calls.pan("type", "config", "action", "delete", "xpath", rules(DG));
        calls.pan("type", "config", "action", "get", "xpath", rules(DG), "key", calls.token);
        calls.send("/api/?type=op", "application/x-www-form-urlencoded", "type=op&cmd=x", Map.of("X-PAN-KEY", calls.token));
        calls.commit("other-admin", DG);
        String key = calls.token;
        calls.token = null;
        calls.pan("type", "op", "cmd", "<show><config-locks/></show>", "key", key);

        List<String> violations = panorama.takeViolations();
        assertEquals(8, violations.size(), violations.toString());
        assertEquals(8, panorama.kinds().stream().filter(kind -> kind == null).count() + 1,
                "the commit for another account has a known form and is refused when carried out");
    }

    @Test
    void anUntakenViolationFailsAtClose() {
        calls.pan("type", "export");
        assertThrows(AssertionError.class, panorama::close);
        panorama.takeViolations();
    }

    @Test
    void everyVariantOfTheUnmeasuredBehaviourStarts() {
        assertEquals(48, PanBehaviour.everyVariant(64).size());
        for (PanBehaviour variant : PanBehaviour.everyVariant(64)) {
            try (PanoramaSimulator other = new PanoramaSimulator(variant)) {
                assertTrue(other.requests().isEmpty());
            }
        }
    }
}
