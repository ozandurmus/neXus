package com.securityexpert.nexus.ui2.worker.rulechange;

import static com.securityexpert.nexus.ui2.testsupport.rulechange.RuleChangeRequestKind.*;
import static com.securityexpert.nexus.ui2.worker.rulechange.SimCalls.taskStatus;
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
import com.securityexpert.nexus.ui2.testsupport.rulechange.CheckPointSimulator;
import com.securityexpert.nexus.ui2.testsupport.rulechange.CpBehaviour;
import com.securityexpert.nexus.ui2.testsupport.rulechange.SimFault;

/** One test per Check Point request and per fault of the simulator, and the request order of contract 6.2. */
class CheckPointSimulatorTest {

    private static final String DOMAIN = "DOM-TANGO";
    private static final CpBehaviour BEHAVIOUR = new CpBehaviour(CpBehaviour.Comment.LONGER_REFUSED, 40,
            CpBehaviour.LogoutWithChanges.SESSION_AND_LOCKS_STAY);

    private CheckPointSimulator manager;
    private SimCalls calls;
    private String layer;
    private String first;
    private String second;
    private String third;

    @BeforeEach
    void start() {
        start(BEHAVIOUR);
    }

    private void start(CpBehaviour behaviour) {
        manager = new CheckPointSimulator(behaviour);
        manager.account("svc-change", SimCalls.PASSWORD, true);
        manager.account("svc-read", SimCalls.PASSWORD, false);
        manager.account("other-admin", SimCalls.PASSWORD, true);
        layer = manager.layer(DOMAIN, "Network");
        manager.policyPackage(DOMAIN, "Standard", layer);
        manager.policyPackage(DOMAIN, "Branch", layer);
        first = manager.rule(layer, "Servers", "rule-a");
        second = manager.rule(layer, "Servers", null);
        third = manager.rule(layer, null, "rule-c");
        calls = new SimCalls(manager);
    }

    @AfterEach
    void noRequestOutsideTheContract() {
        manager.close();
    }

    private void signedIn() {
        assertEquals(200, calls.login("svc-change", DOMAIN, false).status());
    }

    private static boolean enabled(List<CheckPointSimulator.Rule> rules, String uid) {
        return rules.stream().filter(rule -> rule.uid().equals(uid)).findFirst().orElseThrow().enabled();
    }

    private static List<String> uids(List<CheckPointSimulator.Rule> rules) {
        return rules.stream().map(CheckPointSimulator.Rule::uid).toList();
    }

    private static String lockOf(SimCalls.Reply rule) {
        return (String) ((Map<?, ?>) rule.json().get("meta-info")).get("lock");
    }

    // ---- one per request ----------------------------------------------------------------------------------------

    @Test
    void c1LoginAndLogout() {
        signedIn();
        assertEquals("job-1", manager.sessions().get(0).name());
        assertEquals(200, calls.cp("logout").status());
        assertEquals(401, calls.showRule(layer, first).status());
        assertTrue(manager.sessions().isEmpty());
        calls.token = null;
        SimCalls.Reply wrong = calls.cp("login", "user", "svc-change", "password", "wrong", "domain", DOMAIN, "read-only",
                false, "continue-last-session", false, "session-name", "n", "session-description", "d");
        assertEquals("err_login_failed", wrong.json().get("code"));
    }

    @Test
    void aReadOnlyLoginWithAFieldOfAWriteLoginIsRefused() {
        for (String field : List.of("continue-last-session", "session-name", "session-description", "session-comments")) {
            Object value = field.equals("continue-last-session") ? (Object) false : "n";
            SimCalls.Reply reply = calls.cp("login", "user", "svc-change", "password", SimCalls.PASSWORD, "domain",
                    DOMAIN, "read-only", true, field, value);
            assertEquals(400, reply.status(), field);
            assertEquals("generic_err_invalid_parameter", reply.json().get("code"), field);
        }
        assertTrue(manager.sessions().isEmpty());
    }

    @Test
    void whatALogoutDoesWithUnpublishedChangesIsASwitch() {
        for (CpBehaviour.LogoutWithChanges logout : CpBehaviour.LogoutWithChanges.values()) {
            manager.close();
            start(new CpBehaviour(BEHAVIOUR.comment(), 40, logout));
            signedIn();
            calls.disableRule(layer, first, "note");
            calls.cp("logout");
            boolean stays = logout == CpBehaviour.LogoutWithChanges.SESSION_AND_LOCKS_STAY;
            assertEquals(stays, manager.locked(first));
            assertEquals(stays, !enabled(manager.candidate(layer), first));
            assertTrue(enabled(manager.running(layer), first));
        }
    }

    @Test
    void c2ShowsOneRuleWithItsLockState() {
        signedIn();
        SimCalls.Reply rule = calls.showRule(layer, first);
        assertEquals(first, rule.json().get("uid"));
        assertEquals(layer, rule.json().get("layer"));
        assertEquals("unlocked", lockOf(rule));
        assertEquals("Accept", ((Map<?, ?>) rule.json().get("action")).get("name"));
        calls.disableRule(layer, first, "note");
        assertEquals("locked by current session", lockOf(calls.showRule(layer, first)));
        manager.administrator("other-admin", DOMAIN).lock(second);
        assertEquals("locked by other session", lockOf(calls.showRule(layer, second)));
        assertEquals(404, calls.showRule(layer, "no-such-uid").status());
    }

    @Test
    void c2ShowsTheRulebaseWithSectionsAndPagesOf500() {
        for (int i = 0; i < 500; i++) {
            manager.rule(layer, null, "bulk-" + i);
        }
        signedIn();
        Map<String, Object> page = calls.showRulebase(layer, 0).json();
        assertEquals(503L, page.get("total"));
        assertEquals(500L, page.get("to"));
        Map<?, ?> section = (Map<?, ?>) ((List<?>) page.get("rulebase")).get(0);
        assertEquals("access-section", section.get("type"));
        assertEquals("Servers", section.get("name"));
        assertEquals(2, ((List<?>) section.get("rulebase")).size());
        assertEquals(3, ((List<?>) calls.showRulebase(layer, 500).json().get("rulebase")).size());
    }

    @Test
    void c2ShowsThePackagesThatShareALayer() {
        signedIn();
        for (String name : List.of("Standard", "Branch")) {
            List<?> layers = (List<?>) calls.cp("show-package", "name", name).json().get("access-layers");
            assertEquals(layer, ((Map<?, ?>) layers.get(0)).get("uid"));
        }
        assertEquals(404, calls.cp("show-package", "name", "Missing").status());
    }

    @Test
    void c2ShowTaskAndC7Publish() {
        signedIn();
        calls.disableRule(layer, first, "note");
        Object task = calls.cp("publish").json().get("task-id");
        assertEquals("in progress", taskStatus(calls.showTask(task)));
        assertTrue(enabled(manager.running(layer), first));
        assertEquals("succeeded", taskStatus(calls.showTask(task)));
        assertFalse(enabled(manager.running(layer), first));
        assertEquals(0, manager.sessions().get(0).changes());
        assertFalse(manager.locked(first));
        assertEquals(404, calls.showTask("no-such-task").status());
    }

    @Test
    void c3DisableIsSeenByTheOwnSessionOnlyUntilPublished() {
        signedIn();
        assertEquals(false, calls.disableRule(layer, first, "note").json().get("enabled"));
        assertTrue(enabled(manager.running(layer), first));
        assertFalse(enabled(manager.candidate(layer), first));
        SimCalls reader = new SimCalls(manager);
        reader.login("svc-read", DOMAIN, true);
        assertEquals(true, reader.showRule(layer, first).json().get("enabled"));
        assertEquals("locked by other session", lockOf(reader.showRule(layer, first)));
    }

    @Test
    void c4EnableWithTheOldComment() {
        manager.comment(layer, first, "old words");
        signedIn();
        calls.disableRule(layer, first, "note");
        SimCalls.Reply reply = calls.cp("set-access-rule", "layer", layer, "uid", first, "enabled", true, "comments",
                "old words");
        assertEquals(true, reply.json().get("enabled"));
        assertEquals("old words", manager.candidate(layer).get(0).comments());
        assertEquals(List.of(CP_LOGIN, CP_DISABLE, CP_ENABLE), manager.kinds());
    }

    @Test
    void c5DeleteByLayerAndUid() {
        signedIn();
        assertEquals("OK", calls.cp("delete-access-rule", "layer", layer, "uid", second).json().get("message"));
        assertEquals(List.of(first, third), uids(manager.candidate(layer)));
        assertEquals(3, manager.running(layer).size());
        assertEquals(404, calls.cp("delete-access-rule", "layer", layer, "uid", second).status());
    }

    @Test
    void c6AddAgainBesideANeighbourGetsANewUid() {
        CheckPointSimulator.Rule stored = manager.running(layer).get(1);
        signedIn();
        calls.cp("delete-access-rule", "layer", layer, "uid", second);
        SimCalls.Reply added = calls.cp("add-access-rule", "layer", layer, "position", Map.of("below", first), "source",
                stored.source(), "destination", stored.destination(), "service", stored.service(), "action", stored.action(),
                "enabled", false, "comments", "back");
        assertEquals(200, added.status(), added.body());
        String uid = (String) added.json().get("uid");
        assertNotEquals(second, uid);
        assertEquals(List.of(first, uid, third), uids(manager.candidate(layer)));
        assertEquals(stored.source(), manager.candidate(layer).get(1).source());
        assertEquals("Servers", manager.candidate(layer).get(1).section());
        assertEquals(200, calls.cp("add-access-rule", "layer", layer, "position", Map.of("above", first)).status());
        assertEquals(404, calls.cp("add-access-rule", "layer", layer, "position", Map.of("above", second)).status());
    }

    @Test
    void c7DiscardThrowsAwayTheOwnSessionOnly() {
        CheckPointSimulator.Administrator other = manager.administrator("other-admin", DOMAIN);
        assertTrue(other.set(layer, third, false, "theirs"));
        signedIn();
        calls.disableRule(layer, first, "note");
        SimCalls.Reply reply = calls.cp("discard");
        assertEquals(1L, reply.json().get("number-of-discarded-changes"));
        assertTrue(enabled(manager.candidate(layer), first));
        assertFalse(enabled(manager.candidate(layer), third));
        assertFalse(manager.locked(first));
        assertTrue(manager.locked(third));
    }

    @Test
    void theCommentLimitHasEveryBehaviour() {
        String longText = "x".repeat(41);
        for (CpBehaviour.Comment comment : CpBehaviour.Comment.values()) {
            manager.close();
            start(new CpBehaviour(comment, 40, BEHAVIOUR.logoutWithChanges()));
            signedIn();
            SimCalls.Reply reply = calls.disableRule(layer, first, longText);
            if (comment == CpBehaviour.Comment.LONGER_REFUSED) {
                assertEquals(400, reply.status());
            } else {
                assertEquals(comment == CpBehaviour.Comment.ANY_LENGTH ? 41 : 40,
                        manager.candidate(layer).get(0).comments().length());
            }
        }
        assertEquals(6, CpBehaviour.everyVariant(40).size());
    }

    @Test
    void aRuleThatOpensAnInlineLayerSaysSo() {
        String inner = manager.layer(DOMAIN, "Inner");
        manager.inlineLayer(layer, first, inner);
        signedIn();
        assertEquals(inner, calls.showRule(layer, first).json().get("inline-layer"));
    }

    // ---- the order of a disable run, contract 6.2 ---------------------------------------------------------------

    @Test
    void aDisableRunOfContract62() {
        signedIn();
        calls.cp("show-package", "name", "Standard");
        calls.showRulebase(layer, 0);
        for (String uid : List.of(first, third)) {
            assertEquals("unlocked", lockOf(calls.showRule(layer, uid)));
            assertEquals(200, calls.disableRule(layer, uid, "note").status());
        }
        Object task = calls.cp("publish").json().get("task-id");
        calls.showTask(task);
        assertEquals("succeeded", taskStatus(calls.showTask(task)));
        calls.cp("logout");
        calls.login("svc-change", DOMAIN, true);
        assertEquals(false, calls.showRule(layer, first).json().get("enabled"));
        assertEquals(false, calls.showRule(layer, third).json().get("enabled"));
        calls.cp("logout");

        assertEquals(List.of(CP_LOGIN, CP_SHOW_PACKAGE, CP_SHOW_RULEBASE, CP_SHOW_RULE, CP_DISABLE, CP_SHOW_RULE,
                CP_DISABLE, CP_PUBLISH, CP_SHOW_TASK, CP_SHOW_TASK, CP_LOGOUT, CP_LOGIN, CP_SHOW_RULE, CP_SHOW_RULE,
                CP_LOGOUT), manager.kinds());
        assertTrue(enabled(manager.running(layer), second));
        assertTrue(manager.sessions().isEmpty());
    }

    // ---- one per fault ------------------------------------------------------------------------------------------

    private void disableFails(SimFault fault) {
        signedIn();
        manager.fault(2, fault);
        assertThrows(UncheckedIOException.class, () -> calls.disableRule(layer, first, "note"));
        assertEquals(List.of(CP_LOGIN, CP_DISABLE), manager.kinds(), "the client sent it once");
    }

    @Test
    void answerLostBeforeTheChange() {
        disableFails(SimFault.lostBefore());
        assertTrue(enabled(manager.candidate(layer), first));
    }

    @Test
    void answerLostAfterTheChange() {
        disableFails(SimFault.lostAfter());
        assertFalse(enabled(manager.candidate(layer), first));
    }

    @Test
    void slowAnswerAfterTheChange() {
        signedIn();
        calls.timeout = TestTimeouts.scaled(Duration.ofSeconds(1));
        manager.fault(2, SimFault.slow(TestTimeouts.scaled(Duration.ofSeconds(60))));
        assertThrows(UncheckedIOException.class, () -> calls.disableRule(layer, first, "note"));
        assertFalse(enabled(manager.candidate(layer), first));
    }

    @Test
    void httpErrorsAndTooManyLogins() {
        for (int number = 1; number <= 3; number++) {
            manager.fault(number, SimFault.httpError(429));
            assertEquals("err_too_many_requests", calls.login("svc-change", DOMAIN, false).json().get("code"));
        }
        signedIn();
        manager.fault(5, SimFault.httpErrorAfter(500));
        assertEquals(500, calls.disableRule(layer, first, "note").status());
        assertFalse(enabled(manager.candidate(layer), first));
    }

    @Test
    void errorCodeAndBrokenBody() {
        signedIn();
        manager.fault(2, SimFault.errorCode("generic_err_object_locked", "locked"));
        manager.fault(3, SimFault.brokenBodyBefore());
        manager.fault(4, SimFault.brokenBodyAfter());
        assertEquals("generic_err_object_locked", calls.disableRule(layer, first, "note").json().get("code"));
        SimCalls.Reply before = calls.disableRule(layer, first, "note");
        assertThrows(IllegalArgumentException.class, before::json);
        assertTrue(enabled(manager.candidate(layer), first));
        SimCalls.Reply after = calls.disableRule(layer, first, "note");
        assertThrows(RuntimeException.class, after::json);
        assertFalse(enabled(manager.candidate(layer), first));
    }

    private Object publishWith(SimFault fault) {
        signedIn();
        calls.disableRule(layer, first, "note");
        calls.disableRule(layer, third, "note");
        manager.fault(4, fault);
        return calls.cp("publish").json().get("task-id");
    }

    @Test
    void publishThatFailsKeepsTheChangesInTheSession() {
        Object task = publishWith(SimFault.jobFails());
        calls.showTask(task);
        assertEquals("failed", taskStatus(calls.showTask(task)));
        assertEquals(2, manager.sessions().get(0).changes());
        assertTrue(enabled(manager.running(layer), first));
        calls.cp("discard");
        assertTrue(enabled(manager.candidate(layer), first));
    }

    @Test
    void publishThatSucceedsInPart() {
        Object task = publishWith(SimFault.jobPartly());
        calls.showTask(task);
        assertEquals("partially succeeded", taskStatus(calls.showTask(task)));
        assertFalse(enabled(manager.running(layer), first));
        assertTrue(enabled(manager.running(layer), third));
    }

    @Test
    void publishThatNeverEnds() {
        Object task = publishWith(SimFault.jobNeverEnds());
        for (int poll = 0; poll < 5; poll++) {
            assertEquals("in progress", taskStatus(calls.showTask(task)));
        }
        manager.finishTasks();
        assertTrue(enabled(manager.running(layer), first));
    }

    @Test
    void foreignLockAndForeignEditAtAGivenRequest() {
        CheckPointSimulator.Administrator other = manager.administrator("other-admin", DOMAIN);
        signedIn();
        List<Boolean> accepted = new ArrayList<>();
        manager.beforeRequest(2, () -> accepted.add(other.lock(first)));
        SimCalls.Reply refused = calls.disableRule(layer, first, "note");
        assertEquals(409, refused.status());
        assertEquals("generic_err_object_locked", refused.json().get("code"));

        manager.beforeRequest(3, () -> {
            accepted.add(other.set(layer, third, false, "theirs"));
            other.publish();
        });
        assertEquals(false, calls.showRule(layer, third).json().get("enabled"));
        calls.disableRule(layer, second, "note");
        accepted.add(other.set(layer, second, false, "theirs"));
        accepted.add(other.delete(layer, second));
        assertEquals(List.of(true, true, false, false), accepted);
    }

    @Test
    void anAccountWithoutWriteRightReadsAndChangesNothing() {
        assertEquals(200, calls.login("svc-read", DOMAIN, false).status());
        assertEquals(200, calls.showRule(layer, first).status());
        for (SimCalls.Reply reply : List.of(calls.disableRule(layer, first, "n"),
                calls.cp("delete-access-rule", "layer", layer, "uid", first), calls.cp("publish"), calls.cp("discard"))) {
            assertEquals("err_forbidden", reply.json().get("code"));
        }
        calls.login("svc-change", DOMAIN, true);
        assertEquals(403, calls.disableRule(layer, first, "n").status(), "a read-only session changes nothing either");
        assertTrue(enabled(manager.candidate(layer), first));
    }

    @Test
    void anotherCertificateEndsTheHandshakeBeforeThePasswordIsSent() {
        manager.presentOtherCertificate();
        assertThrows(UncheckedIOException.class, () -> calls.login("svc-change", DOMAIN, false));
        assertTrue(manager.requests().isEmpty());
    }

    @Test
    void theStateSurvivesTheClient() {
        signedIn();
        calls.disableRule(layer, first, "note");
        Object task = calls.cp("publish").json().get("task-id");
        SimCalls restarted = new SimCalls(manager);
        restarted.login("svc-change", DOMAIN, true);
        assertEquals("succeeded", taskStatus(restarted.showTask(task)));
        assertEquals(false, restarted.showRule(layer, first).json().get("enabled"));
    }

    // ---- anything else is a violation ---------------------------------------------------------------------------

    @Test
    void everyOtherRequestIsRecordedAsAViolation() {
        calls.cp("login", "user", "svc-change", "password", SimCalls.PASSWORD, "domain", DOMAIN, "read-only", false,
                "continue-last-session", true, "session-name", "n", "session-description", "d");
        signedIn();
        calls.cp("install-policy", "policy-package", "Standard");
        calls.cp("set-access-rule", "layer", layer, "uid", first, "enabled", false, "comments", "n", "action", "Drop");
        calls.cp("add-access-rule", "layer", layer, "position", "top");
        calls.cp("add-access-rule", "layer", layer, "position", Map.of("below", first), "uid", second);
        calls.cp("discard", "uid", "another-session");
        calls.cp("show-access-rulebase", "uid", layer, "limit", 100, "offset", 0, "details-level", "standard");

        assertEquals(7, manager.takeViolations().size());
        assertEquals(3, manager.running(layer).size());
    }
}
