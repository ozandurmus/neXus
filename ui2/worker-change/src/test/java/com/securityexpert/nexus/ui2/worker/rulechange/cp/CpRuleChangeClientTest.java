package com.securityexpert.nexus.ui2.worker.rulechange.cp;

import static com.securityexpert.nexus.ui2.testsupport.rulechange.RuleChangeRequestKind.*;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.http.HttpRequest;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.Flow;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Function;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.capability.CanonicalCommandKey;
import com.securityexpert.nexus.ui2.capability.GateRegistryFixtureLoader;
import com.securityexpert.nexus.ui2.capability.GateRegistryPort;
import com.securityexpert.nexus.ui2.capability.GateRow;
import com.securityexpert.nexus.ui2.capability.SignOffState;
import com.securityexpert.nexus.ui2.persistence.rulechange.RuleChangeSettingsRepository.Acceptance;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeLock;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeRequestLine;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeVendor;
import com.securityexpert.nexus.ui2.testsupport.TestTimeouts;
import com.securityexpert.nexus.ui2.testsupport.rulechange.CheckPointSimulator;
import com.securityexpert.nexus.ui2.testsupport.rulechange.CpBehaviour;
import com.securityexpert.nexus.ui2.testsupport.rulechange.RuleChangeRequestKind;
import com.securityexpert.nexus.ui2.testsupport.rulechange.SimFault;
import com.securityexpert.nexus.ui2.testsupport.rulechange.SimulatedManager;
import com.securityexpert.nexus.ui2.worker.rulechange.ManagerCertificateTrust;
import com.securityexpert.nexus.ui2.worker.rulechange.RuleChangeRequestGate;

/** The product's Check Point client against the simulator. The gate rows are made up inside this test, except where one says shipped. */
class CpRuleChangeClientTest {

    private static final String DOMAIN = "DOM-TANGO";
    /** Built at run time; nothing secret-shaped is in the source. */
    private static final String PASSWORD = "p-" + UUID.randomUUID();

    private static final class Stored implements RuleChangeRequestGate.Switches {
        volatile boolean vendor = true;

        @Override
        public boolean vendorEnabled(RuleChangeVendor v) {
            return vendor;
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
    }

    private static GateRegistryPort rowsOfThisTest() {
        Map<String, GateRow> rows = new HashMap<>();
        for (RuleChangeRequestLine line : RuleChangeRequestLine.values()) {
            rows.put(line.gateId(), new GateRow(line.gateId(), line.vendor().value(), line.platformRoleScope(),
                    RuleChangeRequestLine.SHELL_CONTEXT, line.transportKind(), line.gateId(), line.actionClass(),
                    SignOffState.SIGNED_OFF, 60, "none", "test", "test", "test", "test", List.of(), "test"));
        }
        return (CanonicalCommandKey key) -> rows.containsKey(key.commandKey())
                ? List.of(rows.get(key.commandKey())) : List.of();
    }

    private final Stored switches = new Stored();
    private final List<Duration> pauses = new ArrayList<>();
    private CheckPointSimulator manager;
    private String layer;
    private String first;
    private String second;
    private String third;
    private volatile String acceptedFingerprint;
    private volatile boolean pinQuestionFails;
    private final AtomicInteger pinQuestions = new AtomicInteger();
    /** The clock of {@link #clockedClient()}: time passes only where a test says so. */
    private final AtomicLong nanos = new AtomicLong();

    @BeforeEach
    void start() {
        start(new CpBehaviour(CpBehaviour.Comment.ANY_LENGTH, 40, CpBehaviour.LogoutWithChanges.SESSION_AND_LOCKS_STAY));
    }

    private void start(CpBehaviour behaviour) {
        manager = new CheckPointSimulator(behaviour);
        manager.account("svc-change", PASSWORD, true);
        manager.account("svc-read", PASSWORD, false);
        layer = manager.layer(DOMAIN, "Network");
        manager.policyPackage(DOMAIN, "Standard", layer);
        manager.policyPackage(DOMAIN, "Branch", layer);
        first = manager.rule(layer, "Servers", "rule-a");
        second = manager.rule(layer, "Servers", null);
        third = manager.rule(layer, null, "rule-c");
        acceptedFingerprint = manager.certificate().fingerprintSha256();
    }

    @AfterEach
    void noRequestOutsideTheContract() {
        manager.close();
    }

    private ManagerCertificateTrust trust() {
        return new ManagerCertificateTrust((id, shown, actor) -> {
            pinQuestions.incrementAndGet();
            if (pinQuestionFails) {
                throw new IllegalStateException("no database");
            }
            return acceptedFingerprint == null ? Acceptance.NOT_ACCEPTED
                    : acceptedFingerprint.equals(shown.fingerprintSha256()) ? Acceptance.ACCEPTED : Acceptance.CHANGED;
        });
    }

    private CpRuleChangeClient client(GateRegistryPort gates, String domain, CpRuleChangeClient.Timeouts timeouts) {
        var gate = new RuleChangeRequestGate(new RuleChangeLock(true), switches, gates);
        var scope = new RuleChangeRequestGate.Scope(RuleChangeVendor.CHECK_POINT, "manager-1", domain, "cred-1");
        return new CpRuleChangeClient(gate, trust(), scope, manager.host(), manager.port(), timeouts, pauses::add);
    }

    private CpRuleChangeClient client() {
        Duration bound = TestTimeouts.scaled(Duration.ofSeconds(10));
        return client(rowsOfThisTest(), DOMAIN, new CpRuleChangeClient.Timeouts(bound, bound, bound));
    }

    /** A client of a manager that keeps connections open, with a clock of this test. */
    private CpRuleChangeClient clockedClient(Duration change) {
        manager.keepConnections();
        var gate = new RuleChangeRequestGate(new RuleChangeLock(true), switches, rowsOfThisTest());
        var scope = new RuleChangeRequestGate.Scope(RuleChangeVendor.CHECK_POINT, "manager-1", DOMAIN, "cred-1");
        Duration bound = TestTimeouts.scaled(Duration.ofSeconds(10));
        return new CpRuleChangeClient(gate, trust(), scope, manager.host(), manager.port(),
                new CpRuleChangeClient.Timeouts(bound, bound, change), pauses::add, nanos::get);
    }

    private CpRuleChangeClient clockedClient() {
        return clockedClient(TestTimeouts.scaled(Duration.ofSeconds(10)));
    }

    private static <T> T accepted(CpResult<T> result) {
        return result.accepted().orElseThrow(() -> new AssertionError("not accepted: " + result));
    }

    private static CpResult.Refused<?> refused(CpResult<?> result) {
        return assertInstanceOf(CpResult.Refused.class, result);
    }

    private static CpResult<CpSession> signIn(CpRuleChangeClient client, String account, boolean readOnly) {
        return client.login(account, PASSWORD.toCharArray(), "job-1", "rule change job 1", readOnly);
    }

    private static CpSession signedIn(CpRuleChangeClient client) {
        return accepted(signIn(client, "svc-change", false));
    }

    private long count(RuleChangeRequestKind kind) {
        return manager.kinds().stream().filter(kind::equals).count();
    }

    private static CpTask untilEnded(CpRuleChangeClient client, CpSession session, String taskId) {
        CpTask task = accepted(client.showTask(session, taskId));
        for (int i = 0; i < 5 && !task.ended(); i++) {
            task = accepted(client.showTask(session, taskId));
        }
        return task;
    }

    private CheckPointSimulator.Rule published(String uid) {
        return manager.running(layer).stream().filter(rule -> rule.uid().equals(uid)).findFirst().orElseThrow();
    }

    // ---- the gate and the certificate ---------------------------------------------------------------------------

    @Test
    void withoutTheRuleChangeRowsEveryRequestIsRefusedAndNothingLeaves() {
        List<GateRow> committed = GateRegistryFixtureLoader.loadFromStream(
                CpRuleChangeClientTest.class.getResourceAsStream("/capabilities/gate_registry_fixture.yaml"));
        GateRegistryPort repository = key -> committed.stream()
                .filter(row -> row.key().equals(key) && !row.gateId().startsWith("rule_change_")).toList();
        Duration bound = TestTimeouts.scaled(Duration.ofSeconds(10));
        CpRuleChangeClient client = client(repository, DOMAIN, new CpRuleChangeClient.Timeouts(bound, bound, bound));
        CpSession session = new CpSession("not-a-session", false, null);
        CpStoredRule copy = CpStoredRule.parse("{\"uid\":\"u\",\"layer\":\"" + layer
                + "\",\"source\":[],\"destination\":[],\"service\":[],\"action\":\"a\",\"enabled\":true}").orElseThrow();
        List<CpResult<?>> all = List.of(
                signIn(client, "svc-change", false),
                signIn(client, "svc-change", true),
                client.logout(session),
                client.showAccessRule(session, layer, first),
                client.showAccessRulebase(session, layer, 0),
                client.showPackage(session, "Standard"),
                client.showTask(session, "task"),
                client.disableRule(session, layer, first, "note"),
                client.enableRule(session, layer, first, "note"),
                client.deleteRule(session, layer, first),
                client.addRule(session, layer, CpPosition.below(second), copy),
                client.publish(session),
                client.discard(session));
        for (CpResult<?> result : all) {
            assertEquals("COMMAND_GATE_UNAVAILABLE", refused(result).code());
            assertFalse(refused(result).sent());
        }
        assertEquals(List.of(), manager.requests());
    }

    @Test
    void theShippedRowsLetTheSignInReachTheManager() {
        List<GateRow> committed = GateRegistryFixtureLoader.loadFromStream(
                CpRuleChangeClientTest.class.getResourceAsStream("/capabilities/gate_registry_fixture.yaml"));
        Duration bound = TestTimeouts.scaled(Duration.ofSeconds(10));
        CpRuleChangeClient client = client(key -> committed.stream().filter(row -> row.key().equals(key)).toList(),
                DOMAIN, new CpRuleChangeClient.Timeouts(bound, bound, bound));

        signedIn(client);

        assertEquals(List.of(CP_LOGIN), manager.kinds());
    }

    @Test
    void aCertificateThatIsNotAcceptedOrChangedEndsTheHandshakeBeforeAnythingIsSent() {
        CpRuleChangeClient client = client();
        String accepted = acceptedFingerprint;
        acceptedFingerprint = null;
        CpResult.Refused<?> none = refused(signIn(client, "svc-change", false));
        assertEquals("MANAGER_CERTIFICATE_NOT_ACCEPTED", none.code());
        assertFalse(none.sent());
        assertEquals(List.of(), manager.requests());

        acceptedFingerprint = accepted;
        CpSession session = signedIn(client);
        manager.presentOtherCertificate();
        CpResult.Refused<?> changed = refused(client.disableRule(session, layer, first, "note"));
        assertEquals("MANAGER_CERTIFICATE_CHANGED", changed.code());
        assertFalse(changed.sent());
        assertEquals(List.of(CP_LOGIN), manager.kinds());
    }

    // ---- the kept connection ------------------------------------------------------------------------------------

    @Test
    void theRequestsOfAClientShareOneConnectionAndThePinIsAskedForEach() {
        try (CpRuleChangeClient client = clockedClient()) {
            CpSession session = signedIn(client);
            accepted(client.showAccessRule(session, layer, first));
            accepted(client.disableRule(session, layer, first, "job"));
            accepted(client.showAccessRule(session, layer, first));
            accepted(client.logout(session));

            assertEquals(1, manager.connectionsOpened());
            assertEquals(5, manager.requests().size());
            // Once in the handshake and once before each later request.
            assertEquals(5, pinQuestions.get());
        }
    }

    @Test
    void anotherClientHasAConnectionOfItsOwn() {
        try (CpRuleChangeClient one = clockedClient(); CpRuleChangeClient other = clockedClient()) {
            signedIn(one);
            signedIn(other);
            assertEquals(2, manager.connectionsOpened());
        }
    }

    @Test
    void aPinWithdrawnOrChangedBetweenTwoRequestsSendsNothing() {
        try (CpRuleChangeClient client = clockedClient()) {
            String accepted = acceptedFingerprint;
            CpSession session = signedIn(client);
            acceptedFingerprint = null;
            CpResult.Refused<?> none = refused(client.disableRule(session, layer, first, "note"));
            assertEquals("MANAGER_CERTIFICATE_NOT_ACCEPTED", none.code());
            assertFalse(none.sent());

            acceptedFingerprint = accepted;
            accepted(client.showAccessRule(session, layer, first));
            assertEquals(2, manager.connectionsOpened(), "the refused connection was dropped");

            acceptedFingerprint = "another";
            CpResult.Refused<?> changed = refused(client.disableRule(session, layer, first, "note"));
            assertEquals("MANAGER_CERTIFICATE_CHANGED", changed.code());
            assertFalse(changed.sent());
            assertEquals(List.of(CP_LOGIN, CP_SHOW_RULE), manager.kinds());
        }
    }

    @Test
    void aPinQuestionThatFailsSendsNothing() {
        try (CpRuleChangeClient client = clockedClient()) {
            CpSession session = signedIn(client);
            pinQuestionFails = true;
            CpResult.Refused<?> result = refused(client.disableRule(session, layer, first, "note"));
            assertEquals("TLS_REFUSED", result.code());
            assertFalse(result.sent());
            assertEquals(List.of(CP_LOGIN), manager.kinds());

            // As at a handshake that cannot ask.
            assertEquals(result.code(), refused(client.showAccessRule(session, layer, first)).code());
            assertEquals(List.of(CP_LOGIN), manager.kinds());
        }
    }

    @Test
    void aConnectionIdleLongerThanTheLimitIsNotUsedAgain() {
        try (CpRuleChangeClient client = clockedClient()) {
            CpSession session = signedIn(client);
            nanos.addAndGet(CpRuleChangeClient.IDLE_LIMIT.toNanos());
            accepted(client.showAccessRule(session, layer, first));
            assertEquals(1, manager.connectionsOpened());
            nanos.addAndGet(CpRuleChangeClient.IDLE_LIMIT.toNanos() + 1);
            accepted(client.showAccessRule(session, layer, first));
            assertEquals(2, manager.connectionsOpened());
        }
    }

    @Test
    void aWriteWhoseKeptConnectionIsClosedIsSentOnceAndTheNextUsesANewOne() {
        for (SimFault fault : List.of(SimFault.lostBefore(), SimFault.lostAfter())) {
            manager.close();
            start();
            try (CpRuleChangeClient client = clockedClient()) {
                CpSession session = signedIn(client);
                manager.fault(CP_DISABLE, 1, fault);
                CpResult<CpRuleChangeClient.Changed> result = client.disableRule(session, layer, first, "job");
                assertEquals("ANSWER_LOST", assertInstanceOf(CpResult.Unclear.class, result).reason());
                assertEquals(1, count(CP_DISABLE), fault.type().name());
                assertEquals(1, manager.connectionsOpened(), "it was sent on the connection of the sign-in");

                accepted(client.showAccessRule(session, layer, first));
                assertEquals(2, manager.connectionsOpened());
                assertEquals(1, count(CP_DISABLE), fault.type().name());
            }
        }
    }

    @Test
    void afterATimeoutTheNextRequestOpensANewConnection() {
        try (CpRuleChangeClient client = clockedClient(TestTimeouts.scaled(Duration.ofSeconds(2)))) {
            CpSession session = signedIn(client);
            manager.fault(CP_DISABLE, 1, SimFault.slow(TestTimeouts.scaled(Duration.ofSeconds(20))));
            assertInstanceOf(CpResult.Unclear.class, client.disableRule(session, layer, first, "job"));
            accepted(client.showAccessRule(session, layer, first));
            assertEquals(2, manager.connectionsOpened());
            assertEquals(1, count(CP_DISABLE));
        }
    }

    @Test
    void closingEndsTheConnectionAndALaterRequestOpensAnother() throws InterruptedException {
        CpRuleChangeClient client = clockedClient();
        CpSession session = signedIn(client);
        client.close();
        client.close();
        long until = System.nanoTime() + Duration.ofSeconds(10).toNanos();
        while (manager.connectionsOpen() > 0 && System.nanoTime() < until) {
            Thread.sleep(20);
        }
        assertEquals(0, manager.connectionsOpen());
        accepted(client.showAccessRule(session, layer, first));
        assertEquals(2, manager.connectionsOpened());
        client.close();
    }

    @Test
    void aBodyIsReadOnceSoNoRequestCanBeRepeated() {
        HttpRequest.BodyPublisher body = CpRuleChangeClient.once(HttpRequest.BodyPublishers.ofString("{}"));
        assertEquals(2, body.contentLength());
        List<String> first = new ArrayList<>();
        List<String> again = new ArrayList<>();
        body.subscribe(listening(first));
        body.subscribe(listening(again));
        assertEquals(List.of("next", "complete"), first);
        assertEquals(List.of("error"), again);
    }

    private static Flow.Subscriber<ByteBuffer> listening(List<String> heard) {
        return new Flow.Subscriber<>() {
            @Override
            public void onSubscribe(Flow.Subscription subscription) {
                subscription.request(Long.MAX_VALUE);
            }

            @Override
            public void onNext(ByteBuffer item) {
                heard.add("next");
            }

            @Override
            public void onError(Throwable error) {
                heard.add("error");
            }

            @Override
            public void onComplete() {
                heard.add("complete");
            }
        };
    }

    @Test
    void theGlobalDomainIsNeverSignedInTo() {
        Duration bound = TestTimeouts.scaled(Duration.ofSeconds(10));
        CpRuleChangeClient client =
                client(rowsOfThisTest(), "Global", new CpRuleChangeClient.Timeouts(bound, bound, bound));
        assertEquals("GLOBAL_DOMAIN_REFUSED", refused(signIn(client, "svc-change", false)).code());
        assertEquals(List.of(), manager.requests());
    }

    // ---- the flow -----------------------------------------------------------------------------------------------

    @Test
    void disablePublishAndProofByANewReadOnlySession() {
        CpRuleChangeClient client = client();
        CpSession session = signedIn(client);
        CpRule before = accepted(client.showAccessRule(session, layer, first));
        assertTrue(before.enabled());
        assertEquals("rule-a", before.name());
        assertEquals(CpLockState.UNLOCKED, before.lock());

        String comment = "old words\nDisabled by Overwatch job 1\r\nthird \"line\" \\ end";
        CpRule written = accepted(client.disableRule(session, layer, first, comment)).rule();
        assertFalse(written.enabled());
        assertEquals(comment, written.comments());
        assertEquals(CpLockState.LOCKED_BY_CURRENT_SESSION, written.lock());
        assertEquals(before.contentDigest(), written.contentDigest());

        CpTask task = untilEnded(client, session, accepted(client.publish(session)));
        assertEquals(CpTask.State.SUCCEEDED, task.state());
        accepted(client.logout(session));

        CpSession proof = accepted(signIn(client, "svc-change", true));
        CpRule after = accepted(client.showAccessRule(proof, layer, first));
        assertFalse(after.enabled());
        assertEquals(comment, after.comments());
        assertEquals(before.contentDigest(), after.contentDigest());
        assertEquals(comment, published(first).comments());
        accepted(client.logout(proof));

        for (SimulatedManager.Request request : manager.requests()) {
            assertEquals(request.kind() != CP_LOGIN, request.headers().containsKey("x-chkp-sid"), request.path());
            assertFalse(request.body().contains(session.sid()), request.path());
        }
        assertEquals(1, count(CP_DISABLE));
        assertEquals(1, count(CP_PUBLISH));
    }

    @Test
    void enableAgainWritesTheOldComment() {
        manager.comment(layer, first, "before the job");
        CpRuleChangeClient client = client();
        CpSession session = signedIn(client);
        accepted(client.disableRule(session, layer, first, "job"));
        CpRule enabled = accepted(client.enableRule(session, layer, first, "before the job")).rule();
        assertTrue(enabled.enabled());
        assertEquals("before the job", enabled.comments());
    }

    @Test
    void aDeletedRuleIsCreatedAgainFromItsStoredCopyAtItsPlace() {
        CpRuleChangeClient client = client();
        CpSession session = signedIn(client);
        CpRule rule = accepted(client.showAccessRule(session, layer, second));
        CpRulebase rulebase = CpRulebase.of(List.of(accepted(client.showAccessRulebase(session, layer, 0)))).orElseThrow();
        CpRulebase.Place place = rulebase.place(second, Set.of(second)).orElseThrow();
        assertEquals(first, place.aboveUid());
        assertEquals(third, place.belowUid());
        assertEquals("Servers", place.sectionName());
        assertEquals(CpPosition.below(first), place.restore().orElseThrow());
        assertTrue(place.keepsSection());
        CpStoredRule copy = CpStoredRule.parse(rule.stored().json()).orElseThrow();
        assertEquals(List.of(), copy.unknownFields());

        accepted(client.deleteRule(session, layer, second));
        assertEquals(CpTask.State.SUCCEEDED, untilEnded(client, session, accepted(client.publish(session))).state());
        assertEquals(2, manager.running(layer).size());

        CpRule created = accepted(client.addRule(session, layer, place.restore().orElseThrow(), copy)).rule();
        assertNotEquals(second, created.uid());
        assertEquals(rule.contentDigest(), created.contentDigest());
        assertEquals(rule.enabled(), created.enabled());
        assertEquals(CpTask.State.SUCCEEDED, untilEnded(client, session, accepted(client.publish(session))).state());
        assertEquals(List.of(first, created.uid(), third),
                manager.running(layer).stream().map(CheckPointSimulator.Rule::uid).toList());
    }

    /** The fields of the real manager's answer for one plain rule (2026-12-27), with synthetic objects. */
    @Test
    void whatTheManagerPutsInByItselfIsNotSentAndARestrictionIs() {
        String any = "[{\"uid\":\"any-uid\",\"name\":\"Any\",\"type\":\"CpmiAnyObject\"}]";
        String plain = "{\"uid\":\"u\",\"name\":\"n\",\"layer\":\"l\",\"enabled\":false,\"comments\":\"c\","
                + "\"track\":{\"type\":{\"uid\":\"t\",\"name\":\"Log\",\"type\":\"Track\"},\"per-session\":false,"
                + "\"per-connection\":true,\"accounting\":false,\"enable-firewall-session\":false,\"alert\":\"none\"},"
                + "\"source\":[{\"uid\":\"s\",\"type\":\"host\"}],\"source-negate\":false,\"destination\":" + any
                + ",\"destination-negate\":false,\"service\":[{\"uid\":\"p\",\"type\":\"service-tcp\"}],"
                + "\"service-negate\":false,\"service-resource\":\"\",\"vpn\":" + any + ",\"action\":{\"uid\":\"a\","
                + "\"name\":\"Accept\",\"type\":\"RulebaseAction\"},\"action-settings\":"
                + "{\"enable-identity-captive-portal\":false},\"content\":" + any + ",\"content-negate\":false,"
                + "\"content-direction\":\"any\",\"time\":" + any + ",\"custom-fields\":{\"field-1\":\"\",\"field-2\":\"\","
                + "\"field-3\":\"\"},\"install-on\":[{\"uid\":\"g\",\"name\":\"Policy Targets\",\"type\":\"Global\"}],"
                + "\"available-actions\":{\"edit\":\"true\"},\"tags\":[]}";
        assertEquals("{\"name\":\"n\",\"enabled\":false,\"comments\":\"c\",\"track\":{\"type\":\"Log\"},"
                + "\"source\":[\"s\"],\"destination\":[\"any-uid\"],\"service\":[\"p\"],\"action\":\"Accept\"}", sent(plain));

        String narrow = plain.replace("\"source-negate\":false", "\"source-negate\":true")
                .replace("\"time\":" + any, "\"time\":[{\"uid\":\"night\",\"name\":\"Any\",\"type\":\"time\"}]")
                .replace("\"vpn\":" + any, "\"vpn\":[{\"uid\":\"community\",\"type\":\"vpn-community-star\"}]")
                .replace("\"g\",\"name\":\"Policy Targets\",\"type\":\"Global\"", "\"g\",\"type\":\"simple-gateway\"")
                .replace("\"per-connection\":true", "\"per-connection\":false")
                .replace("\"alert\":\"none\"", "\"alert\":\"mail\"")
                .replace("\"field-2\":\"\"", "\"field-2\":\"kept\"");
        assertEquals("{\"name\":\"n\",\"enabled\":false,\"comments\":\"c\",\"track\":{\"type\":\"Log\","
                + "\"per-connection\":false,\"alert\":\"mail\"},\"source\":[\"s\"],\"source-negate\":true,"
                + "\"destination\":[\"any-uid\"],\"service\":[\"p\"],\"vpn\":[\"community\"],\"action\":\"Accept\","
                + "\"time\":[\"night\"],\"custom-fields\":{\"field-1\":\"\",\"field-2\":\"kept\",\"field-3\":\"\"},"
                + "\"install-on\":[\"g\"]}", sent(narrow));
    }

    private static String sent(String copy) {
        CpStoredRule stored = CpStoredRule.parse(copy).orElseThrow();
        assertEquals(List.of(), stored.unknownFields());
        return stored.addFields().orElseThrow().toString();
    }

    @Test
    void aRefusalGivesOnlyTheNameOfOurOwnField() {
        assertEquals("_track_type", CpStoredRule.namedField("Invalid parameter for [track.type]. Invalid value [FW-TANGO-04]"));
        assertEquals("_vpn", CpStoredRule.namedField("Invalid value for 'vpn.1'"));
        assertEquals("_install_on", CpStoredRule.namedField("Invalid parameter for [install-on]"));
        assertEquals("", CpStoredRule.namedField("Invalid value [fw-tango] for the time of [track.secret]"));
    }

    @Test
    void theTextOfARefusedChangeIsCleanedAndCut() {
        CpRuleChangeClient client = client();
        CpSession session = signedIn(client);
        manager.refusalsAlsoSay("blocking-errors", "x".repeat(600));
        manager.fault(CP_DISABLE, 1, SimFault.errorCode("err_validation_failed",
                "first\r\n\tsecond\u2028third session " + session.sid()));

        String text = refused(client.disableRule(session, layer, first, "job")).message();

        assertTrue(text.startsWith("first second third session [session]; blocking-errors: xxx"), text);
        assertEquals(500, text.length());
    }

    @Test
    void aCopyWithAFieldThatIsNotInTheClosedListIsReportedAndNothingIsSent() {
        CpRuleChangeClient client = client();
        CpSession session = signedIn(client);
        String copy = accepted(client.showAccessRule(session, layer, first)).stored().json();
        int sent = manager.requests().size();

        CpStoredRule extended = CpStoredRule.parse(copy.replace("\"tags\":[]", "\"tags\":[{\"name\":\"kept\"}]")
                .replace("\"service-resource\":\"\"", "\"service-resource\":\"a-resource\"")
                .replace("\"track\":{", "\"track\":{\"new-thing\":true,")).orElseThrow();
        assertEquals(List.of("service-resource", "tags", "track.new-thing"), extended.unknownFields());
        CpResult.Refused<?> unknown = refused(client.addRule(session, layer, CpPosition.above(second), extended));
        assertEquals("STORED_FIELD_UNKNOWN", unknown.code());
        assertEquals("service-resource,tags,track.new-thing", unknown.message());

        CpStoredRule narrow = CpStoredRule.parse("{\"uid\":\"u\",\"layer\":\"" + layer + "\",\"enabled\":true}")
                .orElseThrow();
        CpResult.Refused<?> missing = refused(client.addRule(session, layer, CpPosition.above(second), narrow));
        assertEquals("STORED_FIELD_MISSING", missing.code());
        assertEquals("action,destination,service,source", missing.message());

        assertEquals("STORED_OTHER_LAYER",
                refused(client.addRule(session, "another", CpPosition.above(second), extended)).code());
        assertEquals(sent, manager.requests().size());
    }

    @Test
    void aRuleInAnInlineLayerIsChangedThroughThatLayerAndItsCallerIsMarked() {
        String inner = manager.layer(DOMAIN, "Inner");
        String inside = manager.rule(inner, null, "inside");
        manager.inlineLayer(layer, third, inner);
        CpRuleChangeClient client = client();
        CpSession session = signedIn(client);
        CpRule caller = accepted(client.showAccessRule(session, layer, third));
        assertEquals(inner, caller.inlineLayer().orElseThrow());
        assertEquals(List.of("inline-layer"), caller.stored().unknownFields());
        CpRule written = accepted(client.disableRule(session, inner, inside, "job")).rule();
        assertEquals(inner, written.layerUid());
        assertFalse(written.enabled());
        assertTrue(written.inlineLayer().isEmpty());
        assertEquals(inner, accepted(client.showAccessRulebase(session, layer, 0)).rules().get(2).inlineLayerUid());
    }

    @Test
    void aLayerThatStandsInTwoPackagesIsInBoth() {
        CpRuleChangeClient client = client();
        CpSession session = signedIn(client);
        assertTrue(accepted(client.showPackage(session, "Standard")).holdsLayer(layer));
        assertTrue(accepted(client.showPackage(session, "Branch")).holdsLayer(layer));
        assertEquals("generic_err_object_not_found", refused(client.showPackage(session, "Missing")).code());
    }

    @Test
    void thePagesOfALayerGiveSectionsAndNeighbours() {
        String last = null;
        for (int i = 0; i < 500; i++) {
            last = manager.rule(layer, "Bulk", "bulk-" + i);
        }
        CpRuleChangeClient client = client();
        CpSession session = signedIn(client);
        CpRulebasePage one = accepted(client.showAccessRulebase(session, layer, 0));
        assertEquals(503, one.total());
        assertEquals(500, one.to());
        assertFalse(one.last());
        CpRulebasePage two = accepted(client.showAccessRulebase(session, layer, one.to()));
        assertTrue(two.last());
        assertTrue(CpRulebase.of(List.of(one)).isEmpty());
        assertTrue(CpRulebase.of(List.of(two, one)).isEmpty());
        CpRulebase rulebase = CpRulebase.of(List.of(one, two)).orElseThrow();
        assertEquals(503, rulebase.rules().size());
        assertEquals("Bulk", rulebase.place(last, Set.of()).orElseThrow().sectionName());

        // the only rule outside a section: its neighbours are in other sections
        CpRulebase.Place alone = rulebase.place(third, Set.of()).orElseThrow();
        assertFalse(alone.keepsSection());
        assertEquals(CpPosition.below(second), alone.restore().orElseThrow());
        // both rules of the first section leave: nothing stands above, the section is not kept
        CpRulebase.Place top = rulebase.place(first, Set.of(first, second)).orElseThrow();
        assertEquals(CpPosition.above(third), top.restore().orElseThrow());
        assertFalse(top.keepsSection());
    }

    // ---- refusals and answers that are not understood ------------------------------------------------------------

    @Test
    void theSignInIsRepeatedAfter15And30And60SecondsOnTooManyLogins() {
        for (int i = 1; i <= 3; i++) {
            manager.fault(CP_LOGIN, i, SimFault.httpError(429));
        }
        signedIn(client());
        assertEquals(List.of(Duration.ofSeconds(15), Duration.ofSeconds(30), Duration.ofSeconds(60)), pauses);
        assertEquals(4, count(CP_LOGIN));
    }

    @Test
    void theFourthTooManyLoginsRefusesAndASwitchOffStopsTheRepeat() {
        for (int i = 1; i <= 5; i++) {
            manager.fault(CP_LOGIN, i, SimFault.httpError(429));
        }
        CpResult.Refused<?> result = refused(signIn(client(), "svc-change", false));
        assertEquals("TOO_MANY_LOGINS", result.code());
        assertTrue(result.sent());
        assertEquals(4, count(CP_LOGIN));
        assertEquals(3, pauses.size());

        manager.beforeRequest(5, () -> switches.vendor = false);
        assertEquals("VENDOR_SWITCH_OFF", refused(signIn(client(), "svc-change", false)).code());
        assertEquals(5, count(CP_LOGIN));
    }

    @Test
    void tooManyRequestsOnAChangeIsNotRepeated() {
        CpRuleChangeClient client = client();
        CpSession session = signedIn(client);
        manager.fault(CP_DISABLE, 1, SimFault.httpError(429));
        assertTrue(refused(client.disableRule(session, layer, first, "job")).sent());
        assertEquals(1, count(CP_DISABLE));
        assertEquals(List.of(), pauses);
    }

    @Test
    void aLostLateOrBrokenAnswerIsUnclearAndTheRequestIsSentOnce() {
        for (SimFault fault : List.of(SimFault.lostBefore(), SimFault.lostAfter(), SimFault.brokenBodyBefore(),
                SimFault.brokenBodyAfter(), SimFault.httpErrorAfter(500),
                SimFault.slow(TestTimeouts.scaled(Duration.ofSeconds(20))))) {
            manager.close();
            start();
            Duration bound = TestTimeouts.scaled(Duration.ofSeconds(10));
            Duration change = TestTimeouts.scaled(Duration.ofSeconds(2));
            CpRuleChangeClient client =
                    client(rowsOfThisTest(), DOMAIN, new CpRuleChangeClient.Timeouts(bound, bound, change));
            CpSession session = signedIn(client);
            manager.fault(CP_DISABLE, 1, fault);
            CpResult<CpRuleChangeClient.Changed> result = client.disableRule(session, layer, first, "job");
            assertInstanceOf(CpResult.Unclear.class, result, fault.type().name());
            assertEquals(1, count(CP_DISABLE), fault.type().name());
        }
    }

    @Test
    void aRuleLockedByAnotherAdministratorSaysSoAndIsRefused() {
        manager.administrator("other-admin", DOMAIN).lock(first);
        CpRuleChangeClient client = client();
        CpSession session = signedIn(client);
        assertEquals(CpLockState.LOCKED_BY_OTHER_SESSION,
                accepted(client.showAccessRule(session, layer, first)).lock());
        CpResult.Refused<?> result = refused(client.disableRule(session, layer, first, "job"));
        assertEquals("generic_err_object_locked", result.code());
        assertTrue(result.sent());
    }

    @Test
    void anAccountWithoutWriteRightIsRefused() {
        CpRuleChangeClient client = client();
        CpSession session = accepted(signIn(client, "svc-read", false));
        assertEquals("err_forbidden", refused(client.disableRule(session, layer, first, "job")).code());
    }

    @Test
    void aCommentTheManagerCutsOrRefusesIsSeen() {
        String comment = "c".repeat(60);
        for (CpBehaviour.Comment behaviour : List.of(CpBehaviour.Comment.LONGER_CUT,
                CpBehaviour.Comment.LONGER_REFUSED)) {
            manager.close();
            start(new CpBehaviour(behaviour, 40, CpBehaviour.LogoutWithChanges.SESSION_AND_LOCKS_STAY));
            CpRuleChangeClient client = client();
            CpResult<CpRuleChangeClient.Changed> result = client.disableRule(signedIn(client), layer, first, comment);
            if (behaviour == CpBehaviour.Comment.LONGER_CUT) {
                assertEquals(comment.substring(0, 40), accepted(result).rule().comments());
            } else {
                assertTrue(refused(result).sent());
            }
        }
    }

    @Test
    void onlySucceededIsSuccess() {
        Map<SimFault, CpTask.State> wanted = Map.of(SimFault.jobPartly(), CpTask.State.PARTIALLY_SUCCEEDED,
                SimFault.jobFails(), CpTask.State.FAILED, SimFault.jobNeverEnds(), CpTask.State.IN_PROGRESS);
        wanted.forEach((fault, state) -> {
            manager.close();
            start();
            CpRuleChangeClient client = client();
            CpSession session = signedIn(client);
            accepted(client.disableRule(session, layer, first, "job"));
            accepted(client.disableRule(session, layer, second, "job"));
            manager.fault(CP_PUBLISH, 1, fault);
            assertEquals(state, untilEnded(client, session, accepted(client.publish(session))).state());
            assertTrue(published(second).enabled());
        });
    }

    @Test
    void discardCountsOnlyTheChangesOfItsOwnSession() {
        CheckPointSimulator.Administrator other = manager.administrator("other-admin", DOMAIN);
        other.set(layer, third, false, "theirs");
        CpRuleChangeClient client = client();
        CpSession session = signedIn(client);
        accepted(client.disableRule(session, layer, first, "job"));
        assertEquals(1, accepted(client.discard(session)));
        assertFalse(manager.locked(first));
        assertTrue(manager.locked(third));
    }

    @Test
    void afterAPublishWasSentTheReadsFollowItAndEveryChangeStillAsksTheSwitches() {
        CpRuleChangeClient client = client();
        CpSession session = signedIn(client);
        accepted(client.disableRule(session, layer, first, "job"));
        String task = accepted(client.publish(session));
        switches.vendor = false;
        assertEquals(CpTask.State.SUCCEEDED, untilEnded(client, session, task).state());
        accepted(client.logout(session));
        CpSession proof = accepted(signIn(client, "svc-change", true));
        assertFalse(accepted(client.showAccessRule(proof, layer, first)).enabled());
        assertEquals("VENDOR_SWITCH_OFF", refused(client.disableRule(proof, layer, second, "job")).code());
        assertEquals("VENDOR_SWITCH_OFF", refused(client.discard(proof)).code());
        assertEquals("VENDOR_SWITCH_OFF", refused(signIn(client, "svc-change", false)).code());
        // A new writing sign-in was tried: the publish is followed no longer.
        assertEquals("VENDOR_SWITCH_OFF", refused(client.showAccessRule(proof, layer, first)).code());
    }
}
