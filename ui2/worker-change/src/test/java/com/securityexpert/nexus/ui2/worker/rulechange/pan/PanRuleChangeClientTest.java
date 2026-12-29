package com.securityexpert.nexus.ui2.worker.rulechange.pan;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.function.Supplier;
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.Logger;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.capability.GateRegistryFixtureLoader;
import com.securityexpert.nexus.ui2.capability.GateRegistryPort;
import com.securityexpert.nexus.ui2.capability.GateRow;
import com.securityexpert.nexus.ui2.capability.SignOffState;
import com.securityexpert.nexus.ui2.persistence.https.HttpsCertificateTrustRepository.Acceptance;
import com.securityexpert.nexus.ui2.platform.ActionClass;
import com.securityexpert.nexus.ui2.testsupport.TestTimeouts;
import com.securityexpert.nexus.ui2.testsupport.rulechange.PanBehaviour;
import com.securityexpert.nexus.ui2.testsupport.rulechange.PanoramaSimulator;
import com.securityexpert.nexus.ui2.testsupport.rulechange.RuleChangeRequestKind;
import com.securityexpert.nexus.ui2.testsupport.rulechange.SimFault;
import com.securityexpert.nexus.ui2.testsupport.rulechange.SimulatedManager;
import com.securityexpert.nexus.ui2.worker.rulechange.pan.PanResult.NotSentReason;
import com.securityexpert.nexus.ui2.worker.rulechange.pan.PanResult.UnclearReason;

/** The product's Panorama client against the simulated Panorama. The gate rows exist in this test only. */
class PanRuleChangeClientTest {

    private static final String DG = "DG-TANGO";
    private static final String ACCOUNT = "svc-change";
    private static final String PASSWORD = "p-" + UUID.randomUUID();
    private static final String RULES = "/config/devices/entry[@name='localhost.localdomain']/device-group/"
            + "entry[@name='DG-TANGO']/pre-rulebase/security/rules";
    private static final String CONTENT = "<to><member>zone-b</member></to><from><member>zone-a</member></from>"
            + "<source><member>192.0.2.10</member></source><destination><member>198.51.100.20</member></destination>"
            + "<application><member>ssl</member></application><service><member>application-default</member></service>"
            + "<action>allow</action>";
    private static final PanRulebase PRE = new PanRulebase(DG, PanRulebase.Position.PRE);
    private static final PanBehaviour BEHAVIOUR = new PanBehaviour(PanBehaviour.LockStops.OTHER_ACCOUNTS_EDITS,
            PanBehaviour.CommitCarries.OWN_CHANGES_ONLY, PanBehaviour.RecreatedUuid.NEW,
            PanBehaviour.ChangeSummary.DEVICE_GROUPS_AND_ADMINISTRATORS, PanBehaviour.CandidateMarks.CHANGE_ATTRIBUTES,
            1024);

    private PanoramaSimulator panorama;
    private final EnumSet<PanRequestLine> open = EnumSet.allOf(PanRequestLine.class);
    private boolean switchedOn = true;
    private final List<Duration> pauses = new ArrayList<>();
    private PanRuleChangeClient client;

    @BeforeEach
    void start() {
        start(BEHAVIOUR);
    }

    private void start(PanBehaviour behaviour) {
        panorama = new PanoramaSimulator(behaviour);
        panorama.account(ACCOUNT, PASSWORD, true);
        panorama.account("svc-read", PASSWORD, false);
        panorama.account("other-admin", PASSWORD, true);
        panorama.deviceGroup(DG);
        for (String rule : List.of("rule-a", "rule-b", "rule-c")) {
            panorama.rule(DG, PanoramaSimulator.PRE, rule);
        }
        client = client(Duration.ofSeconds(10), pinOf(panorama));
    }

    @AfterEach
    void noRequestOutsideTheContract() {
        panorama.close();
    }

    // ---- section 7, character by character ----------------------------------------------------------------------

    @Test
    void everyRequestIsExactlyTheOneOfSection7() {
        PanSession session = signIn();
        accepted(client.systemInfo(session));
        accepted(client.pendingChanges(session));
        accepted(client.changeSummary(session, false));
        accepted(client.configLocks(session));
        accepted(client.commitLocks(session));
        accepted(client.addConfigLock(session, DG, "job 1"));
        accepted(client.readRulebase(session, PRE, PanRuleChangeClient.View.CANDIDATE));
        List<PanRule> before = accepted(client.readRulebase(session, PRE, PanRuleChangeClient.View.RUNNING));
        accepted(client.readRule(session, rule("rule-a"), PanRuleChangeClient.View.CANDIDATE));
        accepted(client.readRule(session, rule("rule-a"), PanRuleChangeClient.View.RUNNING));
        accepted(client.disableRule(session, rule("rule-a"), Optional.of("Disabled by job 1")));
        accepted(client.disableRule(session, rule("rule-b"), Optional.empty()));
        accepted(client.enableRule(session, rule("rule-a"), Optional.of("old text")));
        accepted(client.enableRule(session, rule("rule-b"), Optional.empty()));
        accepted(client.removeDescription(session, rule("rule-a")));
        accepted(client.deleteRule(session, rule("rule-b")));
        accepted(client.createRule(session, PRE, PanRule.fromStoredCopy(before.get(1).xml(), 1)));
        accepted(client.moveRule(session, rule("rule-b"), PanRuleChangeClient.Where.AFTER, "rule-a"));
        accepted(client.moveRule(session, rule("rule-c"), PanRuleChangeClient.Where.BEFORE, "rule-a"));
        PanJobId job = accepted(client.commitPartial(session, DG));
        accepted(client.jobStatus(session, job));
        accepted(client.removeConfigLock(session, DG));
        accepted(client.disableRule(session, rule("rule-c"), Optional.empty()));
        accepted(client.commitEverything(session));

        List<List<String>> sent = new ArrayList<>();
        for (SimulatedManager.Request request : panorama.requests()) {
            sent.add(fields(request.body()));
        }
        String a = RULES + "/entry[@name='rule-a']";
        String b = RULES + "/entry[@name='rule-b']";
        String c = RULES + "/entry[@name='rule-c']";
        assertEquals(List.of(
                List.of("type=keygen", "user=" + ACCOUNT, "password=" + PASSWORD),
                List.of("type=op", "cmd=<show><system><info/></system></show>"),
                List.of("type=op", "cmd=<check><pending-changes/></check>"),
                List.of("type=op", "cmd=<show><config><list><change-summary/></list></config></show>"),
                List.of("type=op", "cmd=<show><config-locks/></show>"),
                List.of("type=op", "cmd=<show><commit-locks/></show>"),
                List.of("type=op", "vsys=DG-TANGO",
                        "cmd=<request><config-lock><add><comment>job 1</comment></add></config-lock></request>"),
                List.of("type=config", "action=get", "xpath=" + RULES),
                List.of("type=config", "action=show", "xpath=" + RULES),
                List.of("type=config", "action=get", "xpath=" + a),
                List.of("type=config", "action=show", "xpath=" + a),
                List.of("type=config", "action=set", "xpath=" + a,
                        "element=<disabled>yes</disabled><description>Disabled by job 1</description>"),
                List.of("type=config", "action=set", "xpath=" + b, "element=<disabled>yes</disabled>"),
                List.of("type=config", "action=set", "xpath=" + a,
                        "element=<disabled>no</disabled><description>old text</description>"),
                List.of("type=config", "action=set", "xpath=" + b, "element=<disabled>no</disabled>"),
                List.of("type=config", "action=delete", "xpath=" + a + "/description"),
                List.of("type=config", "action=delete", "xpath=" + b),
                List.of("type=config", "action=set", "xpath=" + b, "element=" + CONTENT),
                List.of("type=config", "action=move", "xpath=" + b, "where=after", "dst=rule-a"),
                List.of("type=config", "action=move", "xpath=" + c, "where=before", "dst=rule-a"),
                List.of("type=commit", "action=partial", "cmd=<commit><partial><admin><member>svc-change</member></admin>"
                        + "<device-group><member>DG-TANGO</member></device-group></partial></commit>"),
                List.of("type=op", "cmd=<show><jobs><id>" + job.value() + "</id></jobs></show>"),
                List.of("type=op", "vsys=DG-TANGO", "cmd=<request><config-lock><remove/></config-lock></request>"),
                List.of("type=config", "action=set", "xpath=" + c, "element=<disabled>yes</disabled>"),
                List.of("type=commit", "cmd=<commit></commit>")),
                sent);

        String key = panorama.requests().get(1).headers().get("x-pan-key");
        assertEquals(32, key.length());
        for (SimulatedManager.Request request : panorama.requests()) {
            assertEquals("/api/", request.path(), "nothing in the URL");
            assertEquals("application/x-www-form-urlencoded; charset=UTF-8", request.headers().get("content-type"));
            assertEquals(request.kind() == RuleChangeRequestKind.PAN_KEYGEN ? null : key,
                    request.headers().get("x-pan-key"));
            assertFalse(request.body().contains(key), "the key only in the header");
        }
    }

    @Test
    void thePostRulebaseHasItsOwnPath() {
        PanSession session = signIn();
        accepted(client.readRulebase(session, new PanRulebase(DG, PanRulebase.Position.POST),
                PanRuleChangeClient.View.CANDIDATE));
        assertEquals("xpath=" + RULES.replace("pre-rulebase", "post-rulebase"),
                fields(panorama.requests().get(1).body()).get(2));
    }

    // ---- a section that is not there ----------------------------------------------------------------------------

    @Test
    void aMissingSectionIsAnEmptyRulebaseInBothWholeReadsOnly() {
        PanSession session = signIn();
        PanRulebase post = new PanRulebase(DG, PanRulebase.Position.POST);
        for (PanRuleChangeClient.View view : PanRuleChangeClient.View.values()) {
            assertEquals(List.of(), accepted(client.readRulebase(session, post, view)), view.name());
        }
        assertEquals(List.of(), accepted(client.readRunningAfterCommit(session, post)));
        PanRuleRef nobody = new PanRuleRef(post, "rule-a");
        assertEquals(new PanResult.Refused<>("7"),
                client.readRule(session, nobody, PanRuleChangeClient.View.RUNNING));
        assertEquals(Optional.empty(),
                accepted(client.readRule(session, nobody, PanRuleChangeClient.View.CANDIDATE)));
    }

    @Test
    void theLastRuleOfASectionIsGoneAfterTheCommitAndTheSectionReadsEmpty() {
        PanSession session = signIn();
        List.of("rule-a", "rule-b", "rule-c").forEach(name -> accepted(client.deleteRule(session, rule(name))));
        assertEquals(List.of(),
                accepted(client.readRulebase(session, PRE, PanRuleChangeClient.View.CANDIDATE)));
        PanJobId job = accepted(client.commitPartial(session, DG));
        panorama.finishJobs();
        assertTrue(accepted(client.jobStatus(session, job)).succeeded());
        assertEquals(List.of(), accepted(client.readRunningAfterCommit(session, PRE)));
    }

    @Test
    void onlyTheExactAnswerOfAMissingSectionIsReadAsEmpty() {
        PanSession session = signIn();
        for (String text : List.of("No such node", "No such node.", "  no SUCH node  ", "NO SUCH NODE")) {
            panorama.fault(panorama.requests().size() + 1, SimFault.errorCode("7", text));
            assertEquals(new PanResult.Accepted<>(List.of()),
                    client.readRulebase(session, PRE, PanRuleChangeClient.View.RUNNING), text);
            panorama.fault(panorama.requests().size() + 1, SimFault.errorCode("7", text));
            assertEquals(new PanResult.Accepted<>(List.of()), client.readRunningAfterCommit(session, PRE), text);
        }
        for (String text : List.of("No such node..", "No such nodes", "No such node: device-group",
                "Error: No such node", "No such", "Unauthorized request", "")) {
            panorama.fault(panorama.requests().size() + 1, SimFault.errorCode("7", text));
            assertEquals(new PanResult.Refused<>("7"),
                    client.readRulebase(session, PRE, PanRuleChangeClient.View.RUNNING), text);
            panorama.fault(panorama.requests().size() + 1, SimFault.errorCode("7", text));
            assertEquals(new PanResult.Refused<>("7"), client.readRunningAfterCommit(session, PRE), text);
        }
        // The running answer is not the candidate's.
        panorama.fault(panorama.requests().size() + 1, SimFault.errorCode("7", "No such node"));
        assertEquals(new PanResult.Refused<>("7"),
                client.readRulebase(session, PRE, PanRuleChangeClient.View.CANDIDATE));
        // A server failure with the same words proves nothing.
        panorama.fault(panorama.requests().size() + 1, SimFault.httpError(500));
        assertEquals(new PanResult.Unclear<>(UnclearReason.HTTP_STATUS), client.readRunningAfterCommit(session, PRE));
    }

    @Test
    void noOtherRequestTakesTheAnswerOfAMissingSection() {
        PanSession session = signIn();
        PanRule stored = accepted(client.readRulebase(session, PRE, PanRuleChangeClient.View.RUNNING)).get(1);
        everyRequest(session, stored).forEach((name, call) -> {
            if (!"readRulebase".equals(name)) {
                panorama.fault(panorama.requests().size() + 1, SimFault.errorCode("7", "No such node"));
                assertEquals(new PanResult.Refused<>("7"), call.get(), name);
            }
        });
        panorama.fault(panorama.requests().size() + 1, SimFault.errorCode("7", "No such node"));
        assertEquals(new PanResult.Refused<>("7"), client.signIn(ACCOUNT, PASSWORD.toCharArray()));
    }

    @Test
    void onlyABlankCode7SuccessIsAnEmptyCandidateRulebase() {
        for (String result : List.of("<result/>", "<result total-count=\"0\" count=\"0\"/>", "<result>  </result>")) {
            assertEquals(List.of(), PanAnswers.candidateRulebase(
                    PanXml.parse("<response status=\"success\" code=\"7\">" + result + "</response>")), result);
        }
        for (String answer : List.of("<response status=\"success\"><result/></response>",
                "<response status=\"success\" code=\"19\"><result/></response>",
                "<response status=\"success\" code=\"7\"/>",
                "<response status=\"success\" code=\"7\"><result>held</result></response>",
                "<response status=\"success\" code=\"7\"><result><other/></result></response>",
                "<response status=\"success\" code=\"7\"><result><entry name=\"a\" uuid=\"b\"/></result></response>")) {
            assertThrows(PanXml.Unreadable.class, () -> PanAnswers.candidateRulebase(PanXml.parse(answer)), answer);
        }
    }

    // ---- escaping -----------------------------------------------------------------------------------------------

    @Test
    void namesAreQuotedForXpathAndTextsEscapedForXml() {
        Map<String, String> literals = new LinkedHashMap<>();
        literals.put("it's", "\"it's\"");
        literals.put("say \"no\"", "'say \"no\"'");
        literals.put("a & b", "'a & b'");
        literals.put("a<b>c", "'a<b>c'");
        literals.put("line\r\nend", "'line\r\nend'");
        literals.put("kural-çğışİÖ-日本 €", "'kural-çğışİÖ-日本 €'");
        literals.put("x]/entry[1=1", "'x]/entry[1=1'");
        literals.put("a+b %27 =&x", "'a+b %27 =&x'");
        literals.keySet().forEach(name -> panorama.rule(DG, PanoramaSimulator.PRE, name));
        PanSession session = signIn();

        literals.forEach((name, literal) -> {
            String text = "note for " + name + " <&> '\"";
            accepted(client.disableRule(session, rule(name), Optional.of(text)));
            List<String> sent = fields(last().body());
            assertEquals("xpath=" + RULES + "/entry[@name=" + literal + "]", sent.get(2), name);
            assertEquals(text, rules().stream().filter(r -> r.name().equals(name)).findFirst().orElseThrow()
                    .text("description"), "the text arrives unchanged");
        });
        accepted(client.disableRule(session, rule("a & b"), Optional.of("<&>\"'\r\n")));
        assertEquals("element=<disabled>yes</disabled><description>&lt;&amp;&gt;&quot;&apos;&#13;\n</description>",
                fields(last().body()).get(3));
        // A name read back keeps every character (a line end cannot stand in a simulated attribute).
        literals.keySet().stream().filter(name -> !name.contains("\n")).forEach(name -> assertEquals(name,
                accepted(client.readRule(session, rule(name), PanRuleChangeClient.View.CANDIDATE)).orElseThrow().name()));
    }

    @Test
    void deviceGroupAccountAndCommentAreEscapedInEveryPlace() {
        String group = "DG's <&> Ü";
        String account = "svc & 'x' <y>";
        panorama.account(account, PASSWORD, true);
        panorama.deviceGroup(group);
        panorama.rule(group, PanoramaSimulator.PRE, "rule-a");
        PanSession session = accepted(client.signIn(account, PASSWORD.toCharArray()));
        PanRulebase rulebase = new PanRulebase(group, PanRulebase.Position.PRE);

        accepted(client.addConfigLock(session, group, "job <1> & 'two'\n\"three\""));
        assertEquals("job <1> & 'two'\n\"three\"", accepted(client.configLocks(session)).get(0).comment().orElseThrow());
        assertEquals(Optional.of(group), accepted(client.configLocks(session)).get(0).location());
        accepted(client.disableRule(session, new PanRuleRef(rulebase, "rule-a"), Optional.empty()));
        assertTrue(fields(last().body()).get(2).contains("device-group/entry[@name=\"" + group + "\"]/pre-rulebase"));
        accepted(client.commitPartial(session, group));
        assertEquals("cmd=<commit><partial><admin><member>svc &amp; &apos;x&apos; &lt;y&gt;</member></admin>"
                + "<device-group><member>DG&apos;s &lt;&amp;&gt; Ü</member></device-group></partial></commit>",
                fields(last().body()).get(2));
    }

    @Test
    void aTextThatCannotBeWrittenUnchangedIsNotSent() {
        PanSession session = signIn();
        String both = "a'b\"c";
        String control = "a" + (char) 1;
        List<PanResult<?>> results = new ArrayList<>();
        for (String name : List.of(both, control)) {
            results.add(client.readRule(session, rule(name), PanRuleChangeClient.View.CANDIDATE));
            results.add(client.disableRule(session, rule(name), Optional.empty()));
            results.add(client.deleteRule(session, rule(name)));
            results.add(client.removeDescription(session, rule(name)));
        }
        results.add(client.disableRule(session, rule("rule-a"), Optional.of(control)));
        results.add(client.addConfigLock(session, DG, control));
        results.add(client.readRulebase(session, new PanRulebase(both, PanRulebase.Position.PRE),
                PanRuleChangeClient.View.CANDIDATE));
        results.add(client.commitPartial(session, control));
        results.add(client.moveRule(session, rule("rule-a"), PanRuleChangeClient.Where.AFTER, control));
        results.forEach(result -> assertEquals(new PanResult.NotSent<>(NotSentReason.TEXT_NOT_SENDABLE), result));
        assertEquals(1, panorama.requests().size(), "only the sign-in");
    }

    // ---- faults -------------------------------------------------------------------------------------------------

    private Map<String, Supplier<PanResult<?>>> everyRequest(PanSession session, PanRule stored) {
        Map<String, Supplier<PanResult<?>>> calls = new LinkedHashMap<>();
        calls.put("systemInfo", () -> client.systemInfo(session));
        calls.put("pendingChanges", () -> client.pendingChanges(session));
        calls.put("changeSummary", () -> client.changeSummary(session, false));
        calls.put("configLocks", () -> client.configLocks(session));
        calls.put("commitLocks", () -> client.commitLocks(session));
        calls.put("jobStatus", () -> client.jobStatus(session, new PanJobId("1")));
        calls.put("readRulebase", () -> client.readRulebase(session, PRE, PanRuleChangeClient.View.CANDIDATE));
        calls.put("readRule", () -> client.readRule(session, rule("rule-a"), PanRuleChangeClient.View.RUNNING));
        calls.put("addConfigLock", () -> client.addConfigLock(session, DG, "job 1"));
        calls.put("removeConfigLock", () -> client.removeConfigLock(session, DG));
        calls.put("disableRule", () -> client.disableRule(session, rule("rule-a"), Optional.of("note")));
        calls.put("enableRule", () -> client.enableRule(session, rule("rule-a"), Optional.empty()));
        calls.put("removeDescription", () -> client.removeDescription(session, rule("rule-a")));
        calls.put("deleteRule", () -> client.deleteRule(session, rule("rule-b")));
        calls.put("createRule", () -> client.createRule(session, PRE, stored));
        calls.put("moveRule", () -> client.moveRule(session, rule("rule-a"), PanRuleChangeClient.Where.AFTER, "rule-c"));
        calls.put("commitPartial", () -> client.commitPartial(session, DG));
        calls.put("commitEverything", () -> client.commitEverything(session));
        return calls;
    }

    @Test
    void everyRequestSortsEveryFaultIntoRefusedOrUnclearAndSendsOnce() {
        PanSession session = signIn();
        PanRule stored = accepted(client.readRulebase(session, PRE, PanRuleChangeClient.View.RUNNING)).get(1);
        Map<SimFault, PanResult<?>> faults = new LinkedHashMap<>();
        faults.put(SimFault.errorCode("12", "refused by the test"), new PanResult.Refused<>("12"));
        faults.put(SimFault.lostBefore(), new PanResult.Unclear<>(UnclearReason.CONNECTION));
        faults.put(SimFault.lostAfter(), new PanResult.Unclear<>(UnclearReason.CONNECTION));
        faults.put(SimFault.brokenBodyBefore(), new PanResult.Unclear<>(UnclearReason.UNREADABLE_ANSWER));
        faults.put(SimFault.brokenBodyAfter(), new PanResult.Unclear<>(UnclearReason.UNREADABLE_ANSWER));
        faults.put(SimFault.httpError(500), new PanResult.Unclear<>(UnclearReason.HTTP_STATUS));
        faults.put(SimFault.httpError(302), new PanResult.Unclear<>(UnclearReason.HTTP_STATUS));
        faults.put(SimFault.httpErrorAfter(503), new PanResult.Unclear<>(UnclearReason.HTTP_STATUS));

        everyRequest(session, stored).forEach((name, call) -> faults.forEach((fault, expected) -> {
            int before = panorama.requests().size();
            panorama.fault(before + 1, fault);
            assertEquals(expected, call.get(), name + " " + fault.type());
            assertEquals(before + 1, panorama.requests().size(), name + " is never sent twice");
        }));
        assertEquals(List.of(), panorama.unfiredFaults());
    }

    @Test
    void aLateAnswerIsUnclearWhetherTheChangeWasMadeOrNot() {
        PanSession session = signIn();
        PanRuleChangeClient impatient = client(Duration.ofSeconds(2), pinOf(panorama));
        PanSession own = accepted(impatient.signIn(ACCOUNT, PASSWORD.toCharArray()));
        panorama.fault(panorama.requests().size() + 1, SimFault.slow(TestTimeouts.scaled(Duration.ofSeconds(8))));

        assertEquals(new PanResult.Unclear<>(UnclearReason.TIMEOUT),
                impatient.disableRule(own, rule("rule-a"), Optional.empty()));
        assertTrue(rules().get(0).disabled(), "the change was made; only the answer was late");
        assertEquals(3, panorama.requests().size());
        assertThrows(IllegalArgumentException.class, () -> impatient.systemInfo(session),
                "a key of one client is not sent by another");
    }

    @Test
    void theManagersOwnRefusalsAreRefused() {
        assertEquals(new PanResult.Refused<>("403"), client.signIn(ACCOUNT, "wrong".toCharArray()));
        assertEquals(1, panorama.requests().size());
        PanSession reader = accepted(client.signIn("svc-read", PASSWORD.toCharArray()));
        assertEquals(new PanResult.Refused<>("16"), client.disableRule(reader, rule("rule-a"), Optional.empty()));
        PanSession session = signIn();
        assertEquals(new PanResult.Refused<>("12"), client.deleteRule(session, rule("nobody")));
        panorama.administrator("other-admin").lock(DG);
        assertEquals(new PanResult.Refused<>("14"), client.addConfigLock(session, DG, "job 1"));
        assertEquals(new PanResult.Refused<>("14"), client.removeConfigLock(session, DG));
        assertEquals(new PanResult.Refused<>("7"),
                client.readRule(session, rule("nobody"), PanRuleChangeClient.View.RUNNING));
        assertEquals(Optional.empty(),
                accepted(client.readRule(session, rule("nobody"), PanRuleChangeClient.View.CANDIDATE)));
    }

    @Test
    void aCommitWithoutAJobNumberIsUnclearAndOnlyFinishedAndOkIsSuccess() {
        PanSession session = signIn();
        assertEquals(new PanResult.Unclear<>(UnclearReason.NO_JOB_NUMBER), client.commitPartial(session, DG));

        accepted(client.disableRule(session, rule("rule-a"), Optional.empty()));
        panorama.fault(panorama.requests().size() + 1, SimFault.jobFails());
        PanJobId failed = accepted(client.commitPartial(session, DG));
        PanJob running = accepted(client.jobStatus(session, failed));
        assertFalse(running.finished() || running.succeeded());
        PanJob ended = accepted(client.jobStatus(session, failed));
        assertTrue(ended.finished());
        assertFalse(ended.succeeded());
        assertEquals(List.of("Commit failed"), ended.details());

        accepted(client.disableRule(session, rule("rule-b"), Optional.empty()));
        panorama.fault(panorama.requests().size() + 1, SimFault.jobPartly());
        PanJobId partly = accepted(client.commitPartial(session, DG));
        panorama.finishJobs();
        PanJob warned = accepted(client.jobStatus(session, partly));
        assertTrue(warned.succeeded());
        assertEquals(List.of("Some changes were not committed"), warned.warnings());

        accepted(client.disableRule(session, rule("rule-c"), Optional.empty()));
        panorama.fault(panorama.requests().size() + 1, SimFault.jobNeverEnds());
        PanJobId hanging = accepted(client.commitPartial(session, DG));
        for (int poll = 0; poll < 3; poll++) {
            assertFalse(accepted(client.jobStatus(session, hanging)).finished());
        }
        assertEquals(new PanResult.Refused<>("7"), client.jobStatus(session, new PanJobId("99")));
        assertThrows(IllegalArgumentException.class, () -> new PanJobId("1</id>"));
    }

    // ---- gate, switches, certificate ----------------------------------------------------------------------------

    @Test
    void withoutAnApprovedGateRowNothingIsSent() {
        PanSession session = signIn();
        PanRule stored = accepted(client.readRulebase(session, PRE, PanRuleChangeClient.View.RUNNING)).get(1);
        int before = panorama.requests().size();
        PanResult<?> refused = new PanResult.NotSent<>(NotSentReason.COMMAND_GATE_UNAVAILABLE);
        open.clear();
        everyRequest(session, stored).forEach((name, call) -> assertEquals(refused, call.get(), name));
        assertEquals(refused, client.signIn(ACCOUNT, PASSWORD.toCharArray()));
        assertEquals(before, panorama.requests().size());
    }

    @Test
    void withoutTheRuleChangeRowsNoLineIsOpen() {
        List<GateRow> committed = GateRegistryFixtureLoader.loadFromStream(
                getClass().getResourceAsStream("/capabilities/gate_registry_fixture.yaml"));
        assertFalse(committed.isEmpty());
        PanRuleChangeClient real = new PanRuleChangeClient(panorama.host(), panorama.port(),
                key -> committed.stream()
                        .filter(row -> row.key().equals(key) && !row.gateId().startsWith("rule_change_")).toList(),
                () -> true, pinOf(panorama));
        assertEquals(new PanResult.NotSent<>(NotSentReason.COMMAND_GATE_UNAVAILABLE),
                real.signIn(ACCOUNT, PASSWORD.toCharArray()));
        assertEquals(List.of(), panorama.requests());
    }

    @Test
    void theShippedRowsLetTheSignInReachTheManager() {
        List<GateRow> committed = GateRegistryFixtureLoader.loadFromStream(
                getClass().getResourceAsStream("/capabilities/gate_registry_fixture.yaml"));
        PanRuleChangeClient real = new PanRuleChangeClient(panorama.host(), panorama.port(),
                key -> committed.stream().filter(row -> row.key().equals(key)).toList(), () -> true, pinOf(panorama));
        accepted(real.signIn(ACCOUNT, PASSWORD.toCharArray()));
        assertEquals(1, panorama.requests().size());
    }

    @Test
    void onlyOneSignedOffRowOfTheLinesOwnClassOpensIt() {
        PanRequestLine line = PanRequestLine.P1;
        GateRow good = row(line, SignOffState.SIGNED_OFF, line.actionClass());
        List<List<GateRow>> closed = new ArrayList<>();
        for (SignOffState state : SignOffState.values()) {
            if (state != SignOffState.SIGNED_OFF) {
                closed.add(List.of(row(line, state, line.actionClass())));
            }
        }
        closed.add(List.of(row(line, SignOffState.SIGNED_OFF, ActionClass.CLASS_3_CONFIGURATION_WRITE)));
        closed.add(List.of(row(PanRequestLine.P2, SignOffState.SIGNED_OFF, ActionClass.CLASS_0_READ)));
        closed.add(List.of(good, good));
        closed.add(List.of());
        List<GateRegistryPort> registries = new ArrayList<>();
        closed.forEach(rows -> registries.add(key -> rows));
        registries.add(key -> {
            throw new IllegalStateException("registry down");
        });
        for (GateRegistryPort registry : registries) {
            PanRuleChangeClient refusing = new PanRuleChangeClient(panorama.host(), panorama.port(), registry, () -> true,
                    pinOf(panorama));
            assertEquals(new PanResult.NotSent<>(NotSentReason.COMMAND_GATE_UNAVAILABLE),
                    refusing.signIn(ACCOUNT, PASSWORD.toCharArray()));
        }
        assertEquals(List.of(), panorama.requests());
    }

    @Test
    void aSwitchTurnedOffStopsTheNextRequestButASentCommitIsFollowed() {
        PanSession session = signIn();
        accepted(client.disableRule(session, rule("rule-a"), Optional.empty()));
        PanJobId job = accepted(client.commitPartial(session, DG));
        PanRule stored = accepted(client.readRulebase(session, PRE, PanRuleChangeClient.View.RUNNING)).get(1);
        switchedOn = false;
        int before = panorama.requests().size();

        everyRequest(session, stored).forEach((name, call) -> {
            if (!"jobStatus".equals(name)) {
                assertEquals(new PanResult.NotSent<>(NotSentReason.SWITCHED_OFF), call.get(), name);
            }
        });
        assertEquals(new PanResult.NotSent<>(NotSentReason.SWITCHED_OFF),
                client.signIn(ACCOUNT, PASSWORD.toCharArray()));
        assertEquals(before, panorama.requests().size());
        accepted(client.jobStatus(session, job));
    }

    @Test
    void withoutTheAcceptedCertificateNoPasswordAndNoKeyLeaves() {
        for (Acceptance answer : List.of(Acceptance.NOT_ACCEPTED, Acceptance.CHANGED)) {
            PanRuleChangeClient unpinned = client(Duration.ofSeconds(10), certificate -> answer);
            assertEquals(new PanResult.NotSent<>(answer == Acceptance.CHANGED ? NotSentReason.MANAGER_CERTIFICATE_CHANGED
                    : NotSentReason.MANAGER_CERTIFICATE_NOT_ACCEPTED),
                    unpinned.signIn(ACCOUNT, PASSWORD.toCharArray()));
        }
        PanRuleChangeClient broken = client(Duration.ofSeconds(10), certificate -> {
            throw new IllegalStateException("store down");
        });
        assertEquals(new PanResult.NotSent<>(NotSentReason.MANAGER_CERTIFICATE_UNAVAILABLE),
                broken.signIn(ACCOUNT, PASSWORD.toCharArray()));
        assertEquals(List.of(), panorama.requests());

        PanSession session = signIn();
        panorama.presentOtherCertificate();
        assertEquals(new PanResult.NotSent<>(NotSentReason.MANAGER_CERTIFICATE_CHANGED),
                client.disableRule(session, rule("rule-a"), Optional.empty()));
        assertEquals(1, panorama.requests().size());
        assertFalse(rules().get(0).disabled());
    }

    // ---- sign-in repeat -----------------------------------------------------------------------------------------

    @Test
    void onlyTooManyLoginsRepeatsTheSignInAfter15And30And60Seconds() {
        for (int occurrence = 1; occurrence <= 3; occurrence++) {
            panorama.fault(RuleChangeRequestKind.PAN_KEYGEN, occurrence, SimFault.errorCode("13", "Too many logins"));
        }
        accepted(client.signIn(ACCOUNT, PASSWORD.toCharArray()));
        assertEquals(List.of(Duration.ofSeconds(15), Duration.ofSeconds(30), Duration.ofSeconds(60)), pauses);
        assertEquals(4, panorama.requests().size());

        pauses.clear();
        for (int occurrence = 5; occurrence <= 8; occurrence++) {
            panorama.fault(RuleChangeRequestKind.PAN_KEYGEN, occurrence, SimFault.errorCode("13", "too many logins"));
        }
        assertEquals(new PanResult.Refused<>("13"), client.signIn(ACCOUNT, PASSWORD.toCharArray()));
        assertEquals(3, pauses.size());
        assertEquals(8, panorama.requests().size());

        pauses.clear();
        panorama.fault(RuleChangeRequestKind.PAN_KEYGEN, 9, SimFault.lostAfter());
        assertEquals(new PanResult.Unclear<>(UnclearReason.CONNECTION), client.signIn(ACCOUNT, PASSWORD.toCharArray()));
        assertEquals(List.of(), pauses);
        assertEquals(9, panorama.requests().size());
    }

    // ---- what is read -------------------------------------------------------------------------------------------

    @Test
    void rulesKeepOrderUuidAndContentAndChangeMarksDoNotCount() {
        PanSession session = signIn();
        List<PanRule> running = accepted(client.readRulebase(session, PRE, PanRuleChangeClient.View.RUNNING));
        List<PanRule> before = accepted(client.readRulebase(session, PRE, PanRuleChangeClient.View.CANDIDATE));
        assertEquals(List.of("rule-a", "rule-b", "rule-c"), before.stream().map(PanRule::name).toList());
        assertEquals(List.of(0, 1, 2), before.stream().map(PanRule::order).toList());
        assertEquals(panorama.running(DG, PanoramaSimulator.PRE).stream().map(PanoramaSimulator.Rule::uuid).toList(),
                before.stream().map(PanRule::uuid).toList());
        assertEquals("<entry name=\"rule-a\" uuid=\"" + before.get(0).uuid() + "\">" + CONTENT + "</entry>",
                before.get(0).xml());
        assertEquals(before.get(0).contentDigest(), before.get(1).contentDigest(), "name and UUID are not content");

        accepted(client.disableRule(session, rule("rule-b"), Optional.empty()));
        List<PanRule> after = accepted(client.readRulebase(session, PRE, PanRuleChangeClient.View.CANDIDATE));
        assertNotEquals(before.get(1).contentDigest(), after.get(1).contentDigest());
        assertFalse(after.get(1).xml().contains("dirtyId"), after.get(1).xml());
        for (int other : new int[] {0, 2}) {
            assertEquals(running.get(other).xml(), after.get(other).xml());
        }

        PanRule stored = PanRule.fromStoredCopy(before.get(1).xml(), 1);
        assertEquals(before.get(1).xml(), stored.xml());
        assertEquals(before.get(1).contentDigest(), stored.contentDigest());
        assertThrows(IllegalArgumentException.class, () -> PanRule.fromStoredCopy("<rules/>", 0));
        assertThrows(IllegalArgumentException.class, () -> PanRule.fromStoredCopy(
                "<!DOCTYPE entry [<!ENTITY x SYSTEM \"file:///nowhere\">]><entry name=\"a\" uuid=\"b\">&x;</entry>", 0));
    }

    @Test
    void theReadsAndTheRunOfOneRuleHoldForEveryUnmeasuredBehaviour() {
        for (PanBehaviour behaviour : PanBehaviour.everyVariant(1024)) {
            panorama.close();
            start(behaviour);
            PanSession session = signIn();
            assertFalse(accepted(client.pendingChanges(session)), behaviour.toString());
            PanChangeSummary clean = accepted(client.changeSummary(session, false));
            assertEquals(List.of(), clean.deviceGroups());
            assertEquals(Optional.of(List.of()), clean.administrators());
            accepted(client.addConfigLock(session, DG, "job 1"));
            PanLock lock = accepted(client.configLocks(session)).get(0);
            assertEquals(ACCOUNT, lock.holder());
            PanRule stored = accepted(client.readRulebase(session, PRE, PanRuleChangeClient.View.RUNNING)).get(1);
            accepted(client.deleteRule(session, rule("rule-b")));
            assertTrue(accepted(client.pendingChanges(session)));
            PanChangeSummary dirty = accepted(client.changeSummary(session, true));
            assertEquals(List.of(DG), dirty.deviceGroups());
            assertEquals(behaviour.changeSummary() == PanBehaviour.ChangeSummary.DEVICE_GROUPS_AND_ADMINISTRATORS
                    ? Optional.of(List.of(ACCOUNT)) : Optional.empty(), dirty.administrators(), "not said is not nobody");
            accepted(client.createRule(session, PRE, stored));
            accepted(client.moveRule(session, rule("rule-b"), PanRuleChangeClient.Where.BEFORE, "rule-c"));
            List<PanRule> candidate = accepted(client.readRulebase(session, PRE, PanRuleChangeClient.View.CANDIDATE));
            assertEquals(List.of("rule-a", "rule-b", "rule-c"), candidate.stream().map(PanRule::name).toList());
            assertEquals(stored.contentDigest(), candidate.get(1).contentDigest(), behaviour.toString());
            accepted(client.commitPartial(session, DG));
        }
    }

    @Test
    void theChangeSummaryInPlainTextIsReadAsARealPanoramaWritesIt() {
        PanChangeSummary pending = PanAnswers.changeSummary(response("""


                Device groups:
                DG-TANGO-1
                DG-TANGO-2
                DG-TANGO-3

                Shared configuration

                Device and network configuration

                Other configuration
                """), true);
        assertEquals(List.of("DG-TANGO-1", "DG-TANGO-2", "DG-TANGO-3"), pending.deviceGroups());
        assertEquals(Optional.empty(), pending.administrators(), "the text names nobody");

        PanChangeSummary headings = PanAnswers.changeSummary(response("\nShared configuration\n\nOther configuration\n"), true);
        assertEquals(List.of(), headings.deviceGroups());
        assertEquals(Optional.empty(), headings.administrators());
    }

    @Test
    void theElementFormOfTheChangeSummaryIsStillRead() {
        PanChangeSummary summary = PanAnswers.changeSummary(response("<summary><device-group><member>DG-TANGO-1</member>"
                + "</device-group><admins><member>other-admin</member></admins></summary>"), true);
        assertEquals(List.of("DG-TANGO-1"), summary.deviceGroups());
        assertEquals(Optional.of(List.of("other-admin")), summary.administrators());
        assertEquals(Optional.of(List.of()), PanAnswers.changeSummary(response("<summary/>"), false).administrators());
    }

    @Test
    void anUnknownAnswerShapeIsNeverReadAsNothingThere() {
        for (String result : List.of("<summary><shared/></summary>", "<other/>", "", " \n\n ",
                "something else", "Device groups:\nDG-TANGO-1\n\nUnknown heading", "Device groups:\nDG-TANGO-1\n\nDG-TANGO-2",
                "Shared configuration\n\nShared configuration",
                "Device groups:\nDG-TANGO-1\n\nDevice groups:\nDG-TANGO-2", "Device groups:",
                "Device groups:\n\nShared configuration", "Device groups:\nDG-TANGO-1\nShared configuration",
                "Device groups:\nDG-TANGO-1\n<summary/>", "<summary/>Shared configuration")) {
            assertThrows(PanXml.Unreadable.class, () -> PanAnswers.changeSummary(response(result), true), result);
        }
        for (String result : List.of("", "<config-locks><lock name=\"a\"/></config-locks>",
                "<config-locks>held by someone</config-locks>")) {
            assertThrows(PanXml.Unreadable.class, () -> PanAnswers.locks(response(result), "config-locks"), result);
        }
        assertThrows(PanXml.Unreadable.class, () -> PanAnswers.pendingChanges(response("perhaps")));
        assertThrows(PanXml.Unreadable.class, () -> PanAnswers.rulebase(response("")));
        assertThrows(PanXml.Unreadable.class,
                () -> PanAnswers.rulebase(response("<rules><entry name=\"a\"/></rules>")), "a rule without UUID");
        assertThrows(PanXml.Unreadable.class,
                () -> PanAnswers.job(new PanJobId("1")).apply(response("<job><id>2</id><status>FIN</status>"
                        + "<result>OK</result></job>")), "the state of another job");
        org.w3c.dom.Element unlocated = response("<config-locks><entry name=\"a\"/></config-locks>");
        assertEquals(Optional.empty(), PanAnswers.locks(unlocated, "config-locks").get(0).location());
    }

    // ---- secrets ------------------------------------------------------------------------------------------------

    @Test
    void noPasswordOrKeyInLogsResultsOrExceptions() {
        List<String> seen = new ArrayList<>();
        Handler handler = new Handler() {
            @Override
            public void publish(LogRecord record) {
                seen.add(record.getMessage() + " " + java.util.Arrays.toString(record.getParameters()) + " "
                        + record.getThrown());
            }

            @Override
            public void flush() {
            }

            @Override
            public void close() {
            }
        };
        Logger root = Logger.getLogger("");
        Level level = root.getLevel();
        PrintStream out = System.out;
        PrintStream err = System.err;
        ByteArrayOutputStream printed = new ByteArrayOutputStream();
        try {
            root.addHandler(handler);
            System.setOut(new PrintStream(printed, true, StandardCharsets.UTF_8));
            System.setErr(new PrintStream(printed, true, StandardCharsets.UTF_8));
            PanResult<PanSession> signedIn = client.signIn(ACCOUNT, PASSWORD.toCharArray());
            PanSession session = accepted(signedIn);
            seen.add(signedIn + " " + session + " " + client);
            accepted(client.systemInfo(session));
            for (SimFault fault : List.of(SimFault.lostAfter(), SimFault.brokenBodyAfter(), SimFault.httpError(500),
                    SimFault.errorCode("12", "no"))) {
                panorama.fault(panorama.requests().size() + 1, fault);
                seen.add(String.valueOf(client.systemInfo(session)));
            }
            panorama.presentOtherCertificate();
            seen.add(String.valueOf(client.systemInfo(session)));
        } finally {
            System.setOut(out);
            System.setErr(err);
            root.removeHandler(handler);
            root.setLevel(level);
        }
        String sessionKey = panorama.requests().get(1).headers().get("x-pan-key");
        String everything = String.join("\n", seen) + printed.toString(StandardCharsets.UTF_8);
        assertFalse(everything.contains(PASSWORD));
        assertFalse(everything.contains(sessionKey));
    }

    // ---- helpers ------------------------------------------------------------------------------------------------

    private PanRuleChangeClient client(Duration timeout, PanManagerPin pin) {
        Duration bound = TestTimeouts.scaled(timeout);
        GateRegistryPort gates = key -> open.stream().filter(line -> line.gateKey().equals(key))
                .map(line -> row(line, SignOffState.SIGNED_OFF, line.actionClass())).toList();
        return new PanRuleChangeClient(panorama.host(), panorama.port(), gates, () -> switchedOn, pin,
                new PanRuleChangeClient.Times(bound, bound, bound, PanRuleChangeClient.Times.CONTRACT.tooManyLogins()),
                pauses::add);
    }

    private static PanManagerPin pinOf(PanoramaSimulator manager) {
        String accepted = manager.certificate().fingerprintSha256();
        return certificate -> accepted.equals(certificate.fingerprintSha256()) ? Acceptance.ACCEPTED : Acceptance.CHANGED;
    }

    private static GateRow row(PanRequestLine line, SignOffState state, ActionClass actionClass) {
        return new GateRow(line.gateId(), "palo_alto", "panorama", "not_applicable", "PAN_XML_API", line.gateId(),
                actionClass, state, 60, "none", "none", "none", "none", "none", List.of(), "test");
    }

    private PanSession signIn() {
        return accepted(client.signIn(ACCOUNT, PASSWORD.toCharArray()));
    }

    private static <T> T accepted(PanResult<T> result) {
        if (result instanceof PanResult.Accepted<T> answer) {
            return answer.value();
        }
        throw new AssertionError("not accepted: " + result);
    }

    private static PanRuleRef rule(String name) {
        return new PanRuleRef(PRE, name);
    }

    private List<PanoramaSimulator.Rule> rules() {
        return panorama.candidate(DG, PanoramaSimulator.PRE);
    }

    private SimulatedManager.Request last() {
        return panorama.requests().get(panorama.requests().size() - 1);
    }

    /** The form fields in the order sent, decoded. */
    private static List<String> fields(String body) {
        return java.util.Arrays.stream(body.split("&"))
                .map(field -> URLDecoder.decode(field, StandardCharsets.UTF_8)).toList();
    }

    @Test
    void aBlankChangeSummaryMeansNothingPendingOnlyWhenTheManagerSaidNoPendingChanges() {
        for (String inside : List.of("<result></result>", "<result/>", "<result>\n  \n</result>",
                "<result total-count=\"0\"/>", "", "\n  ")) {
            org.w3c.dom.Element answer = PanXml.parse("<response status=\"success\">" + inside + "</response>");
            PanChangeSummary none = PanAnswers.changeSummary(answer, false);
            assertEquals(List.of(), none.deviceGroups(), inside);
            assertEquals(Optional.of(List.of()), none.administrators(), inside);
            assertThrows(PanXml.Unreadable.class, () -> PanAnswers.changeSummary(answer, true), inside);
        }
        for (String inside : List.of("<summary/>", "<msg>done</msg>", "done")) {
            org.w3c.dom.Element answer = PanXml.parse("<response status=\"success\">" + inside + "</response>");
            assertThrows(PanXml.Unreadable.class, () -> PanAnswers.changeSummary(answer, false), inside);
        }
    }

    @Test
    void everyKnownHeadingMayBeWrittenInAnyCaseWithAColonAndCarryItsOwnList() {
        for (String heading : List.of("Shared configuration", "Device and network configuration", "Other configuration",
                "Templates", "Template stacks", "Log collector groups", "Collector groups",
                "Wildfire appliance clusters")) {
            for (String written : List.of(heading, heading + ":", "  " + heading.toUpperCase(java.util.Locale.ROOT) + " :  ")) {
                PanChangeSummary summary = PanAnswers.changeSummary(response(written + "\nTPL-TANGO-1\nTPL-TANGO-2"), true);
                assertEquals(List.of(), summary.deviceGroups(), written);
            }
        }
        PanChangeSummary mixed = PanAnswers.changeSummary(response(
                "device GROUPS\nDG-TANGO-1\n\nTemplates:\nTPL-TANGO-1\n\nShared configuration\nTemplate stacks"), true);
        assertEquals(List.of("DG-TANGO-1"), mixed.deviceGroups());
    }

    @Test
    void anUnreadableAnswerSaysItsShapeAndNoName() {
        assertEquals("blank", shape(response("")));
        assertEquals("no result element, blank", shape(PanXml.parse("<response status=\"success\"/>")));
        assertEquals("text with 4 lines, 1 known headings, 3 unknown lines; headings seen: \"Unknown places:\"",
                shape(response("Templates\nTPL-TANGO-1\n\nUnknown places:\nDG-TANGO-SECRET")));
        assertEquals("elements: summary, shared, 1 other element names",
                shape(response("<summary><shared/><DG-TANGO-SECRET/></summary>")));
        assertEquals("mixed: elements: summary; text with 1 lines, 0 known headings, 1 unknown lines",
                shape(response("<summary/>DG-TANGO-SECRET")));
        StringBuilder many = new StringBuilder("<summary>");
        for (char tag = 'a'; tag < 'm'; tag++) {
            many.append('<').append(tag).append("/>");
        }
        assertEquals("elements: summary, a, b, c, d, e, f, g, h, i, +3 more", shape(response(many + "</summary>")));
        for (String line : List.of("tango-9:", "a: b:", "A heading far too long to be one of the vendor:", "DG TANGO")) {
            assertFalse(shape(response(line)).contains(line), line);
        }
        assertEquals("elements: config-locks, lock",
                assertThrows(PanXml.Unreadable.class, () -> PanAnswers.locks(
                        response("<config-locks><lock name=\"DG-TANGO-SECRET\"/></config-locks>"), "config-locks")).shape());
    }

    private static String shape(org.w3c.dom.Element answer) {
        PanXml.Unreadable unreadable =
                assertThrows(PanXml.Unreadable.class, () -> PanAnswers.changeSummary(answer, true));
        assertEquals("unreadable XML", unreadable.getMessage());
        return unreadable.shape();
    }

    private static org.w3c.dom.Element response(String result) {
        return PanXml.parse("<response status=\"success\"><result>" + result + "</result></response>");
    }
}
