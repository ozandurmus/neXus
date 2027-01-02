package com.securityexpert.nexus.ui2.service.change;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;

import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeLiveLines;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyRuleIndexRepository;
import com.securityexpert.nexus.ui2.persistence.policy.RuleChangeJobRepository;
import com.securityexpert.nexus.ui2.persistence.rulechange.RuleChangeRunRepository;
import com.securityexpert.nexus.ui2.persistence.rulechange.RuleChangeSettingsRepository;
import com.securityexpert.nexus.ui2.platform.JobWindowPolicy;
import com.securityexpert.nexus.ui2.platform.policyedit.CellTerm;
import com.securityexpert.nexus.ui2.platform.policyedit.EditOperation;
import com.securityexpert.nexus.ui2.platform.policyedit.EditOrder;
import com.securityexpert.nexus.ui2.platform.policyedit.NameFormats;
import com.securityexpert.nexus.ui2.platform.policyedit.Place;
import com.securityexpert.nexus.ui2.platform.policyedit.RuleWriteJobs;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeLock;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeRequestLines;
import com.securityexpert.nexus.ui2.policy.PanRehearsalFacts;
import com.securityexpert.nexus.ui2.policy.CpObjectInventory;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.RehearsalProof;
import com.securityexpert.nexus.ui2.policy.RuleChangeDigest;
import com.securityexpert.nexus.ui2.policy.RuleComparison;
import com.securityexpert.nexus.ui2.policy.StoredRuleContent;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;

/** {@code RULE_CHANGE_JOBS_CONTRACT_V2} sections 2, 4 and 5: the write job made from a narrowing, and what refuses it. */
class RuleChangeWriteServiceTest {

    private static final String POLICY = "policy-1", SOURCE = "mgr-1", DOMAIN = "domain-1";
    private static final String ANCHOR = "11111111-0000-4000-8000-000000000001";
    private static final String REQUEST = "OCO123456";
    private static final Instant NOW = Instant.parse("2026-12-27T06:00:00Z");
    private static final CellTerm CLIENT = new CellTerm.Address("198.51.100.10");
    private static final CellTerm SERVER = new CellTerm.Address("192.0.2.10");
    private static final CellTerm HTTPS = new CellTerm.Port(CellTerm.Protocol.TCP, 443);

    private final Map<String, PolicySnapshot.PolicyObject> objects = new LinkedHashMap<>();
    private final List<CpObjectInventory.Item> items = new ArrayList<>();
    private final RuleChangeJobRepository jobs = mock(RuleChangeJobRepository.class);
    private final RuleChangeSettingsRepository settings = mock(RuleChangeSettingsRepository.class);
    private final RuleChangeWriteService service = new RuleChangeWriteService(jobs, settings,
            () -> Map.of(POLICY, "DELIVERED"), Clock.fixed(NOW, ZoneOffset.UTC));
    private String listStatus = "RESOLVED";

    RuleChangeWriteServiceTest() {
        object("any", "ANY", "any");
        object("targets", "Policy Targets", "gateway");
        object("net-users", "net-users", "address", "subnet4: 198.51.100.0", "mask-length4: 24");
        object("net-servers", "net-servers", "address", "subnet4: 192.0.2.0", "mask-length4: 24");
        object("svc-low", "low-ports", "service", "protocol: tcp", "port: 1-1024");
        listed("net-users", "net-users", "network", "subnet4: 198.51.100.0", "mask-length4: 24");
        listed("net-servers", "net-servers", "network", "subnet4: 192.0.2.0", "mask-length4: 24");
        listed("svc-low", "low-ports", "service-tcp", "port: 1-1024");
        when(settings.dailyRuleLimit(SOURCE)).thenReturn(200);
        when(settings.jobRuleLimit(SOURCE)).thenReturn(3);
        rehearsed(green());
    }

    /** What a rehearsal shows when every fact of an order held. */
    private static RehearsalProof.Rehearsal green() {
        var facts = new LinkedHashMap<String, String>();
        for (String key : List.of("T1 NAME_SEARCH_ANSWERED", "T2 READ_HOST", "T2 READ_SERVICE_TCP",
                "T4 HOST_READ_BACK_SAME", "T5 SERVICE_TCP_MATCH_FOR_ANY_FALSE", "T5 SERVICE_TCP_PLAIN_PORT",
                "T6 PLACED_ABOVE", "T6 NAME_KEPT", "T6 COMMENT_KEPT", "T6 UNSENT_TIME_IS_ANY", "T6 UNSENT_VPN_IS_ANY",
                "T6 UNSENT_CONTENT_IS_ANY", "T8 SESSIONS_UNDERSTOOD", "T9 LOCK_RELEASED", "T9 RULES_GONE",
                "T9 OBJECTS_GONE")) {
            facts.put(key, "YES");
        }
        facts.put("T7 LOCK_SEEN_BY_OTHERS", "LOCKED_BY_OTHER_SESSION");
        return new RehearsalProof.Rehearsal(facts, Set.of());
    }

    /** What the store finds for the same order; null: no rehearsal of it. */
    private void rehearsed(RehearsalProof.Rehearsal seen) {
        when(jobs.rehearsal(eq(SOURCE), any(), any(), any())).thenReturn(Optional.ofNullable(seen));
    }

    @Test
    void theJobHoldsTheLabelTheObjectsAndTheRuleWithTheBodiesARunWouldSend() {
        var answer = create(false, add(CLIENT, SERVER, HTTPS), label());

        assertEquals(201, answer.status(), answer.body()::toString);
        var stored = stored();
        assertEquals(List.of("LABEL", "OBJECT", "OBJECT", "OBJECT", "RULE"), stored.write().items().stream()
                .map(RuleChangeJobRepository.WriteItem::kind).toList());
        assertEquals(List.of("W9", "W3", "W3", "W6", "W8"), stored.write().items().stream()
                .map(RuleChangeJobRepository.WriteItem::requestLine).toList());
        assertEquals("{\"layer\":\"Network\",\"uid\":\"" + ANCHOR + "\",\"comments\":\"old text TO-NARROW\"}",
                body(stored, 0));
        assertEquals("{\"name\":\"H_198.51.100.10\",\"ip-address\":\"198.51.100.10\"}", body(stored, 1));
        assertEquals("{\"name\":\"TCP443\",\"port\":\"443\",\"match-for-any\":false}", body(stored, 3));
        assertEquals("{\"layer\":\"Network\",\"position\":{\"above\":\"" + ANCHOR + "\"},\"name\":\"OCO-11111111-1\","
                + "\"source\":[{\"newObject\":\"H_198.51.100.10\"}],\"destination\":[{\"newObject\":\"H_192.0.2.10\"}],"
                + "\"service\":[{\"newObject\":\"TCP443\"}],\"action\":\"Accept\",\"track\":{\"type\":\"Log\","
                + "\"accounting\":false,\"alert\":\"false\",\"per-connection\":false,\"per-session\":false},"
                + "\"install-on\":[\"Policy Targets\"],\"enabled\":true,\"comments\":\"" + REQUEST + "\"}",
                body(stored, 4));
        assertEquals(List.of("rule_change_c1", "rule_change_c2", "rule_change_c7", "rule_change_w10", "rule_change_w2",
                "rule_change_w1", "rule_change_w3", "rule_change_w6", "rule_change_w8", "rule_change_w9"),
                stored.write().header().requestLines());
        assertEquals(5, stored.write().header().changeCount());
        assertEquals("WRITE", stored.job().action());
        assertEquals("CHECKED", stored.job().state());
        assertEquals(1, stored.job().selectedRules());
        assertEquals(64, stored.job().digest().length());
        assertEquals("DELIVERED", stored.part().delivery());
    }

    /** A Palo Alto policy has its own planner: the Check Point one makes no job of it, whoever calls it. */
    @Test
    void theCheckPointPlannerMakesNoJobForAPaloAltoPolicy() {
        var panorama = new PanFixture();
        var snapshot = panorama.snapshot();
        var rule = PanFixture.anchor(snapshot);
        String digest = StoredRuleContent.of(snapshot, rule).map(RuleComparison::digest).orElseThrow();
        var order = new EditOrder(PanFixture.SOURCE, snapshot.metadata().containerId(), EditOrder.Basis.NARROWING,
                new EditOrder.Origin("order-1", REQUEST, "person", Optional.empty()),
                List.of(new EditOperation.AddRule(new Place(PanFixture.ANCHOR, digest), List.of(CLIENT), List.of(SERVER),
                        List.of(HTTPS), Optional.empty())));

        for (boolean rehearsal : List.of(true, false)) {
            var answer = service.create(order, snapshot, lists(), NameFormats.DEFAULTS, Map.of(),
                    new RuleWriteJobs.Settings(null, "EXACT", rehearsal, "person"));

            assertEquals(409, answer.status(), answer.body()::toString);
            assertEquals("PLAN_REFUSED", answer.body().get("code"));
            assertEquals("This order is made for a Check Point policy only.", answer.body().get("message"));
        }
        verifyNoInteractions(jobs, settings);
    }

    /** Panorama: the plan from a narrowing is kept as a rehearsal job; before a rehearsal of it there is no real run. */
    @Test
    void aPaloAltoPlanIsKeptAsARehearsalJobAndItsRealRunNeedsThatRehearsal() {
        var panorama = new PanFixture();
        var snapshot = panorama.snapshot();
        var rule = PanFixture.anchor(snapshot);
        String digest = StoredRuleContent.of(snapshot, rule).map(RuleComparison::digest).orElseThrow();
        var order = new EditOrder(PanFixture.SOURCE, snapshot.metadata().containerId(), EditOrder.Basis.NARROWING,
                new EditOrder.Origin("order-1", REQUEST, "person", Optional.empty()),
                List.of(new EditOperation.AddRule(new Place(PanFixture.ANCHOR, digest), List.of(CLIENT), List.of(SERVER),
                        List.of(HTTPS), Optional.empty()),
                        new EditOperation.SetComment(PanFixture.ANCHOR, digest, EditOperation.CommentKind.LABEL,
                                "narrowed")));
        Map<String, String> labelled = Map.of("narrowed", "TO-NARROW");

        rehearsed(null);
        var real = service.createPanorama(order, snapshot, panorama.objects(), NameFormats.DEFAULTS, labelled,
                new RuleWriteJobs.Settings(null, "EXACT", false, "person"));
        assertEquals(409, real.status(), real.body()::toString);
        assertEquals("REHEARSAL_REQUIRED", real.body().get("code"));
        nothingStored();

        var answer = service.createPanorama(order, snapshot, panorama.objects(), NameFormats.DEFAULTS, labelled,
                new RuleWriteJobs.Settings(null, "EXACT", true, "person"));

        assertEquals(201, answer.status(), answer.body()::toString);
        var stored = stored();
        assertTrue(stored.write().rehearsal());
        assertEquals("PAN", stored.part().vendor());
        List<String> itemLines = stored.write().items().stream()
                .map(RuleChangeJobRepository.WriteItem::requestLine).toList();
        assertEquals("A6", itemLines.get(0));
        assertEquals("A4", itemLines.get(itemLines.size() - 1));
        assertTrue(Set.of("A1", "A2", "A3").containsAll(itemLines.subList(1, itemLines.size() - 1)),
                itemLines::toString);
        List<String> requestLines = stored.write().header().requestLines();
        assertTrue(requestLines.containsAll(List.of("rule_change_a4", "rule_change_a5", "rule_change_a6")),
                requestLines::toString);
        assertFalse(requestLines.contains("rule_change_p9"), "a rehearsal is never approved to commit");
        var kept = RuleChangeWriteService.ordered(stored.write().header().planJson()).orElseThrow();
        assertTrue(kept.proven());
        assertEquals(PanFixture.GROUP, kept.write().target());
        assertEquals(List.of("line:" + PanFixture.GROUP, "below:" + PanFixture.CHILD), kept.write().scopes());
        assertEquals(stored.job().digest(), RuleChangeDigest.write(null, kept.settings(), requestLines, kept.write()),
                "what is read back is what was approved");
    }

    /**
     * PO 2027-01-01: the finished rehearsal of a Palo Alto order becomes its real run, also when a person accepted the
     * validation warning, and what that run wrote can be taken back.
     */
    @Test
    void aFinishedPaloAltoRehearsalBecomesTheRealRunAndThatIsTakenBack() {
        var panorama = new PanFixture();
        var snapshot = panorama.snapshot();
        String digest = StoredRuleContent.of(snapshot, PanFixture.anchor(snapshot)).map(RuleComparison::digest)
                .orElseThrow();
        var order = new EditOrder(PanFixture.SOURCE, snapshot.metadata().containerId(), EditOrder.Basis.NARROWING,
                new EditOrder.Origin("order-1", REQUEST, "person", Optional.empty()),
                List.of(new EditOperation.AddRule(new Place(PanFixture.ANCHOR, digest), List.of(CLIENT), List.of(SERVER),
                        List.of(HTTPS), Optional.empty()),
                        new EditOperation.SetComment(PanFixture.ANCHOR, digest, EditOperation.CommentKind.LABEL,
                                "narrowed")));
        assertEquals(201, service.createPanorama(order, snapshot, panorama.objects(), NameFormats.DEFAULTS,
                Map.of("narrowed", "TO-NARROW"), new RuleWriteJobs.Settings(null, "EXACT", true, "person")).status());
        var kept = stored();
        // As the run left it: everything taken back, each item with its last note.
        var rehearsal = new Stored(inState(kept.job(), "DONE"), kept.part(), new RuleChangeJobRepository.Write(true,
                kept.write().header(), kept.write().items().stream().map(item -> new RuleChangeJobRepository.WriteItem(
                        item.seq(), item.kind(), item.name(), item.requestLine(), item.requestBodyJson(), "TAKEN_BACK",
                        "REMOVED")).toList()));
        String id = rehearsal.job().jobId();
        var runs = mock(RuleChangeRunRepository.class);
        var run = running(rehearsal, runs, "DONE");
        var made = new AtomicReference<Stored>();
        doAnswer(call -> {
            made.set(new Stored(call.getArgument(0), call.getArgument(1), call.getArgument(2)));
            holds(made.get());
            return null;
        }).when(jobs).createWrite(any(), any(), any(), eq("person"));
        var realRun = new RuleChangeJobApi.FollowUpRequest("REAL_RUN", null);
        var facts = new LinkedHashMap<String, String>();
        PanRehearsalFacts.needed(RuleChangeWriteService.ordered(kept.write().header().planJson()).orElseThrow().write())
                .forEach(fact -> facts.put(fact.key(), "YES"));

        facts.put(PanRehearsalFacts.VALIDATED.key(), "NO");
        rehearsed(new RehearsalProof.Rehearsal(Map.copyOf(facts), Set.of()));
        assertEquals("REHEARSAL_FACT_OPEN", refusal(() -> run.followUp(id, realRun, "person")));
        assertNull(made.get());

        facts.put(PanRehearsalFacts.VALIDATED.key(), PanRehearsalFacts.WARNED_ACCEPTED);
        rehearsed(new RehearsalProof.Rehearsal(Map.copyOf(facts), Set.of()));
        var view = run.followUp(id, realRun, "person");

        assertNotEquals(id, view.jobId());
        assertFalse(view.write().rehearsal());
        assertTrue(view.write().realRunAllowed(), view.write().realRunBlockedBy()::toString);
        verify(jobs, never()).cancel(any(), any());
        var real = made.get();
        var lines = new ArrayList<>(kept.write().header().requestLines());
        lines.add("rule_change_p9");
        assertEquals(lines, real.write().header().requestLines());
        assertEquals(Set.of("PLANNED"), real.write().items().stream().map(RuleChangeJobRepository.WriteItem::state)
                .collect(java.util.stream.Collectors.toSet()));
        assertEquals(kept.write().items().stream().map(RuleChangeJobRepository.WriteItem::requestBodyJson).toList(),
                real.write().items().stream().map(RuleChangeJobRepository.WriteItem::requestBodyJson).toList());
        var direct = service.createPanorama(order, snapshot, panorama.objects(), NameFormats.DEFAULTS,
                Map.of("narrowed", "TO-NARROW"), new RuleWriteJobs.Settings(null, "EXACT", false, "person"));
        assertEquals(201, direct.status(), direct.body()::toString);
        assertEquals(made.get().job().digest(), real.job().digest(), "as a real run ordered from the preview");

        // The take back: the rule by its UUID and the old description; the objects stay and have no UID on Panorama.
        String realId = real.job().jobId();
        when(runs.writeItems(realId)).thenReturn(real.write().items().stream().map(item ->
                new RuleChangeRunRepository.WriteItem(item.seq(), item.kind(), item.name(), "PROVEN", "",
                        "RULE".equals(item.kind()) ? "uid-rule" : null, item.requestLine(), null)).toList());
        var takeBack = madeTakeBack();
        running(real, runs, "DONE").followUp(realId, new RuleChangeJobApi.FollowUpRequest("TAKE_BACK", null), "person");

        assertEquals(RuleChangeRequestLines.panTakeBack(true), takeBack.get().write().header().requestLines());
        for (var item : takeBack.get().write().items()) {
            assertEquals("OBJECT".equals(item.kind()) ? "SKIPPED" : "PLANNED", item.state(), item.kind());
        }
        assertEquals(real.write().items().size(), takeBack.get().write().items().size());
    }

    private static RuleChangeJobRepository.Job inState(RuleChangeJobRepository.Job job, String state) {
        return new RuleChangeJobRepository.Job(job.jobId(), job.name(), job.action(), state, job.revision(),
                job.chosenCandidateId(), job.listMadeAt(), job.tickedClasses(), job.firstBatch(), job.rulesPerCommit(),
                job.description(), job.afterBatch(), job.commitWaitMinutes(), job.stopAfterFailures(), job.startAt(),
                job.digest(), job.lineCount(), job.selectedRules(), job.partCount(), job.candidatesJson(),
                job.createdAt(), job.updatedAt(), job.checkedAt(), job.cancelledAt());
    }

    /** No refusal by a number: above the day number a Palo Alto job is kept, warned of before approval and approved. */
    @Test
    void aPaloAltoPlanAboveTheDayNumberWarnsAndCanBeApproved() {
        var panorama = new PanFixture();
        var snapshot = panorama.snapshot();
        var rule = PanFixture.anchor(snapshot);
        String digest = StoredRuleContent.of(snapshot, rule).map(RuleComparison::digest).orElseThrow();
        var order = new EditOrder(PanFixture.SOURCE, snapshot.metadata().containerId(), EditOrder.Basis.NARROWING,
                new EditOrder.Origin("order-1", REQUEST, "person", Optional.empty()),
                List.of(new EditOperation.AddRule(new Place(PanFixture.ANCHOR, digest), List.of(CLIENT), List.of(SERVER),
                        List.of(HTTPS), Optional.empty())));
        when(settings.dailyRuleLimit(PanFixture.SOURCE)).thenReturn(200);
        when(jobs.newRulesWritten(eq(PanFixture.SOURCE), any())).thenReturn(200);
        String words = "This order passes the day number of 200 new rules: 200 are already written today and this order "
                + "adds 1. This is a warning; you decide.";

        var answer = service.createPanorama(order, snapshot, panorama.objects(), NameFormats.DEFAULTS, Map.of(),
                new RuleWriteJobs.Settings(null, "EXACT", true, "person"));

        assertEquals(201, answer.status(), answer.body()::toString);
        assertTrue(answer.body().get("warnings").toString().contains(words), answer.body()::toString);
        var stored = stored();
        var runs = mock(RuleChangeRunRepository.class);
        var run = running(stored, runs, "CHECKED");
        var preview = run.preview(stored.job().jobId(), null);
        assertEquals(List.of(new RuleChangeJobApi.WriteWarning("DAY_LIMIT", words)), preview.warnings());
        assertFalse(preview.blockers().contains("DAY_LIMIT"), preview.blockers()::toString);

        when(settings.accountExists("cred-1")).thenReturn(true);
        when(runs.approveWrite(any(), any(), any(), any(), eq("person")))
                .thenReturn(RuleChangeRunRepository.Approved.DONE);
        run.approve(stored.job().jobId(), new RuleChangeJobApi.ApproveRequest(stored.job().digest(),
                stored.job().selectedRules(), "cred-1", true, null), "person");
        verify(runs).approveWrite(any(), any(), any(), any(), eq("person"));
    }

    /** Golden: the Check Point plan and what its job approves are what they were before Palo Alto was planned. */
    @Test
    void theCheckPointPlanAndItsDigestStayByteForByte() throws JsonProcessingException {
        var plan = new StoredPolicyEditPlanner().plan(order(add(CLIENT, SERVER, HTTPS), label()), snapshot(), lists(),
                NameFormats.DEFAULTS, Map.of("narrowed", "TO-NARROW"));
        String golden = """
                {"policyCollectedAt":"2026-12-27T06:00:00Z","objectsCollectedAt":"2026-12-27T05:00:00Z",
                "rules":[{"state":"TO_WRITE","name":"OCO-11111111-1","comment":"OCO123456","action":"Accept",
                "track":["type=Log","accounting=false","alert=false","per-connection=false","per-session=false"],
                "installOn":["Policy Targets"],
                "source":[{"state":"NEW","type":"host","value":"198.51.100.10","name":"H_198.51.100.10","uid":null,
                "others":[],"anchorObjects":[],"why":null}],
                "destination":[{"state":"NEW","type":"host","value":"192.0.2.10","name":"H_192.0.2.10","uid":null,
                "others":[],"anchorObjects":[],"why":null}],
                "service":[{"state":"NEW","type":"service-tcp","value":"443","name":"TCP443","uid":null,
                "others":[],"anchorObjects":[],"why":null}],
                "place":{"anchorUid":"11111111-0000-4000-8000-000000000001","number":7,"name":"wide-rule","layer":"Network"},
                "existing":null,
                "notWider":{"state":"INSIDE","cell":null,"reason":"Every part of the new rule is inside the old rule.",
                "verdict":"INSIDE"}}],
                "labels":[{"anchorUid":"11111111-0000-4000-8000-000000000001","number":7,"name":"wide-rule",
                "comment":"old text TO-NARROW","changed":true}],
                "newObjects":[{"name":"H_198.51.100.10","type":"host","value":"198.51.100.10"},
                {"name":"H_192.0.2.10","type":"host","value":"192.0.2.10"},
                {"name":"TCP443","type":"service-tcp","value":"443"}],
                "warnings":[],"refusals":[],
                "notWider":{"state":"INSIDE","inside":1,"wider":0,"cannotTell":0}}
                """.replace("\n", "");
        assertEquals(golden, new ObjectMapper().writeValueAsString(plan));

        create(false, add(CLIENT, SERVER, HTTPS), label());
        var write = new RuleChangeDigest.Write(SOURCE, "domain-one", REQUEST, ANCHOR, anchorDigest(),
                List.of(new RuleChangeDigest.NewRule("OCO-11111111-1", ANCHOR, REQUEST, List.of("new:H_198.51.100.10"),
                        List.of("new:H_192.0.2.10"), List.of("new:TCP443"), "Accept",
                        List.of("type=Log", "accounting=false", "alert=false", "per-connection=false",
                                "per-session=false"),
                        List.of("Policy Targets"))),
                List.of(new RuleChangeDigest.WriteObject("host", "H_198.51.100.10", "198.51.100.10", null),
                        new RuleChangeDigest.WriteObject("host", "H_192.0.2.10", "192.0.2.10", null),
                        new RuleChangeDigest.WriteObject("service-tcp", "TCP443", "443", null)),
                "TO-NARROW", "old text TO-NARROW", List.of(), 5);
        assertEquals(RuleChangeDigest.write(null, RuleChangeDigest.writeSettings("false", "EXACT"),
                List.of("rule_change_c1", "rule_change_c2", "rule_change_c7", "rule_change_w10", "rule_change_w2",
                        "rule_change_w1", "rule_change_w3", "rule_change_w6", "rule_change_w8", "rule_change_w9"),
                write), stored().job().digest());
    }

    @Test
    void anObjectThatExistsIsReusedAndARehearsalIsAnotherApproval() {
        listed("h1", "some-client", "host", "ipv4-address: 198.51.100.10");

        create(false, add(CLIENT, SERVER, HTTPS));
        create(true, add(CLIENT, SERVER, HTTPS));

        var captured = ArgumentCaptor.forClass(RuleChangeJobRepository.Job.class);
        var write = ArgumentCaptor.forClass(RuleChangeJobRepository.Write.class);
        verify(jobs, org.mockito.Mockito.times(2)).createWrite(captured.capture(), any(), write.capture(), eq("person"));
        assertEquals(2, write.getAllValues().get(0).items().stream().filter(i -> "OBJECT".equals(i.kind())).count());
        assertTrue(write.getAllValues().get(0).items().get(2).requestBodyJson().contains("\"source\":[\"h1\"]"));
        assertNotEquals(captured.getAllValues().get(0).digest(), captured.getAllValues().get(1).digest());
    }

    /** The run compares a service chosen with its handler with this type and port; a plain one keeps its old writing. */
    @Test
    void aChosenServiceWithAHandlerIsOrderedWithItsTypeAndPortAndNotCreated() {
        listed("s1", "https", "service-tcp", "port: 443", "protocol: HTTPS");
        listed("h1", "some-client", "host", "ipv4-address: 198.51.100.10");

        var answer = create(true, add(CLIENT, SERVER, HTTPS));

        assertEquals(201, answer.status(), answer.body()::toString);
        var stored = stored();
        var order = RuleChangeWriteService.ordered(stored.write().header().planJson()).orElseThrow();
        assertEquals(List.of(new RuleChangeDigest.WriteObject("host", "H_192.0.2.10", "192.0.2.10", null),
                new RuleChangeDigest.WriteObject(null, null, null, "h1"),
                new RuleChangeDigest.WriteObject("service-tcp", "https", "443", "s1")), order.write().objects());
        assertEquals(List.of("uid:s1"), order.write().rules().get(0).service());
        assertEquals(List.of("OBJECT", "RULE"), stored.write().items().stream()
                .map(RuleChangeJobRepository.WriteItem::kind).toList());
        assertEquals(stored.job().digest(), RuleChangeDigest.write(null, order.settings(),
                stored.write().header().requestLines(), order.write()), "what is read back is what was approved");
        var shown = reading(stored).read(stored.job().jobId(), false).write();
        assertEquals(List.of(new RuleChangeJobApi.WriteEntry("https", true)), shown.rules().get(0).service().entries());
        assertTrue(shown.warnings().stream().anyMatch(w -> w.text().contains("the existing service https is used")));
    }

    @Test
    void theManagersWordsStandAtTheRefusedItemAndAreWithheldFromTheMaskedView() {
        create(true, add(CLIENT, SERVER, HTTPS));
        var planned = stored();
        String id = planned.job().jobId();
        var items = planned.write().items().stream().map(i -> new RuleChangeJobRepository.WriteItem(i.seq(), i.kind(),
                i.name(), i.requestLine(), i.requestBodyJson(), i.seq() == 3 ? "REFUSED" : i.state(),
                i.seq() == 3 ? "REFUSED_err_validation_failed" : i.note())).toList();
        var stored = new Stored(planned.job(), planned.part(), new RuleChangeJobRepository.Write(true,
                planned.write().header(), items));
        when(jobs.liveNotes(id, RuleChangeLiveLines.MANAGER_REFUSAL)).thenReturn(List.of(
                RuleChangeLiveLines.refusal("item-3", "an earlier answer"),
                RuleChangeLiveLines.refusal("item-3", "Validation failed; warnings: [SYNTH] uses the port"),
                RuleChangeLiveLines.refusal("", "publish refused")));
        String words = "Validation failed; warnings: [SYNTH] uses the port";

        var write = reading(stored).read(id, false).write();
        assertEquals(java.util.Arrays.asList(null, null, words),
                write.objects().stream().map(RuleChangeJobApi.WriteObject::managerWords).toList());
        assertNull(write.rules().get(0).managerWords());
        assertEquals("Withheld in AIView", reading(stored).read(id, true).write().objects().get(2).managerWords());

        var runs = mock(RuleChangeRunRepository.class);
        when(runs.writeItems(id)).thenReturn(List.of(
                new RuleChangeRunRepository.WriteItem(3, "OBJECT", "TCP443", "REFUSED", "REFUSED_err_validation_failed",
                        null, "W6", null)));
        var run = running(stored, runs, "STOPPED");
        assertEquals(words, run.run(id, false).rules().get(0).managerWords());
        assertEquals("Withheld in AIView", run.run(id, true).rules().get(0).managerWords());
    }

    @Test
    void whatCannotBeProvenMakesNoJob() {
        listStatus = "TYPE_INCOMPLETE";

        var answer = create(false, add(CLIENT, SERVER, HTTPS));

        assertEquals(409, answer.status());
        assertEquals("CANNOT_TELL", answer.body().get("code"));
        nothingStored();
    }

    @Test
    void aRefusedPlanMakesNoJob() {
        listed("h1", "H_192.0.2.10", "host", "ipv4-address: 192.0.2.11");

        var answer = create(false, add(CLIENT, SERVER, HTTPS));

        assertEquals("PLAN_REFUSED", answer.body().get("code"));
        nothingStored();
    }

    /** No refusal by a number: above the day number a publishing job is kept and warned of. */
    @Test
    void theDayNumberWarnsAPublishingJobAndRefusesNothing() {
        when(settings.dailyRuleLimit(SOURCE)).thenReturn(3);
        // 2026-12-27 begins at 21:00 UTC of the day before (GMT+3).
        when(jobs.newRulesWritten(SOURCE, Instant.parse("2026-12-26T21:00:00Z"))).thenReturn(3);

        var answer = create(false, add(CLIENT, SERVER, HTTPS));

        assertEquals(201, answer.status(), answer.body()::toString);
        assertEquals(List.of(new RuleChangeJobApi.WriteWarning("DAY_LIMIT", "This order passes the day number of 3 new "
                + "rules: 3 are already written today and this order adds 1. This is a warning; you decide.")),
                warnings(answer, "DAY_LIMIT"));
    }

    @Test
    void moreThanOneHundredChangesInOnePublishOnlyWarn() {
        var operations = new ArrayList<EditOperation>();
        for (int i = 1; i <= 60; i++) {
            operations.add(add(new CellTerm.Address("198.51.100." + i), SERVER, HTTPS));
        }

        var answer = create(true, operations.toArray(EditOperation[]::new));

        assertEquals(201, answer.status(), answer.body()::toString);
        int changes = stored().write().header().changeCount();
        assertTrue(changes > 100, () -> String.valueOf(changes));
        assertEquals(List.of(new RuleChangeJobApi.WriteWarning("TOO_MANY_CHANGES", "This order holds " + changes
                + " changes in one publish. A publish of more than 100 changes has not been proven. This is a warning; "
                + "you decide.")), warnings(answer, "TOO_MANY_CHANGES"));
    }

    @Test
    void aRealRunNeedsARehearsalOfTheSameOrder() {
        rehearsed(null);

        var refused = create(false, add(CLIENT, SERVER, HTTPS));

        assertEquals("REHEARSAL_REQUIRED", refused.body().get("code"));
        assertEquals(RehearsalProof.NONE, refused.body().get("message"));
        nothingStored();
        assertEquals(201, create(true, add(CLIENT, SERVER, HTTPS)).status());
    }

    @Test
    void anOpenFactKeepsTheRealRunShutAndIsSaidInWords() {
        var facts = new LinkedHashMap<>(green().facts());
        facts.remove("T7 LOCK_SEEN_BY_OTHERS");
        rehearsed(new RehearsalProof.Rehearsal(facts, Set.of()));
        String open = "Open fact T7: another session sees the narrowed rule locked (the rehearsal did not observe it).";

        var refused = create(false, add(CLIENT, SERVER, HTTPS), label());

        assertEquals("REHEARSAL_FACT_OPEN", refused.body().get("code"), refused.body()::toString);
        assertEquals(open, refused.body().get("message"));
        nothingStored();

        create(true, add(CLIENT, SERVER, HTTPS), label());
        var stored = stored();
        var write = reading(stored).read(stored.job().jobId(), false).write();
        assertFalse(write.realRunAllowed());
        assertEquals(List.of(open), write.realRunBlockedBy());
    }

    @Test
    void anOrderWithMoreNewRulesThanOneJobWritesIsWarnedOfAndApprovedAsARealRun() {
        when(settings.jobRuleLimit(SOURCE)).thenReturn(1);
        var answer = create(false, add(CLIENT, SERVER, HTTPS),
                add(new CellTerm.Address("198.51.100.11"), SERVER, HTTPS));
        assertEquals(201, answer.status(), answer.body()::toString);
        var stored = stored();
        assertEquals(2, stored.job().selectedRules());
        var runs = mock(RuleChangeRunRepository.class);
        var run = running(stored, runs, "CHECKED");
        when(settings.accountExists("cred-1")).thenReturn(true);
        when(runs.approveWrite(any(), any(), any(), any(), eq("person")))
                .thenReturn(RuleChangeRunRepository.Approved.DONE);
        var words = new RuleChangeJobApi.WriteWarning("STEP_LIMIT", "This order writes 2 new rules, more than the 1 "
                + "new rules one job writes on this manager (Settings). This is a warning; you decide.");

        var preview = run.preview(stored.job().jobId(), null);

        assertEquals(List.of(words), warnings(answer, "STEP_LIMIT"));
        assertEquals(List.of(words), preview.warnings());
        assertFalse(preview.blockers().contains("STEP_LIMIT"), preview.blockers()::toString);
        run.approve(stored.job().jobId(), new RuleChangeJobApi.ApproveRequest(stored.job().digest(),
                stored.job().selectedRules(), "cred-1", true, null), "person");
        verify(runs).approveWrite(any(), any(), any(), any(), eq("person"));
    }

    /** The job page of a Panorama order: each thing its rehearsal has to show, proven or open. */
    @Test
    void theJobPageOfAPanoramaOrderListsWhatItsRehearsalProvedAndWhatIsOpen() {
        var panorama = new PanFixture();
        var snapshot = panorama.snapshot();
        String digest = StoredRuleContent.of(snapshot, PanFixture.anchor(snapshot)).map(RuleComparison::digest)
                .orElseThrow();
        var order = new EditOrder(PanFixture.SOURCE, snapshot.metadata().containerId(), EditOrder.Basis.NARROWING,
                new EditOrder.Origin("order-1", REQUEST, "person", Optional.empty()),
                List.of(new EditOperation.AddRule(new Place(PanFixture.ANCHOR, digest), List.of(CLIENT), List.of(SERVER),
                        List.of(HTTPS), Optional.empty())));
        var answer = service.createPanorama(order, snapshot, panorama.objects(), NameFormats.DEFAULTS, Map.of(),
                new RuleWriteJobs.Settings(null, "EXACT", true, "person"));
        assertEquals(201, answer.status(), answer.body()::toString);
        var stored = stored();
        String id = stored.job().jobId();
        var needed = PanRehearsalFacts.needed(RuleChangeWriteService.ordered(stored.write().header().planJson())
                .orElseThrow().write());

        var before = reading(stored).read(id, false).write().rehearsalFacts();
        when(jobs.rehearsalFacts(id)).thenReturn(Map.of(PanRehearsalFacts.SIGN_IN.key(), "YES",
                PanRehearsalFacts.VALIDATED.key(), "NO"));
        var after = reading(stored).read(id, false).write().rehearsalFacts();
        when(jobs.liveNotes(id)).thenReturn(List.of("another note",
                RuleChangeLiveLines.VALIDATION_DETAIL + "checked",
                RuleChangeLiveLines.VALIDATION_WARNING_ABOUT + "1 of 1: it names the device group",
                RuleChangeLiveLines.MANAGER_WARNING + "look at this"));
        assertEquals(List.of(new RuleChangeJobApi.ValidationLine("DETAIL", null, "checked"),
                new RuleChangeJobApi.ValidationLine("WARNING", "it names the device group", "look at this")),
                reading(stored).read(id, false).write().validationLines());
        var maskedLines = reading(stored).read(id, true).write().validationLines();
        assertTrue(maskedLines.stream().noneMatch(line -> line.text().equals("checked")
                || line.text().equals("look at this")), maskedLines::toString);
        assertEquals("it names the device group", maskedLines.get(1).about());

        assertEquals(needed.stream().map(PanRehearsalFacts.Fact::words).toList(),
                before.stream().map(RuleChangeJobApi.RehearsalFact::words).toList());
        assertTrue(before.stream().noneMatch(RuleChangeJobApi.RehearsalFact::proven), before::toString);
        assertEquals(List.of(PanRehearsalFacts.SIGN_IN.words()), after.stream()
                .filter(RuleChangeJobApi.RehearsalFact::proven).map(RuleChangeJobApi.RehearsalFact::words).toList());
    }

    @Test
    void theJobPageReadsTheOrderWithItsCellsAndTheMaskedViewGetsNoNameOfTheEstate() {
        create(true, add(CLIENT, SERVER, HTTPS), label());
        var stored = stored();
        var reading = reading(stored);

        var view = reading.read(stored.job().jobId(), false);

        var write = view.write();
        assertTrue(write.rehearsal());
        assertEquals(REQUEST, write.requestNumber());
        assertEquals("wide-rule", write.anchorName());
        assertEquals(7, write.anchorNumber());
        assertEquals(5, write.changes());
        assertEquals(1, write.rules().size());
        var rule = write.rules().get(0);
        assertEquals("PLANNED", rule.state());
        assertEquals(List.of(new RuleChangeJobApi.WriteEntry("H_198.51.100.10", false)), rule.source().entries());
        assertEquals(List.of("H_198.51.100.10", "H_192.0.2.10", "TCP443"),
                write.objects().stream().map(RuleChangeJobApi.WriteObject::name).toList());
        assertEquals("old text TO-NARROW", write.label().comment());
        assertTrue(view.items().isEmpty());

        var masked = reading.read(stored.job().jobId(), true).write();
        assertNull(masked.rules().get(0).source().entries());
        assertEquals(1, masked.rules().get(0).source().count());
        String text = masked.toString();
        for (String hidden : List.of("198.51.100.10", "192.0.2.10", "wide-rule", REQUEST, "old text", "OCO-11111111")) {
            assertTrue(!text.contains(hidden), hidden + " in " + text);
        }
    }

    @Test
    void theOtherKindOfRunIsANewJobOfTheSameOrderAndReplacesTheOldOne() {
        create(true, add(CLIENT, SERVER, HTTPS));
        var rehearsal = stored();
        var reading = reading(rehearsal);
        var runs = mock(RuleChangeRunRepository.class);
        String id = rehearsal.job().jobId();
        when(runs.job(id)).thenReturn(Optional.of(new RuleChangeRunRepository.RunJob(id, "WRITE", "CHECKED", 1,
                rehearsal.job().digest(), 0, 100, "", "GO_ON", 30, 1, null, 1, SOURCE, null, false, null)));
        var run = new RuleChangeRunService(reading, jobs, runs, settings, null, packages -> List.of(), null,
                new JobWindowPolicy(Clock.fixed(NOW, ZoneOffset.UTC), 360), new RuleChangeLock(true));
        var made = new AtomicReference<Stored>();
        doAnswer(call -> {
            made.set(new Stored(call.getArgument(0), call.getArgument(1), call.getArgument(2)));
            holds(made.get());
            return null;
        }).when(jobs).createWrite(any(), any(), any(), eq("person"));

        rehearsed(null);
        var refused = assertThrows(RuntimeException.class,
                () -> run.followUp(id, new RuleChangeJobApi.FollowUpRequest("REAL_RUN", null), "person"));
        assertEquals("REHEARSAL_REQUIRED", refused.getMessage());

        rehearsed(green());
        var view = run.followUp(id, new RuleChangeJobApi.FollowUpRequest("REAL_RUN", null), "person");

        assertNotEquals(id, view.jobId());
        assertFalse(view.write().rehearsal());
        verify(jobs).cancel(id, "person");
        // The digest is the one a real run ordered straight from the preview would have.
        var direct = mock(RuleChangeJobRepository.class);
        when(direct.rehearsal(eq(SOURCE), any(), any(), any())).thenReturn(Optional.of(green()));
        new RuleChangeWriteService(direct, settings, () -> Map.of(POLICY, "DELIVERED"), Clock.fixed(NOW, ZoneOffset.UTC))
                .create(order(add(CLIENT, SERVER, HTTPS)), snapshot(), lists(), NameFormats.DEFAULTS,
                        Map.of("narrowed", "TO-NARROW"), new RuleWriteJobs.Settings(null, "EXACT", false, "person"));
        var directJob = ArgumentCaptor.forClass(RuleChangeJobRepository.Job.class);
        verify(direct).createWrite(directJob.capture(), any(), any(), eq("person"));
        assertEquals(directJob.getValue().digest(), made.get().job().digest());
    }

    @Test
    void theApprovalOfARealRunNamesTheMissingRehearsalAndWarnsOfTheDayNumber() {
        create(false, add(CLIENT, SERVER, HTTPS));
        var stored = stored();
        var runs = mock(RuleChangeRunRepository.class);
        var run = running(stored, runs, "CHECKED");
        rehearsed(null);
        when(settings.dailyRuleLimit(SOURCE)).thenReturn(3);
        when(jobs.newRulesWritten(SOURCE, Instant.parse("2026-12-26T21:00:00Z"))).thenReturn(3);

        var preview = run.preview(stored.job().jobId(), null);

        assertTrue(preview.blockers().contains("REHEARSAL_REQUIRED"), preview.blockers()::toString);
        assertFalse(preview.blockers().contains("DAY_LIMIT"), preview.blockers()::toString);
        assertEquals(List.of("DAY_LIMIT"),
                preview.warnings().stream().map(RuleChangeJobApi.WriteWarning::code).toList());
        assertFalse(preview.blockers().contains("RULE_CHANGE_RUN_NOT_BUILT"), preview.blockers()::toString);
        assertEquals(stored.write().header().requestLines(), preview.requestLines());
    }

    @Test
    void aWriteJobOffersADecisionOnlyWhileItIsUnclearAndShowsItsItemsMasked() {
        create(true, add(CLIENT, SERVER, HTTPS));
        var stored = stored();
        String id = stored.job().jobId();
        var runs = mock(RuleChangeRunRepository.class);
        when(runs.writeItems(id)).thenReturn(List.of(
                new RuleChangeRunRepository.WriteItem(1, "OBJECT", "H_198.51.100.10", "SKIPPED", "REUSED_BY_ADDRESS",
                        "uid-existing", "W3", "client-198.51.100.10"),
                new RuleChangeRunRepository.WriteItem(2, "RULE", "OCO-11111111-1", "PLANNED", "", null, "W8", null)));
        var run = running(stored, runs, "WAITING_FOR_PERSON");

        var view = run.run(id, false);

        assertEquals(List.of("OBJECT", "RULE"), view.rules().stream().map(RuleChangeJobApi.RuleStateView::kind).toList());
        assertEquals("client-198.51.100.10", view.rules().get(0).usedName());
        assertEquals(Map.of("PLANNED", 1), view.ruleStates());
        assertEquals(List.of(), view.decisions());
        String masked = run.run(id, true).rules().toString();
        for (String hidden : List.of("198.51.100.10", "OCO-11111111")) {
            assertFalse(masked.contains(hidden), hidden + " in " + masked);
        }
        var refused = assertThrows(RuleChangeJobService.Refusal.class,
                () -> run.decide(id, new RuleChangeJobApi.DecisionRequest("CONTINUE", null, true), "person"));
        assertEquals("DECISION_NOT_POSSIBLE", refused.getMessage());
        assertEquals("A job that writes new rules can only be compared and settled, and only while it is unclear. "
                + "Nothing was sent.", refused.body().get("message"));
        verify(runs, never()).decide(any(), any(), any(), any(), org.mockito.ArgumentMatchers.anyBoolean(), any());

        assertEquals(List.of("COMPARE"), running(stored, runs, "UNCLEAR").run(id, false).decisions());
    }

    // ---- section 5: take back ----

    @Test
    void theTakeBackHoldsOnlyWhatTheJobCreatedAndIsApprovedWithAReasonAndTheTypedNumber() {
        create(false, add(CLIENT, SERVER, HTTPS), label());
        var source = stored();
        String id = source.job().jobId();
        var runs = mock(RuleChangeRunRepository.class);
        when(runs.writeItems(id)).thenReturn(published(source));
        var run = running(source, runs, "DONE");
        var made = madeTakeBack();

        var view = run.followUp(id, new RuleChangeJobApi.FollowUpRequest("TAKE_BACK", null), "person");

        var takeBack = made.get();
        assertEquals("TAKE_BACK", view.action(), "stored as a delete, read as a take back");
        assertEquals("DELETE", takeBack.job().action());
        assertNull(view.write());
        var shown = view.takeBack();
        assertEquals(id, shown.sourceJobId());
        assertEquals(REQUEST, shown.requestNumber());
        assertEquals("wide-rule", shown.anchorName());
        assertEquals(7, shown.anchorNumber());
        assertEquals(List.of("PLANNED"), shown.rules().stream().map(RuleChangeJobApi.TakeBackRule::state).toList());
        assertEquals(new RuleChangeJobApi.TakeBackComment("old text", "PLANNED", ""), shown.comment());
        assertEquals(List.of("H_198.51.100.10 host SKIPPED STAYS", "H_192.0.2.10 host SKIPPED STAYS"),
                shown.objects().stream().map(o -> o.name() + " " + o.type() + " " + o.state() + " " + o.note()).toList());
        String masked = reading(takeBack).read(takeBack.job().jobId(), true).takeBack().toString();
        for (String hidden : List.of("198.51.100.10", "192.0.2.10", "wide-rule", REQUEST, "old text", "OCO-11111111")) {
            assertTrue(!masked.contains(hidden), hidden + " in " + masked);
        }
        assertEquals(1, view.selectedRules());
        assertEquals("Take back: " + source.job().name(), takeBack.job().name());
        assertEquals(List.of("rule_change_c1", "rule_change_c2", "rule_change_c5", "rule_change_c7", "rule_change_w9"),
                takeBack.write().header().requestLines());
        // The reused object is not the job's own; the created ones are listed and stay.
        assertEquals(List.of("LABEL PLANNED", "OBJECT SKIPPED", "OBJECT SKIPPED", "RULE PLANNED"), takeBack.write()
                .items().stream().map(item -> item.kind() + " " + item.state()).toList());
        assertEquals("STAYS", takeBack.write().items().get(1).note());
        var order = RuleChangeTakeBack.ordered(takeBack.write().header().planJson()).orElseThrow();
        assertEquals("old text TO-NARROW", order.writtenComment());
        assertEquals(List.of("uid-rule"), order.rules().stream().map(rule -> rule.uid()).toList());

        String back = takeBack.job().jobId();
        when(runs.job(back)).thenReturn(Optional.of(new RuleChangeRunRepository.RunJob(back, "DELETE", "CHECKED", 1,
                takeBack.job().digest(), 0, 100, "", "GO_ON", 30, 1, null, 1, SOURCE, id, false, null)));
        when(runs.writeItems(back)).thenReturn(takeBack.write().items().stream()
                .map(item -> new RuleChangeRunRepository.WriteItem(item.seq(), item.kind(), item.name(), item.state(),
                        item.note(), null, null, null)).toList());
        var preview = run.preview(back, null);
        assertTrue(preview.reasonRequired());
        assertEquals(1, preview.ruleCount());
        assertEquals(List.of("OLD_RULE_NOT_KNOWN"), preview.warnings().stream()
                .map(RuleChangeJobApi.WriteWarning::code).toList(), "an unreadable policy is never read as fine");

        when(settings.accountExists("credential-1")).thenReturn(true);
        assertEquals("REASON_REQUIRED", refusal(() -> run.approve(back, approval(preview, 1, " "), "person")));
        assertEquals("COUNT_DOES_NOT_MATCH",
                refusal(() -> run.approve(back, approval(preview, 2, "not wanted"), "person")));
        when(runs.approveWrite(any(), any(), eq(SOURCE), any(), eq("person")))
                .thenReturn(RuleChangeRunRepository.Approved.DONE);
        run.approve(back, approval(preview, 1, "not wanted"), "person");
        var approved = ArgumentCaptor.forClass(RuleChangeRunRepository.NewApproval.class);
        verify(runs).approveWrite(any(), approved.capture(), eq(SOURCE), any(), eq("person"));
        assertEquals("not wanted", approved.getValue().reason());
        assertEquals(1, approved.getValue().typedCount());
        assertNotEquals(takeBack.job().digest(), approved.getValue().digest(), "the account is part of the approval");

        // Nothing rewrites a take back, and nothing is created again from it.
        var jobService = reading(takeBack);
        assertEquals("WRITE_JOB", refusal(() -> jobService.export(back, "person")));
    }

    @Test
    void thereIsNoTakeBackOfAJobThatRunsOrCreatedNoRuleOfItsOwn() {
        create(false, add(CLIENT, SERVER, HTTPS), label());
        var source = stored();
        String id = source.job().jobId();
        var runs = mock(RuleChangeRunRepository.class);
        var request = new RuleChangeJobApi.FollowUpRequest("TAKE_BACK", null);

        assertEquals("SOURCE_NOT_FINISHED", refusal(() -> running(source, runs, "UNCLEAR")
                .followUp(id, request, "person")));
        // Found there already: proven, but not this job's rule.
        when(runs.writeItems(id)).thenReturn(List.of(new RuleChangeRunRepository.WriteItem(5, "RULE",
                "OCO-11111111-1", "PROVEN", "ALREADY_THERE", "uid-rule", "W8", null)));
        assertEquals("NO_CREATED_RULE", refusal(() -> running(source, runs, "DONE").followUp(id, request, "person")));
        verify(jobs, never()).createTakeBack(any(), any(), any(), any(), any(), any());
    }

    @Test
    void theWarningsSayWhatTheStoredPolicyShowsOfTheOldRuleAndHowOldItIs() {
        create(false, add(CLIENT, SERVER, HTTPS), label());
        var header = stored().write().header();
        var before = snapshot();
        Instant written = NOW.minusSeconds(60);

        assertEquals(List.of(), codes(before, header, written));
        assertEquals(List.of("OLD_RULE_NOT_SEEN_SINCE_THE_WRITE"), codes(before, header, NOW.plusSeconds(60)));
        assertEquals(List.of(), codes(withComment(before, "old text TO-NARROW", true), header, written),
                "the label of the job is not a change");
        assertEquals(List.of("OLD_RULE_CHANGED"), codes(withComment(before, "something else", true), header, written));
        assertEquals(List.of("OLD_RULE_DISABLED"), codes(withComment(before, "old text", false), header, written));
        var empty = new PolicySnapshot(before.metadata(), List.of(), before.objects());
        assertEquals(List.of("OLD_RULE_GONE"), codes(empty, header, written));
        assertTrue(RuleChangeTakeBack.warnings(Optional.of(empty), header, "old text TO-NARROW", written).get(0).text()
                .contains(NOW.toString()));
    }

    private static List<String> codes(PolicySnapshot policy, RuleChangeJobRepository.WriteHeader header,
            Instant written) {
        return RuleChangeTakeBack.warnings(Optional.of(policy), header, "old text TO-NARROW", written).stream()
                .map(RuleChangeJobApi.WriteWarning::code).toList();
    }

    private static PolicySnapshot withComment(PolicySnapshot snapshot, String comment, boolean enabled) {
        var section = snapshot.sections().get(0);
        var rule = section.rules().get(0);
        var changed = new PolicySnapshot.Rule(rule.id(), rule.uuid(), rule.number(), rule.name(), enabled, rule.source(),
                rule.destination(), rule.service(), rule.application(), rule.action(), rule.log(), comment,
                rule.extras());
        return new PolicySnapshot(snapshot.metadata(), List.of(new PolicySnapshot.Section(section.id(), section.name(),
                section.source(), section.parentRuleId(), List.of(changed))), snapshot.objects());
    }

    /** The items of a published job: the label, three objects of which one was reused, and the rule. */
    private static List<RuleChangeRunRepository.WriteItem> published(Stored source) {
        return source.write().items().stream().map(item -> {
            boolean reused = item.seq() == 4;
            String uid = "LABEL".equals(item.kind()) ? null : "RULE".equals(item.kind()) ? "uid-rule" : "uid-" + item.seq();
            return new RuleChangeRunRepository.WriteItem(item.seq(), item.kind(), item.name(),
                    reused ? "SKIPPED" : "PROVEN", reused ? "REUSED_BY_NAME" : "", uid, item.requestLine(), null);
        }).toList();
    }

    private AtomicReference<Stored> madeTakeBack() {
        var made = new AtomicReference<Stored>();
        doAnswer(call -> {
            made.set(new Stored(call.getArgument(0), call.getArgument(1), call.getArgument(2)));
            holds(made.get());
            return null;
        }).when(jobs).createTakeBack(any(), any(), any(), any(), any(), eq("person"));
        return made;
    }

    private static RuleChangeJobApi.ApproveRequest approval(RuleChangeJobApi.ApprovalPreview preview, int typed,
            String reason) {
        return new RuleChangeJobApi.ApproveRequest(preview.digest(), typed, "credential-1", true, reason);
    }

    private static String refusal(org.junit.jupiter.api.function.Executable call) {
        return assertThrows(RuleChangeJobService.Refusal.class, call).getMessage();
    }

    // ---- fixture ----

    private RuleChangeRunService running(Stored stored, RuleChangeRunRepository runs, String state) {
        String id = stored.job().jobId();
        when(runs.job(id)).thenReturn(Optional.of(new RuleChangeRunRepository.RunJob(id, "WRITE", state, 1,
                stored.job().digest(), 0, 100, "", "GO_ON", 30, 1, null, stored.job().selectedRules(), SOURCE, null,
                false, null)));
        return new RuleChangeRunService(reading(stored), jobs, runs, settings, null, packages -> List.of(),
                new TopologyNamePseudonymizer(new byte[32]), new JobWindowPolicy(Clock.fixed(NOW, ZoneOffset.UTC), 360),
                new RuleChangeLock(true));
    }

    private static List<RuleChangeJobApi.WriteWarning> warnings(RuleWriteJobs.Answer answer, String code) {
        return ((List<?>) answer.body().get("warnings")).stream().map(warning -> (Map<?, ?>) warning)
                .filter(warning -> code.equals(warning.get("code")))
                .map(warning -> new RuleChangeJobApi.WriteWarning(code, (String) warning.get("text"))).toList();
    }

    private void holds(Stored stored) {
        String id = stored.job().jobId();
        when(jobs.find(id)).thenReturn(Optional.of(new RuleChangeJobRepository.Stored(stored.job(), List.of(stored.part()),
                List.of())));
        when(jobs.findWrite(id)).thenReturn(Optional.of(stored.write()));
    }

    private RuleChangeJobService reading(Stored stored) {
        holds(stored);
        return new RuleChangeJobService(jobs, mock(PolicyRuleIndexRepository.class), Map::of, id -> Optional.empty(),
                new TopologyNamePseudonymizer(new byte[32]));
    }

    private RuleWriteJobs.Answer create(boolean rehearsal, EditOperation... operations) {
        return service.create(order(operations), snapshot(), lists(), NameFormats.DEFAULTS,
                Map.of("narrowed", "TO-NARROW"), new RuleWriteJobs.Settings(null, "EXACT", rehearsal, "person"));
    }

    private static EditOrder order(EditOperation... operations) {
        return new EditOrder(SOURCE, DOMAIN, EditOrder.Basis.NARROWING,
                new EditOrder.Origin("order-1", REQUEST, "person", Optional.empty()), List.of(operations));
    }

    private record Stored(RuleChangeJobRepository.Job job, RuleChangeJobRepository.Part part,
            RuleChangeJobRepository.Write write) {
    }

    private Stored stored() {
        var job = ArgumentCaptor.forClass(RuleChangeJobRepository.Job.class);
        var part = ArgumentCaptor.forClass(RuleChangeJobRepository.Part.class);
        var write = ArgumentCaptor.forClass(RuleChangeJobRepository.Write.class);
        verify(jobs).createWrite(job.capture(), part.capture(), write.capture(), eq("person"));
        assertNull(write.getValue().items().get(0).note());
        return new Stored(job.getValue(), part.getValue(), write.getValue());
    }

    private static String body(Stored stored, int item) {
        return stored.write().items().get(item).requestBodyJson();
    }

    private void nothingStored() {
        verify(jobs, never()).createWrite(any(), any(), any(), any());
    }

    private static String ref(String uid) {
        return PolicySnapshot.ref(POLICY, "object", uid);
    }

    private void object(String uid, String name, String type, String... values) {
        objects.put(ref(uid), new PolicySnapshot.PolicyObject(ref(uid), name, type, List.of(), List.of(values), "RESOLVED"));
    }

    private void listed(String uid, String name, String type, String... values) {
        items.add(new CpObjectInventory.Item(PolicySnapshot.ref(SOURCE, DOMAIN, "object", uid), uid, name, type,
                List.of(), List.of(values), null, List.of()));
    }

    private static PolicySnapshot.Cell cell(String uid) {
        return new PolicySnapshot.Cell(List.of(ref(uid)), false);
    }

    private PolicySnapshot snapshot() {
        Map<String, List<String>> extras = new LinkedHashMap<>();
        extras.put("install-on", List.of(ref("targets")));
        extras.put("time", List.of(ref("any")));
        extras.put("vpn", List.of(ref("any")));
        extras.put("content", List.of(ref("any")));
        extras.put("layer-name", List.of("Network"));
        for (String setting : List.of("accounting", "alert", "per-connection", "per-session")) {
            extras.put("track-" + setting, List.of("false"));
        }
        var anchor = new PolicySnapshot.Rule("rule-1", ANCHOR, 7, "wide-rule", true, cell("net-users"), cell("net-servers"),
                cell("svc-low"), new PolicySnapshot.Cell(List.of(), false), "Accept", "Log", "old text", extras);
        var metadata = new PolicySnapshot.Metadata(POLICY, SOURCE, "manager", "CP", DOMAIN, "domain-one", "standard",
                NOW.toString(), "artefact", List.of());
        return new PolicySnapshot(metadata,
                List.of(new PolicySnapshot.Section("section-1", "Network", "CP access layer", null, List.of(anchor))),
                objects);
    }

    private List<CpObjectInventory> lists() {
        List<CpObjectInventory> lists = new ArrayList<>();
        var types = Map.of("hosts", "host", "networks", "network", "address-ranges", "address-range", "services-tcp",
                "service-tcp", "services-udp", "service-udp", "gateways-and-servers", "simple-gateway");
        types.forEach((list, type) -> lists.add(new CpObjectInventory(SOURCE, DOMAIN, list, NOW.minusSeconds(3600).toString(),
                listStatus, "", items.stream().filter(i -> i.type().equals(type)).toList(), 1, 0)));
        return lists;
    }

    private String anchorDigest() {
        var snapshot = snapshot();
        return StoredRuleContent.of(snapshot, snapshot.sections().get(0).rules().get(0)).map(RuleComparison::digest)
                .orElse("unreadable");
    }

    private EditOperation.AddRule add(CellTerm source, CellTerm destination, CellTerm service) {
        return new EditOperation.AddRule(new Place(ANCHOR, anchorDigest()), List.of(source), List.of(destination),
                List.of(service), Optional.empty());
    }

    private EditOperation.SetComment label() {
        return new EditOperation.SetComment(ANCHOR, anchorDigest(), EditOperation.CommentKind.LABEL, "narrowed");
    }
}
