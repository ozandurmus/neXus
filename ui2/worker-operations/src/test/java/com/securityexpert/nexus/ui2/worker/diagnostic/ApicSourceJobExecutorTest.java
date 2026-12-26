package com.securityexpert.nexus.ui2.worker.diagnostic;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import com.securityexpert.nexus.ui2.capability.GateRegistryFixtureLoader;
import com.securityexpert.nexus.ui2.capability.GateRegistryPort;
import com.securityexpert.nexus.ui2.capability.GateRow;
import com.securityexpert.nexus.ui2.jobs.JobState;
import com.securityexpert.nexus.ui2.jobs.lease.JobLeaseRepository;
import com.securityexpert.nexus.ui2.jobs.stepattempt.JobStepAttemptRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceConfirmFacts;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRecord;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.device.EndpointRecord;
import com.securityexpert.nexus.ui2.persistence.topology.TopologyRow;
import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository;
import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.Outcome;
import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.Request;
import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.RequestResult;
import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.RunState;
import com.securityexpert.nexus.ui2.platform.DeviceEnrollmentState;

/**
 * The {@code device_confirm_cisco_apic} and {@code apic_topology_read} jobs end to end against a synthetic APIC (a scripted
 * REST channel: no socket, host or device contact; synthetic names and documentation addresses only), with a fake clock.
 */
class ApicSourceJobExecutorTest {

    private static final String PAGE = "&page=0&page-size=500";
    /** The request targets of the sixteen requests of contract 3.2, in its order, copied by hand. */
    private static final List<String> EXPECTED = List.of(
            "POST /api/aaaLogin.json",
            "GET /api/class/fvCtx.json?order-by=fvCtx.dn%7Casc" + PAGE,
            "GET /api/class/fvBD.json?rsp-subtree=children&rsp-subtree-class=fvSubnet%2CfvRsCtx&order-by=fvBD.dn%7Casc" + PAGE,
            "GET /api/class/fvAEPg.json?rsp-subtree=children&rsp-subtree-class=fvRsBd%2CfvRsProv%2CfvRsCons%2CfvSubnet&order-by=fvAEPg.dn%7Casc" + PAGE,
            "GET /api/class/l3extOut.json?rsp-subtree=children&rsp-subtree-class=l3extRsEctx&order-by=l3extOut.dn%7Casc" + PAGE,
            "GET /api/class/l3extInstP.json?rsp-subtree=children&rsp-subtree-class=l3extSubnet%2CfvRsProv%2CfvRsCons&order-by=l3extInstP.dn%7Casc" + PAGE,
            "GET /api/class/l3extRsPathL3OutAtt.json?rsp-subtree=full&rsp-subtree-class=l3extMember%2Cl3extIp&order-by=l3extRsPathL3OutAtt.dn%7Casc" + PAGE,
            "GET /api/class/ipRouteP.json?rsp-subtree=children&rsp-subtree-class=ipNexthopP&order-by=ipRouteP.dn%7Casc" + PAGE,
            "GET /api/class/vzEntry.json?order-by=vzEntry.dn%7Casc" + PAGE,
            "GET /api/class/vzAny.json?rsp-subtree=children&rsp-subtree-class=vzRsAnyToProv%2CvzRsAnyToCons&order-by=vzAny.dn%7Casc" + PAGE,
            "GET /api/class/vzBrCP.json?rsp-subtree=full&rsp-subtree-class=vzSubj%2CvzRsSubjFiltAtt%2CvzRsSubjGraphAtt%2CvzInTerm%2CvzOutTerm%2CvzRsFiltAtt%2CvzRsInTermGraphAtt%2CvzRsOutTermGraphAtt&order-by=vzBrCP.dn%7Casc" + PAGE,
            "GET /api/class/vnsAbsGraph.json?rsp-subtree=children&rsp-subtree-class=vnsAbsNode&order-by=vnsAbsGraph.dn%7Casc" + PAGE,
            "GET /api/class/vnsLDevCtx.json?rsp-subtree=full&rsp-subtree-class=vnsLIfCtx%2CvnsRsLIfCtxToSvcRedirectPol%2CvnsRsLIfCtxToBD%2CvnsRsLIfCtxToInstP%2CvnsRsLDevCtxToLDev&order-by=vnsLDevCtx.dn%7Casc" + PAGE,
            "GET /api/class/vnsSvcRedirectPol.json?rsp-subtree=children&rsp-subtree-class=vnsRedirectDest&order-by=vnsSvcRedirectPol.dn%7Casc" + PAGE,
            "GET /api/class/vnsGraphInst.json?rsp-subtree=children&rsp-subtree-class=vnsNodeInst&order-by=vnsGraphInst.dn%7Casc" + PAGE,
            "POST /api/aaaLogout.json");

    private static final String TENANT = "uni/tn-TANGO";
    private static final String VRF = TENANT + "/ctx-ROMEO";
    private static final String BD = TENANT + "/BD-BRAVO";
    private static final String OUT = TENANT + "/out-OSCAR";
    private static final String BRC = TENANT + "/brc-CHARLIE";
    private static final String FILTER = TENANT + "/flt-FOXTROT";
    private static final String GRAPH = TENANT + "/AbsGraph-GOLF";
    private static final String PBR = TENANT + "/svcCont/svcRedirectPol-PAPA";

    // ------------------------------------------------------------------ the synthetic APIC

    private static String mo(String cls, String attributes, String... children) {
        return "{\"" + cls + "\":{\"attributes\":{" + attributes.replace('\'', '"') + "}"
                + (children.length == 0 ? "" : ",\"children\":[" + String.join(",", children) + "]") + "}}";
    }

    private static String page(int total, List<String> objects) {
        return "{\"totalCount\":\"" + total + "\",\"imdata\":[" + String.join(",", objects) + "]}";
    }

    private static String one(String object) {
        return page(1, List.of(object));
    }

    /** One small answer per class, every relation pointing at another object of the synthetic fabric. */
    private static Map<String, String> fabric() {
        Map<String, String> answers = new LinkedHashMap<>();
        answers.put("fvCtx", one(mo("fvCtx", "'dn':'" + VRF + "','pcEnfPref':'enforced'")));
        answers.put("fvBD", one(mo("fvBD", "'dn':'" + BD + "','unicastRoute':'yes'", mo("fvRsCtx", "'tDn':'" + VRF + "'"),
                mo("fvSubnet", "'ip':'192.0.2.1/24','scope':'public,shared'"))));
        answers.put("fvAEPg", one(mo("fvAEPg", "'dn':'" + TENANT + "/ap-A/epg-ECHO','pcEnfPref':'unenforced','prefGrMemb':'exclude'",
                mo("fvRsBd", "'tDn':'" + BD + "'"), mo("fvRsProv", "'tDn':'" + BRC + "'"))));
        answers.put("l3extOut", one(mo("l3extOut", "'dn':'" + OUT + "'", mo("l3extRsEctx", "'tDn':'" + VRF + "'"))));
        answers.put("l3extInstP", one(mo("l3extInstP", "'dn':'" + OUT + "/instP-X'",
                mo("l3extSubnet", "'ip':'0.0.0.0/0','scope':'import-security'"), mo("fvRsCons", "'tDn':'" + BRC + "'"))));
        answers.put("l3extRsPathL3OutAtt", one(mo("l3extRsPathL3OutAtt",
                "'dn':'" + OUT + "/lnodep-N/lifp-I/rspathL3OutAtt-[topology/pod-1/paths-101/pathep-[eth1/1]]','addr':'192.0.2.9/29'")));
        answers.put("ipRouteP", one(mo("ipRouteP",
                "'dn':'" + OUT + "/lnodep-N/rsnodeL3OutAtt-[topology/pod-1/node-101]/rt-[198.51.100.0/24]','ip':'198.51.100.7/24'",
                mo("ipNexthopP", "'nhAddr':'192.0.2.10','type':'prefix'"))));
        answers.put("vzEntry", one(mo("vzEntry", "'dn':'" + FILTER + "/e-HTTPS','etherT':'ip','prot':'tcp','dFromPort':'https','dToPort':'https'")));
        answers.put("vzAny", one(mo("vzAny", "'dn':'" + VRF + "/any','prefGrMemb':'disabled'", mo("vzRsAnyToCons", "'tDn':'" + BRC + "'"))));
        answers.put("vzBrCP", one(mo("vzBrCP", "'dn':'" + BRC + "','scope':'context'", mo("vzSubj", "'revFltPorts':'yes'",
                mo("vzRsSubjFiltAtt", "'tDn':'" + FILTER + "','action':'permit'"), mo("vzRsSubjGraphAtt", "'tDn':'" + GRAPH + "'")))));
        answers.put("vnsAbsGraph", one(mo("vnsAbsGraph", "'dn':'" + GRAPH + "'", mo("vnsAbsNode", "'funcType':'GoTo','routingMode':'Redirect'"))));
        answers.put("vnsLDevCtx", one(mo("vnsLDevCtx",
                "'dn':'" + TENANT + "/ldevCtx-c-CHARLIE-g-GOLF-n-N1','ctrctNameOrLbl':'CHARLIE','graphNameOrLbl':'GOLF','nodeNameOrLbl':'any'",
                mo("vnsLIfCtx", "'connNameOrLbl':'consumer','l3Dest':'yes'", mo("vnsRsLIfCtxToSvcRedirectPol", "'tDn':'" + PBR + "'")))));
        answers.put("vnsSvcRedirectPol", one(mo("vnsSvcRedirectPol", "'dn':'" + PBR + "','hashingAlgorithm':'sip','destType':'L3'",
                mo("vnsRedirectDest", "'ip':'192.0.2.20'"))));
        answers.put("vnsGraphInst", one(mo("vnsGraphInst",
                "'dn':'" + TENANT + "/GraphInst_C-[" + BRC + "]-G-[" + GRAPH + "]-S-[" + TENANT + "]','configSt':'applied'")));
        return answers;
    }

    private static ApicRestChannel.Exchange.Answered answered(int status, String body) {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        return new ApicRestChannel.Exchange.Answered(status, bytes, bytes.length, false, status == 200);
    }

    private static final class Fabric implements ApicRestChannel {
        final AtomicLong clock;
        final List<String> sent = new ArrayList<>();
        final List<Long> sentAtMs = new ArrayList<>();
        final List<String> tokens = new ArrayList<>();
        final List<Exchange.Answered> answers = new ArrayList<>();
        final Map<String, String> classes = fabric();
        /** By class name, or "login" / "logout": what that request answers instead. */
        final Map<String, Exchange> override = new LinkedHashMap<>();
        final String token = "SYNTHETIC" + "-" + "session";
        String refreshTimeout = "600";
        boolean available = true;

        Fabric(AtomicLong clock) {
            this.clock = clock;
        }

        private Exchange record(String line, Exchange exchange) {
            sent.add(line);
            sentAtMs.add(clock.get() / 1_000_000L);
            if (exchange instanceof Exchange.Answered a) answers.add(a);
            return exchange;
        }

        @Override public boolean available() {
            return available;
        }

        @Override public Exchange login(Target target, String path, String credentialReferenceId, Duration timeout, int maxBytes) {
            Exchange ok = answered(200, one(mo("aaaLogin",
                    "'token':'" + token + "','refreshTimeoutSeconds':'" + refreshTimeout + "'")));
            return record("POST " + path, override.getOrDefault("login", ok));
        }

        @Override public Exchange refresh(Target target, String path, char[] current, Duration timeout, int maxBytes) {
            throw new AssertionError("the token refresh is not approved");
        }

        @Override public Exchange get(Target target, String requestTarget, char[] current, Duration timeout, int maxBytes) {
            tokens.add(new String(current));
            String cls = requestTarget.substring("/api/class/".length(), requestTarget.indexOf(".json"));
            Exchange other = override.containsKey(requestTarget) ? override.get(requestTarget) : override.get(cls);
            return record("GET " + requestTarget, other != null ? other : answered(200, classes.get(cls)));
        }

        @Override public Exchange logout(Target target, String path, String credentialReferenceId, char[] current, Duration timeout,
                int maxBytes) {
            tokens.add(new String(current));
            return record("POST " + path, override.getOrDefault("logout", answered(200, page(0, List.of()))));
        }
    }

    /** The storage: what a run was ended with. The state is the storage's own rule over the data requests. */
    private static final class Storage implements TopologySourceRepository {
        int started;
        String failureCode;
        RunState state;
        final Map<Request, RequestResult> results = new EnumMap<>(Request.class);

        @Override public String startRun(String actor, String deviceId, SourceKind kind, Instant at) {
            assertEquals(SourceKind.ACI_APIC, kind);
            started++;
            return "run-1";
        }

        @Override public RunState finishRun(String actor, String runId, Instant at, String code, List<RequestResult> ended) {
            failureCode = code;
            ended.forEach(r -> results.put(r.request(), r));
            long data = java.util.Arrays.stream(Request.values()).filter(r -> r.kind() == SourceKind.ACI_APIC && r.data()).count();
            long ok = ended.stream().filter(r -> r.request().data() && r.outcome() == Outcome.OK).count();
            state = ok == 0 ? RunState.FAILED : ok == data ? RunState.COMPLETE : RunState.PARTIAL;
            return state;
        }

        List<TopologyRow> rows(Request request) {
            return results.get(request).rows();
        }

        @Override public Optional<Run> latestRun(String deviceId) {
            return Optional.empty();
        }

        @Override public Optional<Run> latestCompleteRun(String deviceId) {
            return Optional.empty();
        }

        @Override public List<ClassCount> classCounts(String deviceId) {
            return List.of();
        }

        @Override public Map<Request, Outcome> outcomes(String runId) {
            return Map.of();
        }

        @Override public Snapshot read(String deviceId) {
            return new Snapshot(Map.of(), Map.of());
        }
    }

    private static final class Harness {
        final JobLeaseRepository leases = mock(JobLeaseRepository.class);
        final JobStepAttemptRepository attempts = mock(JobStepAttemptRepository.class);
        final DeviceRepository devices = mock(DeviceRepository.class);
        final AtomicLong clock = new AtomicLong();
        final Fabric apic = new Fabric(clock);
        final Storage storage = new Storage();
        final List<String> ledger = new ArrayList<>();
        final List<String> outcomes = new ArrayList<>();
        List<GateRow> gates = GateRegistryFixtureLoader.loadFromStream(ApicSourceJobExecutorTest.class.getClassLoader()
                .getResourceAsStream("capabilities/gate_registry_fixture.yaml"));
        String finalState, finalReason;
        boolean priorAttempt;

        Harness(DeviceEnrollmentState state) {
            when(devices.find("device-1")).thenReturn(Optional.of(new DeviceRecord("device-1", "management_server", "cisco_apic",
                    "manual_registration", Instant.EPOCH, false, state, false, "credential-ref")));
            when(devices.findEndpointByDeviceId("device-1")).thenReturn(Optional.of(
                    new EndpointRecord("endpoint-1", "device-1", "https", "192.0.2.1", Instant.EPOCH)));
            when(devices.recordConfirmSuccess(anyString(), any(), anyString(), anyString())).thenReturn(true);
            when(leases.transitionState(anyString(), anyLong(), any(), any(), anyString(), anyString())).thenReturn(true);
            when(leases.transitionState(anyString(), anyLong(), any(), any(), anyString(), anyString(), any())).thenAnswer(call -> {
                finalState = call.getArgument(3).toString();
                finalReason = call.getArgument(6);
                return true;
            });
            when(attempts.findByJobAndStep(anyString(), anyInt())).thenAnswer(call -> priorAttempt
                    ? java.util.Collections.singletonList(null) : List.of());
            AtomicInteger ids = new AtomicInteger();
            when(attempts.insertPreContact(anyString(), anyLong(), anyInt(), anyString(), anyString(), anyInt()))
                    .thenAnswer(call -> {
                        ledger.add(call.getArgument(3));
                        return "attempt-" + ids.incrementAndGet();
                    });
            when(attempts.markBoundaryCrossed(anyString(), anyLong())).thenReturn(true);
            when(attempts.writeOutcome(anyString(), anyLong(), anyString(), any(), anyBoolean(), any(), any(), any()))
                    .thenAnswer(call -> {
                        outcomes.add(call.getArgument(3) == null ? "OK" : call.getArgument(3));
                        return true;
                    });
        }

        private ApicSourceJobExecutor executor() {
            GateRegistryPort registry = key -> gates.stream().filter(r -> r.key().equals(key)).toList();
            byte[] sealingKey = new byte[32];
            return new ApicSourceJobExecutor(leases, attempts, devices, apic, registry, storage, sealingKey,
                    () -> clock.addAndGet(1_000_000L), millis -> clock.addAndGet(millis * 1_000_000L),
                    Clock.fixed(Instant.parse("2026-12-25T06:00:00Z"), ZoneOffset.UTC));
        }

        Harness read() {
            executor().read("job-1", 1, "device-1", "192.0.2.1", 443, "credential-ref");
            return this;
        }

        Harness confirm() {
            executor().confirm("job-1", 1, "device-1", "192.0.2.1", 443, "credential-ref");
            return this;
        }
    }

    private static Harness enrolled() {
        return new Harness(DeviceEnrollmentState.ENROLLED);
    }

    private static Harness draft() {
        return new Harness(DeviceEnrollmentState.DRAFT);
    }

    // ------------------------------------------------------------------ the read

    @Test
    void aFullReadSendsTheSixteenRequestsInOrderAndStoresEveryClassWithoutAName() {
        var h = enrolled().read();

        assertEquals(EXPECTED, h.apic.sent);
        assertEquals(List.of("apic_read_a0a", "apic_read_a1", "apic_read_a2", "apic_read_a3", "apic_read_a4", "apic_read_a5",
                "apic_read_a6", "apic_read_a7", "apic_read_a9", "apic_read_a10", "apic_read_a8", "apic_read_a11",
                "apic_read_a12", "apic_read_a13", "apic_read_a14", "apic_read_a0b"), h.ledger);
        assertTrue(h.apic.tokens.stream().allMatch(h.apic.token::equals), "one session");
        assertEquals("COMPLETED", h.finalState);
        assertEquals("APIC_READ_COMPLETE", h.finalReason);
        assertEquals(RunState.COMPLETE, h.storage.state);
        assertEquals(1, h.storage.started);
        for (Request request : Request.values()) {
            if (request.kind() != TopologySourceRepository.SourceKind.ACI_APIC || !request.data()) continue;
            assertEquals(Outcome.OK, h.storage.results.get(request).outcome(), request.name());
            assertFalse(h.storage.rows(request).isEmpty(), request.name() + " stored a row");
            for (TopologyRow row : h.storage.rows(request)) {
                String columns = row.columns().values().stream()
                        .map(v -> v instanceof String[] a ? String.join(",", a) : String.valueOf(v))
                        .collect(java.util.stream.Collectors.joining(" "));
                for (String raw : List.of("uni/", "TANGO", "ROMEO", "BRAVO", "OSCAR", "CHARLIE", "FOXTROT", "GOLF", "PAPA", "ECHO")) {
                    assertFalse(columns.contains(raw), request + " holds no name: " + columns);
                }
            }
        }
        var route = (TopologyRow.Route) h.storage.rows(Request.A7).get(0);
        assertEquals("198.51.100.0/24", route.destination(), "host bits cleared for the network column");
        assertEquals("IP", route.nextHopKind());
        assertEquals("192.0.2.10", route.nextHop());
        var subnet = (TopologyRow.AciSubnet) h.storage.rows(Request.A2).stream()
                .filter(r -> r instanceof TopologyRow.AciSubnet).findFirst().orElseThrow();
        assertEquals("192.0.2.0/24", subnet.network());
        assertEquals("192.0.2.1", subnet.gateway());
        assertEquals(List.of("public", "shared"), subnet.scopeFlags());
        // Joins hold: the route's L3Out key is the L3Out object's key, the relation's contract key the contract's.
        var l3Out = (TopologyRow.AciObject) h.storage.rows(Request.A4).get(0);
        assertEquals(l3Out.object().key(), route.owner());
        var contract = (TopologyRow.Contract) h.storage.rows(Request.A8).get(0);
        var relation = (TopologyRow.ContractRelation) h.storage.rows(Request.A3).stream()
                .filter(r -> r instanceof TopologyRow.ContractRelation).findFirst().orElseThrow();
        assertEquals(contract.contract().key(), relation.contract());
        var instance = (TopologyRow.GraphNode) h.storage.rows(Request.A14).get(0);
        assertEquals(contract.contract().key(), instance.contract());
        assertEquals(((TopologyRow.GraphNode) h.storage.rows(Request.A11).get(0)).graph().key(), instance.graph().key());
        assertEquals("applied", instance.renderedState());
        // Every answer body is wiped once it is parsed.
        assertTrue(h.apic.answers.stream().allMatch(a -> {
            for (byte b : a.body()) if (b != 0) return false;
            return true;
        }));
    }

    @Test
    void anUnspecifiedRedirectAddressStoresNoRow() {
        var h = enrolled();
        h.apic.classes.put("vnsSvcRedirectPol", one(mo("vnsSvcRedirectPol", "'dn':'" + PBR + "','destType':'L3'",
                mo("vnsRedirectDest", "'ip':'192.0.2.20','ip2':'0.0.0.0'"),
                mo("vnsRedirectDest", "'ip':'0.0.0.0','ip2':'198.51.100.21'"),
                mo("vnsRedirectDest", "'ip':'0.0.0.0','ip2':'0.0.0.0'"))));
        h.read();

        assertEquals(List.of("192.0.2.20", "198.51.100.21"), h.storage.rows(Request.A13).stream()
                .filter(r -> r instanceof TopologyRow.RedirectDestination)
                .map(r -> ((TopologyRow.RedirectDestination) r).address()).toList());
        assertEquals(1, h.storage.rows(Request.A13).stream().filter(r -> r instanceof TopologyRow.RedirectPolicy).count());
    }

    @Test
    void twoRequestsStartAtLeastHalfASecondApart() {
        var h = enrolled().read();
        assertEquals(16, h.apic.sentAtMs.size());
        for (int i = 1; i < h.apic.sentAtMs.size(); i++) {
            assertTrue(h.apic.sentAtMs.get(i) - h.apic.sentAtMs.get(i - 1) >= 500, "request " + i + ": " + h.apic.sentAtMs);
        }
    }

    @Test
    void aClassOfMoreThanOnePageIsReadPageByPageInOrder() {
        var h = enrolled();
        String first = EXPECTED.get(1).substring("GET ".length());
        String second = first.replace("&page=0&", "&page=1&");
        List<String> objects = new ArrayList<>();
        for (int i = 0; i < 500; i++) objects.add(mo("fvCtx", "'dn':'" + TENANT + "/ctx-V" + i + "'"));
        h.apic.override.put(first, answered(200, page(501, objects)));
        h.apic.override.put(second, answered(200, page(501, List.of(mo("fvCtx", "'dn':'" + TENANT + "/ctx-LAST'")))));

        h.read();

        assertEquals(List.of("GET " + first, "GET " + second), h.apic.sent.subList(1, 3));
        assertEquals(17, h.apic.sent.size());
        assertEquals(501, h.storage.results.get(Request.A1).objectCount());
        assertEquals(RunState.COMPLETE, h.storage.state);
    }

    @Test
    void aTotalThatChangesBetweenPagesStoresNothingOfThatClass() {
        var h = enrolled();
        String first = EXPECTED.get(1).substring("GET ".length());
        List<String> objects = new ArrayList<>();
        for (int i = 0; i < 500; i++) objects.add(mo("fvCtx", "'dn':'" + TENANT + "/ctx-V" + i + "'"));
        h.apic.override.put(first, answered(200, page(501, objects)));
        h.apic.override.put(first.replace("&page=0&", "&page=1&"), answered(200, page(502, List.of())));

        h.read();

        assertEquals(Outcome.INCONSISTENT, h.storage.results.get(Request.A1).outcome());
        assertTrue(h.storage.rows(Request.A1).isEmpty());
        assertEquals(RunState.PARTIAL, h.storage.state);
    }

    @Test
    void aRefusedOrTimedOutClassFailsAloneAndTheNextOneIsRead() {
        var h = enrolled();
        h.apic.override.put("fvBD", answered(500, "{}"));
        h.apic.override.put("fvAEPg", new ApicRestChannel.Exchange.Failed(ApicRestChannel.Failure.TIMEOUT));
        h.apic.override.put("l3extOut", answered(200, "not json"));

        h.read();

        assertEquals(EXPECTED, h.apic.sent, "each sent once, no retry, and the session ended");
        assertEquals(Outcome.HTTP_ERROR, h.storage.results.get(Request.A2).outcome());
        assertEquals(Outcome.TIMEOUT, h.storage.results.get(Request.A3).outcome());
        assertEquals(Outcome.UNREADABLE, h.storage.results.get(Request.A4).outcome());
        assertEquals(RunState.PARTIAL, h.storage.state);
        assertEquals("CLASS_NOT_READ", h.storage.failureCode);
        assertEquals("COMPLETED", h.finalState);
        assertEquals("APIC_READ_PARTIAL", h.finalReason);
    }

    @Test
    void aReadInWhichNoClassAnswersIsAFailedRunAndAFailedJob() {
        var h = enrolled();
        h.apic.classes.replaceAll((cls, body) -> "not json");
        h.read();
        assertEquals(RunState.FAILED, h.storage.state);
        assertEquals("FAILED", h.finalState);
        assertEquals("POST /api/aaaLogout.json", h.apic.sent.get(h.apic.sent.size() - 1));
    }

    @Test
    void aLostSessionSendsNoFurtherReadAndTheRunIsPartial() {
        var h = enrolled();
        h.apic.override.put("fvAEPg", answered(403, "{}"));

        h.read();

        List<String> expected = new ArrayList<>(EXPECTED.subList(0, 4));
        expected.add("POST /api/aaaLogout.json");
        assertEquals(expected, h.apic.sent);
        assertEquals(RunState.PARTIAL, h.storage.state);
        assertEquals("SESSION_LOST", h.storage.failureCode);
        assertEquals("COMPLETED", h.finalState);
    }

    @Test
    void aSessionAboutToEndStopsTheReadsAndTheRunIsPartial() {
        var h = enrolled();
        // 62 s of session less the 60 s margin: two seconds of reads at two requests a second.
        h.apic.refreshTimeout = "62";

        h.read();

        long reads = h.apic.sent.stream().filter(line -> line.startsWith("GET ")).count();
        assertTrue(reads >= 1 && reads < 14, "stopped before the last read: " + reads);
        assertEquals("POST /api/aaaLogout.json", h.apic.sent.get(h.apic.sent.size() - 1));
        assertEquals(RunState.PARTIAL, h.storage.state);
        assertEquals("SESSION_ENDING", h.storage.failureCode);
        assertEquals("APIC_READ_PARTIAL", h.finalReason);
    }

    @Test
    void unexpectedContentStopsTheRunLogsOutAndFailsTheJob() {
        for (String body : List.of(one(mo("aaaUser", "'dn':'uni/userext/user-CANARY'")),
                one(mo("l3extInstP", "'dn':'" + OUT + "/instP-X','" + "p" + "wd':'x'")))) {
            var h = enrolled();
            h.apic.override.put("l3extInstP", answered(200, body));

            h.read();

            List<String> expected = new ArrayList<>(EXPECTED.subList(0, 6));
            expected.add("POST /api/aaaLogout.json");
            assertEquals(expected, h.apic.sent);
            assertEquals(Outcome.UNEXPECTED_CONTENT, h.storage.results.get(Request.A5).outcome());
            assertEquals(Outcome.OK, h.storage.results.get(Request.A4).outcome(), "what was read completely is kept");
            assertEquals("FAILED", h.finalState);
            assertEquals("UNEXPECTED_CONTENT", h.finalReason);
        }
    }

    @Test
    void aChangedCertificateSendsNothingFurther() {
        var changed = new ApicRestChannel.Exchange.Failed(ApicRestChannel.Failure.CERTIFICATE_CHANGED);

        var atLogin = enrolled();
        atLogin.apic.override.put("login", changed);
        atLogin.read();
        assertEquals(List.of("POST /api/aaaLogin.json"), atLogin.apic.sent);
        assertEquals(RunState.FAILED, atLogin.storage.state);
        assertEquals("CERTIFICATE_CHANGED", atLogin.storage.failureCode);
        assertEquals("FAILED", atLogin.finalState);
        assertEquals("CERTIFICATE_CHANGED", atLogin.finalReason);

        var midRun = enrolled();
        midRun.apic.override.put("l3extOut", changed);
        midRun.read();
        assertEquals(EXPECTED.subList(0, 5), midRun.apic.sent, "not even the session end");
        assertEquals("FAILED", midRun.finalState);
        assertEquals("CERTIFICATE_CHANGED", midRun.finalReason);
    }

    @Test
    void aFailedLoginSendsNoReadAndFailsTheRun() {
        var h = enrolled();
        h.apic.override.put("login", answered(401, "{}"));
        h.read();
        assertEquals(List.of("POST /api/aaaLogin.json"), h.apic.sent);
        assertEquals(RunState.FAILED, h.storage.state);
        assertEquals("AUTH_FAILED", h.finalReason);
        assertEquals("FAILED", h.finalState);
    }

    @Test
    void theContractDetailsAreStoredAsWordsUnknownOrNotPresent() {
        var h = enrolled();
        h.apic.classes.put("fvCtx", one(mo("fvCtx", "'dn':'" + VRF + "','pcEnfDir':'sideways'")));
        h.apic.classes.put("fvAEPg", one(mo("fvAEPg",
                "'dn':'" + TENANT + "/ap-A/epg-ECHO','shutdown':'no','descr':'synthetic-marker'",
                mo("fvRsBd", "'tDn':'" + BD + "'"), mo("fvRsProv", "'tDn':'" + BRC + "','matchT':'All'"),
                mo("fvRsCons", "'tDn':'" + BRC + "'"))));
        h.apic.classes.put("vzBrCP", one(mo("vzBrCP", "'dn':'" + BRC + "'", mo("vzSubj", "'consMatchT':'AtleastOne'",
                mo("vzRsSubjFiltAtt", "'tDn':'" + FILTER + "','action':'deny','priorityOverride':'level1'"),
                mo("vzInTerm", "'name':''", mo("vzRsFiltAtt", "'tDn':'" + FILTER + "','action':'deny'")),
                mo("vzOutTerm", "'name':''", mo("vzRsFiltAtt", "'tDn':'" + FILTER + "','priorityOverride':'top'"))))));
        h.apic.classes.put("vzEntry", one(mo("vzEntry",
                "'dn':'" + FILTER + "/e-HTTPS','tcpRules':'est,other','stateful':'no','matchDscp':'EF'")));

        h.read();

        var vrf = (TopologyRow.AciObject) h.storage.rows(Request.A1).get(0);
        assertEquals("UNKNOWN", vrf.enforcementDirection());
        var epg = (TopologyRow.AciObject) h.storage.rows(Request.A3).get(0);
        assertEquals("no", epg.shutDown());
        assertTrue(epg.appProfile() != null, "the application profile of the dn is kept as a key");
        var relations = h.storage.rows(Request.A3).stream().filter(r -> r instanceof TopologyRow.ContractRelation)
                .map(r -> ((TopologyRow.ContractRelation) r).matchType()).toList();
        assertEquals(java.util.Arrays.asList("All", null), relations, "a consumer relation has no match type");

        var clauses = h.storage.rows(Request.A8).stream().filter(r -> r instanceof TopologyRow.ContractClause)
                .map(r -> (TopologyRow.ContractClause) r).toList();
        assertEquals(List.of("BOTH", "IN", "OUT"), clauses.stream().map(TopologyRow.ContractClause::direction).toList());
        assertEquals("level1", clauses.get(0).priorityOverride());
        assertEquals("deny", clauses.get(1).action());
        assertEquals(null, clauses.get(1).priorityOverride(), "not present");
        assertEquals(null, clauses.get(2).action(), "not present");
        assertEquals("UNKNOWN", clauses.get(2).priorityOverride());
        assertTrue(clauses.stream().allMatch(c -> "AtleastOne".equals(c.consumerMatch()) && c.providerMatch() == null));

        var entry = (TopologyRow.FilterEntry) h.storage.rows(Request.A9).get(0);
        assertEquals(List.of("UNKNOWN"), entry.tcpRules());
        assertEquals("no", entry.stateful());
        assertEquals("EF", entry.dscp());
        assertEquals(null, entry.applyToFragments());
        assertEquals(null, entry.icmpv4Type());
        assertFalse(h.storage.results.values().stream().flatMap(r -> r.rows().stream())
                .anyMatch(r -> r.columns().toString().contains("synthetic-marker")), "no description is stored");
    }

    // ------------------------------------------------------------------ before any contact

    @Test
    void aMissingOrMeasurementOnlyGateTheWrongStateAndNoTrustSendNothing() {
        var missing = enrolled();
        missing.gates = missing.gates.stream().filter(r -> !r.gateId().equals("apic_read_a14")).toList();
        var noTrust = enrolled();
        noTrust.apic.available = false;
        var draftRead = draft();
        var enrolledConfirm = enrolled();
        for (Harness h : List.of(missing.read(), noTrust.read(), draftRead.read(), enrolledConfirm.confirm())) {
            assertEquals("REJECTED", h.finalState);
            assertEquals(List.of(), h.apic.sent);
            assertEquals(List.of(), h.ledger);
            assertEquals(0, h.storage.started);
        }
    }

    @Test
    void aRecordedAttemptIsNeverReplayed() {
        var h = enrolled();
        h.priorAttempt = true;
        h.read();
        assertEquals(List.of(), h.apic.sent);
        assertEquals("OUTCOME_UNKNOWN", h.finalState);
    }

    // ------------------------------------------------------------------ the confirm

    @Test
    void theConfirmIsLoginOnePageOfA1AndLogoutAndRecordsNoIdentity() {
        var h = draft().confirm();

        assertEquals(List.of(EXPECTED.get(0), EXPECTED.get(1), EXPECTED.get(15)), h.apic.sent);
        assertEquals(List.of("apic_read_a0a", "apic_read_a1", "apic_read_a0b"), h.ledger);
        ArgumentCaptor<DeviceConfirmFacts> facts = ArgumentCaptor.forClass(DeviceConfirmFacts.class);
        verify(h.devices).recordConfirmSuccess(org.mockito.ArgumentMatchers.eq("device-1"), facts.capture(), anyString(),
                anyString());
        assertTrue(facts.getValue().observedHostname().isEmpty());
        assertTrue(facts.getValue().recordedIdentityPrimary().isEmpty(), "fabric identity UNKNOWN");
        assertEquals("COMPLETED", h.finalState);
        assertEquals("APIC_CONFIRMED_IDENTITY_UNKNOWN", h.finalReason);
        assertEquals(0, h.storage.started, "the confirm stores no topology");
    }

    @Test
    void aConfirmWithoutALoginOrAnAnsweredPageEnrolsNothing() {
        var refused = draft();
        refused.apic.override.put("login", answered(401, "{}"));
        refused.confirm();
        assertEquals(List.of("POST /api/aaaLogin.json"), refused.apic.sent);
        assertEquals("AUTH_FAILED", refused.finalReason);

        var error = draft();
        error.apic.override.put("fvCtx", answered(200, one(mo("error", "'code':'400','text':'CANARY'"))));
        error.confirm();
        assertEquals(3, error.apic.sent.size(), "the session is ended after the failure");
        assertEquals("APIC_READ_PAGE_NOT_ANSWERED", error.finalReason);

        var changed = draft();
        changed.apic.override.put("fvCtx",
                new ApicRestChannel.Exchange.Failed(ApicRestChannel.Failure.CERTIFICATE_CHANGED));
        changed.confirm();
        assertEquals(2, changed.apic.sent.size());
        assertEquals("CERTIFICATE_CHANGED", changed.finalReason);

        for (Harness h : List.of(refused, error, changed)) {
            assertEquals("FAILED", h.finalState);
            verify(h.devices, never()).recordConfirmSuccess(anyString(), any(), anyString(), anyString());
        }
        assertEquals(JobState.FAILED.name(), refused.finalState);
    }
}
