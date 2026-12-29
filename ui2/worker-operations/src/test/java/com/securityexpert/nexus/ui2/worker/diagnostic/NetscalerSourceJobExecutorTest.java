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
 * The {@code device_confirm_citrix_adc} and {@code netscaler_topology_read} jobs end to end against a synthetic NetScaler (a
 * scripted NITRO channel: no socket, host or device contact; synthetic names and documentation addresses only), with a fake
 * clock.
 */
class NetscalerSourceJobExecutorTest {

    private static final String CONFIG = "/nitro/v1/config/";
    /** The fifteen requests of contract 3.1, in its order, copied by hand. */
    private static final List<String> EXPECTED = List.of(
            "POST /nitro/v1/config/login",
            "GET /nitro/v1/config/nsmode",
            "GET /nitro/v1/config/nsip?attrs=ipaddress,netmask,type,td,state,arp",
            "GET /nitro/v1/config/vlan_nsip_binding?bulkbindings=yes",
            "GET /nitro/v1/config/route?attrs=network,netmask,gateway,vlan,td,distance,routetype,state,dynamic,Static,permanent,direct",
            "GET /nitro/v1/config/lbvserver?attrs=name,ipv46,ippattern,ipmask,range,ipset,port,servicetype,td,m,curstate,backupvserver,listenpolicy,netprofile",
            "GET /nitro/v1/config/lbvserver_servicegroup_binding?bulkbindings=yes",
            "GET /nitro/v1/config/lbvserver_service_binding?bulkbindings=yes",
            "GET /nitro/v1/config/servicegroup?attrs=servicegroupname,servicetype,usip,td,autoscale,netprofile",
            "GET /nitro/v1/config/servicegroup_servicegroupmember_binding?bulkbindings=yes",
            "GET /nitro/v1/config/service?attrs=name,ip,ipaddress,servername,port,servicetype,usip,td,netprofile,serviceconftype2",
            "GET /nitro/v1/config/server?attrs=name,ipaddress,domain,td",
            "GET /nitro/v1/config/csvserver?attrs=name,ipv46,ippattern,ipmask,range,ipset,port,servicetype,td,listenpolicy,netprofile",
            "GET /nitro/v1/config/csvserver_lbvserver_binding?bulkbindings=yes",
            "POST /nitro/v1/config/logout");
    private static final List<String> NAMES = List.of("TANGO", "ROMEO", "BRAVO", "OSCAR", "example");

    // ------------------------------------------------------------------ the synthetic NetScaler

    private static String ok(String resource, String objects) {
        return "{\"errorcode\":0,\"message\":\"Done\",\"severity\":\"NONE\",\"" + resource + "\":"
                + objects.replace('\'', '"') + "}";
    }

    /** One small answer per read, every binding pointing at another object of the synthetic unit. */
    private static Map<String, String> unit() {
        Map<String, String> answers = new LinkedHashMap<>();
        answers.put("nsmode", ok("nsmode", "{'mode':['L3'],'l2':false,'l3':true,'usip':false,'usnip':true,'mbf':false}"));
        answers.put("nsip", ok("nsip", "[{'ipaddress':'192.0.2.10','netmask':'255.255.255.0','type':'SNIP','td':'0','state':'ENABLED'},"
                + "{'ipaddress':'198.51.100.10','netmask':'255.255.255.255','type':'VIP','td':'0','state':'ENABLED'},"
                + "{'ipaddress':'192.0.2.1','netmask':'255.255.255.0','type':'NSIP','td':'0','state':'ENABLED'}]"));
        answers.put("vlan_nsip_binding", ok("vlan_nsip_binding",
                "[{'id':'10','ipaddress':'192.0.2.10','netmask':'255.255.255.0'},"
                        + "{'id':'99','ipaddress':'192.0.2.1','netmask':'255.255.255.0'}]"));
        answers.put("route", ok("route", "[{'network':'203.0.113.7','netmask':'255.255.255.0','gateway':'192.0.2.254','td':'0',"
                + "'distance':1,'state':'UP'}]"));
        answers.put("lbvserver", ok("lbvserver", "[{'name':'VS-TANGO','ipv46':'198.51.100.10','port':443,'servicetype':'SSL',"
                + "'td':'0','m':'IP','curstate':'UP','listenpolicy':'NONE'}]"));
        answers.put("lbvserver_servicegroup_binding", ok("lbvserver_servicegroup_binding",
                "[{'name':'VS-TANGO','servicegroupname':'SG-ROMEO'}]"));
        answers.put("lbvserver_service_binding", ok("lbvserver_service_binding",
                "[{'name':'VS-TANGO','servicename':'SVC-BRAVO'}]"));
        answers.put("servicegroup", ok("servicegroup", "[{'servicegroupname':'SG-ROMEO','servicetype':'SSL','usip':'NO','td':'0'}]"));
        answers.put("servicegroup_servicegroupmember_binding", ok("servicegroup_servicegroupmember_binding",
                "[{'servicegroupname':'SG-ROMEO','ip':'192.0.2.21','port':8443,'servername':'SRV-OSCAR'}]"));
        answers.put("service", ok("service", "[{'name':'SVC-BRAVO','ipaddress':'192.0.2.31','servername':'SRV-OSCAR','port':80,"
                + "'servicetype':'HTTP','td':'0'}]"));
        answers.put("server", ok("server", "[{'name':'SRV-OSCAR','ipaddress':'192.0.2.21','td':'0'},"
                + "{'name':'SRV-DNS','domain':'host.example.invalid','td':'0'}]"));
        answers.put("csvserver", ok("csvserver", "[{'name':'CS-TANGO','ipv46':'198.51.100.20','port':80,'servicetype':'HTTP'}]"));
        answers.put("csvserver_lbvserver_binding", ok("csvserver_lbvserver_binding",
                "[{'name':'CS-TANGO','lbvserver':'VS-TANGO'}]"));
        return answers;
    }

    private static CitrixAdcRestChannel.Exchange.Answered answered(int status, String body) {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        return new CitrixAdcRestChannel.Exchange.Answered(status, bytes, bytes.length, false, null);
    }

    private static CitrixAdcRestChannel.Exchange.Answered loggedIn(int status, String body, List<String> setCookies) {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        return new CitrixAdcRestChannel.Exchange.Answered(status, bytes, bytes.length, false,
                CitrixAdcLoginSession.find(status, bytes, false, setCookies));
    }

    private static final class Unit implements CitrixAdcRestChannel {
        final AtomicLong clock;
        final List<String> sent = new ArrayList<>();
        final List<Long> sentAtMs = new ArrayList<>();
        final List<String> cookies = new ArrayList<>();
        final List<Exchange.Answered> answers = new ArrayList<>();
        final Map<String, String> resources = unit();
        /** By resource name, or "login" / "logout": what that request answers instead. */
        final Map<String, Exchange> override = new LinkedHashMap<>();
        final String session = "SYNTHETIC" + "-" + "session";
        /** The login answers with the session in the body instead of the cookie. */
        boolean sessionInBody;
        boolean available = true;

        Unit(AtomicLong clock) {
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
            Exchange ok = sessionInBody
                    ? loggedIn(201, "{\"errorcode\":0,\"sessionid\":\"" + session + "\"}", List.of())
                    : loggedIn(201, "{\"errorcode\":0}", List.of("NITRO_AUTH_TOKEN=" + session + "; Path=/nitro/v1"));
            return record("POST " + path, override.getOrDefault("login", ok));
        }

        @Override public Exchange get(Target target, String pathAndQuery, char[] cookie, Duration timeout, int maxBytes) {
            cookies.add(new String(cookie));
            int query = pathAndQuery.indexOf('?');
            String resource = pathAndQuery.substring(CONFIG.length(), query < 0 ? pathAndQuery.length() : query);
            Exchange other = override.get(resource);
            return record("GET " + pathAndQuery, other != null ? other : answered(200, resources.get(resource)));
        }

        @Override public Exchange logout(Target target, String path, char[] cookie, Duration timeout, int maxBytes) {
            cookies.add(new String(cookie));
            return record("POST " + path, override.getOrDefault("logout", answered(201, "{\"errorcode\":0}")));
        }
    }

    /** The storage: what a run was ended with. The state is the storage's own rule over the data requests. */
    private static final class Storage implements TopologySourceRepository {
        int started;
        String failureCode;
        RunState state;
        final Map<Request, RequestResult> results = new EnumMap<>(Request.class);

        @Override public String startRun(String actor, String deviceId, SourceKind kind, Instant at) {
            assertEquals(SourceKind.CITRIX_ADC, kind);
            started++;
            return "run-1";
        }

        @Override public RunState finishRun(String actor, String runId, Instant at, String code, List<RequestResult> ended) {
            failureCode = code;
            ended.forEach(r -> results.put(r.request(), r));
            long data = java.util.Arrays.stream(Request.values()).filter(r -> r.kind() == SourceKind.CITRIX_ADC && r.data()).count();
            long ok = ended.stream().filter(r -> r.request().data()
                    && (r.outcome() == Outcome.OK || r.outcome() == Outcome.NO_OBJECTS_RETURNED)).count();
            state = ok == 0 ? RunState.FAILED : ok == data ? RunState.COMPLETE : RunState.PARTIAL;
            return state;
        }

        List<TopologyRow> rows(Request request) {
            return results.get(request).rows();
        }

        Outcome outcome(Request request) {
            return results.containsKey(request) ? results.get(request).outcome() : Outcome.NOT_SENT;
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
        final Unit unit = new Unit(clock);
        final Storage storage = new Storage();
        final List<String> ledger = new ArrayList<>();
        List<GateRow> gates = GateRegistryFixtureLoader.loadFromStream(NetscalerSourceJobExecutorTest.class.getClassLoader()
                .getResourceAsStream("capabilities/gate_registry_fixture.yaml"));
        String finalState, finalReason;
        boolean priorAttempt;
        /** The ledger refuses every pre-contact write from this step on. */
        int ledgerFailsFrom = Integer.MAX_VALUE;

        Harness(DeviceEnrollmentState state) {
            when(devices.find("device-1")).thenReturn(Optional.of(new DeviceRecord("device-1", "gateway", "citrix_adc",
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
                        if ((int) call.getArgument(2) >= ledgerFailsFrom) return null;
                        ledger.add(call.getArgument(3));
                        return "attempt-" + ids.incrementAndGet();
                    });
            when(attempts.markBoundaryCrossed(anyString(), anyLong())).thenReturn(true);
            when(attempts.writeOutcome(anyString(), anyLong(), anyString(), any(), anyBoolean(), any(), any(), any()))
                    .thenReturn(true);
        }

        private NetscalerSourceJobExecutor executor() {
            GateRegistryPort registry = key -> gates.stream().filter(r -> r.key().equals(key)).toList();
            byte[] sealingKey = new byte[32];
            return new NetscalerSourceJobExecutor(leases, attempts, devices, unit, registry, storage, sealingKey,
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

    private static String columns(TopologyRow row) {
        return row.columns().values().stream().map(String::valueOf).collect(java.util.stream.Collectors.joining(" "));
    }

    @SuppressWarnings("unchecked")
    private static <T extends TopologyRow> T first(Storage storage, Request request, Class<T> type) {
        return (T) storage.rows(request).stream().filter(type::isInstance).findFirst().orElseThrow();
    }

    // ------------------------------------------------------------------ the read

    @Test
    void aFullReadSendsTheFifteenRequestsInOrderAndStoresEveryClassWithoutAName() {
        var h = enrolled().read();

        assertEquals(EXPECTED, h.unit.sent);
        assertEquals(List.of("citrix_read_n0a", "citrix_read_n15", "citrix_read_n5", "citrix_read_n6", "citrix_read_n7",
                "citrix_read_n9", "citrix_read_n11a", "citrix_read_n11b", "citrix_read_n12a", "citrix_read_n12b",
                "citrix_read_n12c", "citrix_read_n12d", "citrix_read_n13a", "citrix_read_n13b", "citrix_read_n0b"), h.ledger);
        assertTrue(h.unit.cookies.stream().allMatch(h.unit.session::equals), "one session, from the cookie");
        assertEquals("COMPLETED", h.finalState);
        assertEquals("NETSCALER_READ_COMPLETE", h.finalReason);
        assertEquals(RunState.COMPLETE, h.storage.state);
        assertEquals(1, h.storage.started);
        for (Request request : Request.values()) {
            if (request.kind() != TopologySourceRepository.SourceKind.CITRIX_ADC || !request.data()) continue;
            assertEquals(Outcome.OK, h.storage.outcome(request), request.name());
            assertFalse(h.storage.rows(request).isEmpty(), request.name() + " stored a row");
            for (TopologyRow row : h.storage.rows(request)) {
                for (String raw : NAMES) {
                    assertFalse(columns(row).contains(raw), request + " holds no name: " + columns(row));
                }
            }
        }
        // A management address is stored nowhere, neither as an own address nor as a VLAN binding.
        for (Request request : List.of(Request.N5, Request.N6)) {
            assertFalse(h.storage.rows(request).stream().anyMatch(r -> columns(r).contains("192.0.2.1/")
                    || columns(r).contains(" 99")), request.name());
        }
        var route = first(h.storage, Request.N7, TopologyRow.Route.class);
        assertEquals("203.0.113.0/24", route.destination(), "host bits cleared for the network column");
        assertEquals("192.0.2.254", route.nextHop());
        assertEquals(1, route.distance());
        assertEquals("UP", route.state());
        var modes = first(h.storage, Request.N15, TopologyRow.LbSetting.class);
        assertEquals("no", modes.layer2Mode());
        assertEquals("no", modes.macBasedForwarding());
        var server = first(h.storage, Request.N9, TopologyRow.VirtualServer.class);
        assertEquals("yes", server.contentSwitching(), "the content switching default target");
        assertEquals("yes", server.enabled());
        assertEquals("unknown", server.backupServer(), "an absent key is never 'no'");
        var group = first(h.storage, Request.N12a, TopologyRow.BackendGroup.class);
        var binding = first(h.storage, Request.N11a, TopologyRow.Binding.class);
        assertEquals(server.server().key(), binding.server());
        assertEquals(group.group().key(), binding.target());
        var member = first(h.storage, Request.N12b, TopologyRow.Backend.class);
        var object = first(h.storage, Request.N12d, TopologyRow.Backend.class);
        assertEquals(object.realServer(), member.realServer(), "the member joins its server object");
        var contentBinding = first(h.storage, Request.N13b, TopologyRow.Binding.class);
        assertEquals(server.server().key(), contentBinding.target());
        // A service without usip inherits the global mode.
        assertEquals(null, first(h.storage, Request.N12c, TopologyRow.BackendGroup.class).useSourceIp());
        // Every answer body is wiped once it is parsed.
        assertTrue(h.unit.answers.stream().allMatch(a -> {
            for (byte b : a.body()) if (b != 0) return false;
            return true;
        }));
    }

    @Test
    void aSessionGivenInTheBodyIsSentAsTheCookie() {
        var h = enrolled();
        h.unit.sessionInBody = true;
        h.read();
        assertEquals(EXPECTED, h.unit.sent);
        assertEquals(14, h.unit.cookies.size());
        assertTrue(h.unit.cookies.stream().allMatch(h.unit.session::equals));
        assertEquals("NETSCALER_READ_COMPLETE", h.finalReason);
    }

    @Test
    void twoRequestsStartAtLeastHalfASecondApart() {
        var h = enrolled().read();
        assertEquals(15, h.unit.sentAtMs.size());
        for (int i = 1; i < h.unit.sentAtMs.size(); i++) {
            assertTrue(h.unit.sentAtMs.get(i) - h.unit.sentAtMs.get(i - 1) >= 500, "request " + i + ": " + h.unit.sentAtMs);
        }
    }

    @Test
    void anAnswerWithoutTheResourceKeyIsNoObjectsReturnedAndNeverNone() {
        var h = enrolled();
        h.unit.resources.put("lbvserver_service_binding", "{\"errorcode\":0,\"message\":\"Done\"}");

        h.read();

        assertEquals(EXPECTED, h.unit.sent);
        assertEquals(Outcome.NO_OBJECTS_RETURNED, h.storage.outcome(Request.N11b));
        assertTrue(h.storage.rows(Request.N11b).isEmpty());
        assertEquals("NETSCALER_READ_COMPLETE", h.finalReason);
    }

    @Test
    void aRefusedTimedOutOrUnreadableClassFailsAloneAndTheSessionIsEnded() {
        var h = enrolled();
        h.unit.override.put("route", answered(403, "{}"));
        h.unit.override.put("servicegroup", new CitrixAdcRestChannel.Exchange.Failed(CitrixAdcRestChannel.Failure.TIMEOUT));
        h.unit.override.put("service", answered(200, "not json"));
        h.unit.override.put("server", answered(200, "{\"errorcode\":258}"));
        // An object without a name cannot be stored, so its class is not stored in part.
        h.unit.resources.put("csvserver", ok("csvserver", "[{'ipv46':'198.51.100.20'}]"));

        h.read();

        assertEquals(EXPECTED, h.unit.sent, "each sent once, no retry, and the session ended");
        assertEquals(Outcome.HTTP_ERROR, h.storage.outcome(Request.N7));
        assertEquals(Outcome.TIMEOUT, h.storage.outcome(Request.N12a));
        assertEquals(Outcome.UNREADABLE, h.storage.outcome(Request.N12c));
        assertEquals(Outcome.DEVICE_ERROR, h.storage.outcome(Request.N12d));
        assertEquals(Outcome.UNREADABLE, h.storage.outcome(Request.N13a));
        assertEquals(Outcome.OK, h.storage.outcome(Request.N13b));
        assertEquals(RunState.PARTIAL, h.storage.state);
        assertEquals("CLASS_NOT_READ", h.storage.failureCode);
        assertEquals("COMPLETED", h.finalState);
        assertEquals("NETSCALER_READ_PARTIAL", h.finalReason);
    }

    @Test
    void withoutTheAddressListNoVlanBindingIsStoredOrReplaced() {
        var h = enrolled();
        h.unit.override.put("nsip", answered(500, "{}"));
        h.read();
        assertEquals(Outcome.INCONSISTENT, h.storage.outcome(Request.N6));
        assertTrue(h.storage.rows(Request.N6).isEmpty());
    }

    @Test
    void aReadInWhichNoClassAnswersIsAFailedRunAndAFailedJob() {
        var h = enrolled();
        h.unit.resources.replaceAll((resource, body) -> "not json");
        h.read();
        assertEquals(RunState.FAILED, h.storage.state);
        assertEquals("FAILED", h.finalState);
        assertEquals(EXPECTED.get(14), h.unit.sent.get(h.unit.sent.size() - 1));
    }

    @Test
    void aLostSessionSendsNoFurtherReadAndTheRunIsPartial() {
        var h = enrolled();
        h.unit.override.put("route", answered(401, "{}"));

        h.read();

        List<String> expected = new ArrayList<>(EXPECTED.subList(0, 5));
        expected.add(EXPECTED.get(14));
        assertEquals(expected, h.unit.sent);
        assertEquals(RunState.PARTIAL, h.storage.state);
        assertEquals("SESSION_LOST", h.storage.failureCode);
        assertEquals("COMPLETED", h.finalState);
    }

    @Test
    void aSecretShapedAnswerStopsTheRunLogsOutAndFailsTheJob() {
        var h = enrolled();
        h.unit.resources.put("route", ok("route", "[{'network':'203.0.113.0','pass" + "word':'x'}]"));

        h.read();

        List<String> expected = new ArrayList<>(EXPECTED.subList(0, 5));
        expected.add(EXPECTED.get(14));
        assertEquals(expected, h.unit.sent);
        assertEquals(Outcome.UNEXPECTED_CONTENT, h.storage.outcome(Request.N7));
        assertEquals(Outcome.OK, h.storage.outcome(Request.N5), "what was read completely is kept");
        assertEquals("FAILED", h.finalState);
        assertEquals("UNEXPECTED_CONTENT", h.finalReason);
    }

    @Test
    void aLedgerThatFailsMidRunStillEndsTheSession() {
        var h = enrolled();
        h.ledgerFailsFrom = 4;

        h.read();

        List<String> expected = new ArrayList<>(EXPECTED.subList(0, 4));
        expected.add(EXPECTED.get(14));
        assertEquals(expected, h.unit.sent, "the logout is sent even when the ledger cannot record it");
        assertEquals("OUTCOME_UNKNOWN", h.finalState);
    }

    @Test
    void aChangedCertificateSendsNothingFurther() {
        var changed = new CitrixAdcRestChannel.Exchange.Failed(CitrixAdcRestChannel.Failure.CERTIFICATE_CHANGED);

        var atLogin = enrolled();
        atLogin.unit.override.put("login", changed);
        atLogin.read();
        assertEquals(List.of(EXPECTED.get(0)), atLogin.unit.sent);
        assertEquals(RunState.FAILED, atLogin.storage.state);
        assertEquals("CERTIFICATE_CHANGED", atLogin.storage.failureCode);
        assertEquals("CERTIFICATE_CHANGED", atLogin.finalReason);

        var midRun = enrolled();
        midRun.unit.override.put("route", changed);
        midRun.read();
        assertEquals(EXPECTED.subList(0, 5), midRun.unit.sent, "not even the session end");
        assertEquals("FAILED", midRun.finalState);
        assertEquals("CERTIFICATE_CHANGED", midRun.finalReason);
    }

    @Test
    void aFailedLoginSendsNothingElseAndFailsTheRun() {
        var h = enrolled();
        h.unit.override.put("login", loggedIn(401, "{\"errorcode\":354}", List.of()));
        h.read();
        assertEquals(List.of(EXPECTED.get(0)), h.unit.sent);
        assertEquals(RunState.FAILED, h.storage.state);
        assertEquals("AUTH_FAILED", h.finalReason);
        assertEquals("FAILED", h.finalState);
    }

    // ------------------------------------------------------------------ before any contact

    @Test
    void aMissingOrMeasurementOnlyGateTheWrongStateAndNoTrustSendNothing() {
        var missing = enrolled();
        missing.gates = missing.gates.stream().filter(r -> !r.gateId().equals("citrix_read_n13b")).toList();
        var noLogoutGate = draft();
        noLogoutGate.gates = noLogoutGate.gates.stream().filter(r -> !r.gateId().equals("citrix_read_n0b")).toList();
        var noTrust = enrolled();
        noTrust.unit.available = false;
        var draftRead = draft();
        var enrolledConfirm = enrolled();
        for (Harness h : List.of(missing.read(), noLogoutGate.confirm(), noTrust.read(), draftRead.read(),
                enrolledConfirm.confirm())) {
            assertEquals("REJECTED", h.finalState);
            assertEquals(List.of(), h.unit.sent);
            assertEquals(List.of(), h.ledger);
            assertEquals(0, h.storage.started);
        }
    }

    @Test
    void aRecordedAttemptIsNeverReplayed() {
        var h = enrolled();
        h.priorAttempt = true;
        h.read();
        assertEquals(List.of(), h.unit.sent);
        assertEquals("OUTCOME_UNKNOWN", h.finalState);
    }

    // ------------------------------------------------------------------ the confirm

    @Test
    void theConfirmIsLoginNsmodeAndLogoutAndRecordsNoIdentity() {
        var h = draft().confirm();

        assertEquals(List.of(EXPECTED.get(0), EXPECTED.get(1), EXPECTED.get(14)), h.unit.sent);
        assertEquals(List.of("citrix_read_n0a", "citrix_read_n15", "citrix_read_n0b"), h.ledger);
        ArgumentCaptor<DeviceConfirmFacts> facts = ArgumentCaptor.forClass(DeviceConfirmFacts.class);
        verify(h.devices).recordConfirmSuccess(org.mockito.ArgumentMatchers.eq("device-1"), facts.capture(), anyString(),
                anyString());
        assertTrue(facts.getValue().observedHostname().isEmpty());
        assertTrue(facts.getValue().recordedIdentityPrimary().isEmpty(), "unit identity UNKNOWN");
        assertEquals("COMPLETED", h.finalState);
        assertEquals("NETSCALER_CONFIRMED_IDENTITY_UNKNOWN", h.finalReason);
        assertEquals(0, h.storage.started, "the confirm stores no topology");
    }

    @Test
    void aConfirmWithoutALoginOrAnAnsweredNsmodeEnrolsNothing() {
        var refused = draft();
        refused.unit.override.put("login", loggedIn(401, "{\"errorcode\":354}", List.of()));
        refused.confirm();
        assertEquals(1, refused.unit.sent.size());
        assertEquals("AUTH_FAILED", refused.finalReason);

        var absent = draft();
        absent.unit.resources.put("nsmode", "{\"errorcode\":0}");
        absent.confirm();
        assertEquals(3, absent.unit.sent.size(), "the session is ended after the failure");
        assertEquals("NETSCALER_NSMODE_NOT_ANSWERED", absent.finalReason);

        var changed = draft();
        changed.unit.override.put("nsmode",
                new CitrixAdcRestChannel.Exchange.Failed(CitrixAdcRestChannel.Failure.CERTIFICATE_CHANGED));
        changed.confirm();
        assertEquals(2, changed.unit.sent.size());
        assertEquals("CERTIFICATE_CHANGED", changed.finalReason);

        for (Harness h : List.of(refused, absent, changed)) {
            assertEquals("FAILED", h.finalState);
            verify(h.devices, never()).recordConfirmSuccess(anyString(), any(), anyString(), anyString());
        }
    }
}
