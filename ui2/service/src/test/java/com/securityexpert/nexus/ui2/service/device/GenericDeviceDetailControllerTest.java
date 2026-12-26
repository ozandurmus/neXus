package com.securityexpert.nexus.ui2.service.device;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.stream.IntStream;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;

import com.securityexpert.nexus.ui2.persistence.artefact.CredentialFailureAlertRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceDeclaredNameRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRecord;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceSummaryRecord;
import com.securityexpert.nexus.ui2.persistence.device.switchread.SwitchFactsReader;
import com.securityexpert.nexus.ui2.persistence.device.switchread.SwitchReadRepository;
import com.securityexpert.nexus.ui2.persistence.diagnostic.GenericDeviceConnectionRepository;
import com.securityexpert.nexus.ui2.persistence.jobrecords.JobRecordDao;
import com.securityexpert.nexus.ui2.persistence.topology.F5LoginHistory;
import com.securityexpert.nexus.ui2.persistence.topology.TopologyNameSealer;
import com.securityexpert.nexus.ui2.persistence.topology.TopologyNameSealer.Namespace;
import com.securityexpert.nexus.ui2.persistence.topology.TopologyNameSealer.Sealed;
import com.securityexpert.nexus.ui2.persistence.topology.TopologyRow;
import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository;
import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.Outcome;
import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.Request;
import com.securityexpert.nexus.ui2.platform.DeviceEnrollmentState;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;

/**
 * The page of one Generic Device: what the approved reads stored, one table per kind of fact. A part not read is never an empty
 * table, a long table is paged and searched by the service, and the replay viewer sees no stored name or address. One
 * synthetic device per vendor.
 */
@SuppressWarnings("unchecked")
class GenericDeviceDetailControllerTest {

    private static final Instant AT = Instant.parse("2026-12-24T07:00:00Z");
    private static final Instant EARLIER = Instant.parse("2026-12-23T07:00:00Z");
    private static final TopologyNameSealer SEALER = new TopologyNameSealer("k".repeat(32).getBytes(StandardCharsets.UTF_8));

    private final DeviceRepository devices = mock(DeviceRepository.class);
    private final SwitchReadRepository switchReads = mock(SwitchReadRepository.class);
    private final SwitchFactsReader switchFacts = mock(SwitchFactsReader.class);
    private final TopologySourceRepository sources = mock(TopologySourceRepository.class);
    private final TopologyNamePseudonymizer names = new TopologyNamePseudonymizer(new byte[32]);
    private final SubnetPreservingIpMasker masker = new SubnetPreservingIpMasker(new byte[32]);
    private final GenericDeviceDetailController controller = new GenericDeviceDetailController(devices,
            new GenericDeviceController(devices, DeviceDeclaredNameRepository.NONE,
                    mock(GenericDeviceConnectionRepository.class), names, switchReads, mock(JobRecordDao.class),
                    sources),
            switchReads, switchFacts, sources, names, masker);

    private static DeviceSummaryRecord summary(String id, String vendor, String hostname, String model, String version) {
        return new DeviceSummaryRecord(id, "gateway", vendor, DeviceEnrollmentState.ENROLLED, Optional.of(hostname),
                Optional.ofNullable(model), Optional.ofNullable(version), Optional.empty(), Optional.empty(), Optional.empty(),
                Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty());
    }

    @BeforeEach
    void seed() {
        when(devices.listGeneric()).thenReturn(List.of(
                summary("sw-1", "cisco_nxos", "SW-TANGO-04", "SYNTH-N9K", "10.3(1)"),
                summary("apic-1", "cisco_apic", "APIC-TANGO-01", null, null),
                summary("ns-1", "citrix_adc", "NS-TANGO-02", null, null),
                summary("f5-1", "f5_bigip", "F5-TANGO-03", null, null),
                summary("rt-1", "cisco_iosxr", "RT-TANGO-05", null, null)));
    }

    private static MockHttpServletRequest request(boolean replayViewer) {
        var request = new MockHttpServletRequest();
        request.setAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE, "synthetic-actor");
        if (replayViewer) request.setAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE, Boolean.TRUE);
        return request;
    }

    private Map<String, Object> page(String deviceId, boolean replayViewer) {
        var response = controller.detail(deviceId, null, null, null, null, request(replayViewer));
        assertEquals(200, response.getStatusCode().value());
        assertEquals(replayViewer, response.getBody().masked());
        return response.getBody().body();
    }

    private Map<String, Object> one(String deviceId, String table, String filter, Integer offset, Integer limit,
            boolean replayViewer) {
        var body = controller.detail(deviceId, table, filter, offset, limit, request(replayViewer)).getBody().body();
        return ((List<Map<String, Object>>) body.get("tables")).get(0);
    }

    private static Map<String, Object> table(Map<String, Object> body, String key) {
        return ((List<Map<String, Object>>) body.get("tables")).stream().filter(t -> key.equals(t.get("key"))).findFirst()
                .orElseThrow();
    }

    private static List<Map<String, Object>> rows(Map<String, Object> table) {
        return (List<Map<String, Object>>) table.get("rows");
    }

    private static List<String> keys(Map<String, Object> body) {
        return ((List<Map<String, Object>>) body.get("tables")).stream().map(t -> (String) t.get("key")).toList();
    }

    // ---- switch --------------------------------------------------------------------------------------------------------

    private static SwitchReadRepository.RowOutcome outcome(String row, String outcome, String reason, int skipped) {
        return new SwitchReadRepository.RowOutcome(row, outcome, Optional.ofNullable(reason), Optional.empty(), skipped, AT);
    }

    /** VRFs, interfaces, routes and features read; HSRP groups never. The features answer held no feature. */
    private void seedSwitch(List<SwitchFactsReader.Route> routes) {
        var classes = new LinkedHashMap<String, SwitchFactsReader.ClassRead>();
        classes.put("N4", new SwitchFactsReader.ClassRead(AT, 0));
        classes.put("N5", new SwitchFactsReader.ClassRead(AT, 0));
        classes.put("N6", new SwitchFactsReader.ClassRead(AT, 2));
        classes.put("N10", new SwitchFactsReader.ClassRead(AT, 0));
        when(switchFacts.facts("sw-1")).thenReturn(new SwitchFactsReader.Facts(classes,
                List.of(new SwitchReadRepository.Vrf("VRF-TANGO", "up"), new SwitchReadRepository.Vrf("(unknown)", "unknown")),
                List.of(), List.of(),
                List.of(new SwitchFactsReader.Interface("VRF-TANGO", "Vlan10", "vlan", "up", List.of("192.0.2.130/25"))),
                routes));
        var run = new SwitchReadRepository.LastRun(AT, "PARTIAL",
                List.of(outcome("N6", "OK", null, 2), outcome("N7", "NOT_READ", "TIMED_OUT", 0)));
        when(switchReads.summaries(List.of("sw-1"))).thenReturn(Map.of("sw-1",
                new SwitchReadRepository.Summary(Optional.of(run), Optional.of(AT), List.of())));
    }

    private static SwitchFactsReader.Route route(String destination, String nextHop) {
        return new SwitchFactsReader.Route("VRF-TANGO", destination, nextHop, "IP", "Vlan10", "static", 1L, 0L, null, false);
    }

    @Test
    void aSwitchShowsItsFactsAndSaysWhatWasNotRead() {
        seedSwitch(List.of(route("198.51.100.0/24", "192.0.2.129")));
        var body = page("sw-1", false);
        var device = (Map<String, Object>) body.get("device");
        assertEquals("SW-TANGO-04", device.get("name"));
        assertEquals("SYNTH-N9K", device.get("model"));
        assertEquals("10.3(1)", device.get("software_version"));
        assertEquals(AT.toString(), device.get("last_successful_read_at"));
        assertEquals(List.of("vrfs", "interfaces", "routes", "hsrp", "features"), keys(body));

        assertEquals(List.of("VRF-TANGO", "UNKNOWN"), rows(table(body, "vrfs")).stream().map(r -> r.get("name")).toList());
        var port = rows(table(body, "interfaces")).get(0);
        assertEquals("192.0.2.130/25", port.get("addresses"));
        assertEquals("VRF-TANGO", port.get("vrf"));
        var route = rows(table(body, "routes")).get(0);
        assertEquals("198.51.100.0/24", route.get("destination"));
        assertEquals("192.0.2.129", route.get("next_hop"));
        assertEquals("static", route.get("source"));
        assertEquals("no", route.get("ecmp"));
        assertEquals(2, table(body, "routes").get("skipped"));

        var hsrp = table(body, "hsrp");
        assertEquals("NOT_READ", hsrp.get("state"));
        assertNull(hsrp.get("total"), "not read is not zero rows");
        assertEquals("Not read: timed out.", hsrp.get("note"));
        var features = table(body, "features");
        assertEquals("READ", features.get("state"), "read and empty is read");
        assertEquals(0, features.get("total"));
        assertEquals(AT.toString(), features.get("read_at"));

        var lastRead = (Map<String, Object>) body.get("last_read");
        assertEquals("PARTIAL", lastRead.get("state"));
        assertEquals(List.of(Map.of("part", "routes", "reason", "2 entries not readable"),
                Map.of("part", "HSRP groups", "reason", "timed out")), lastRead.get("could_not_read"));
    }

    @Test
    void aSwitchWithHsrpDisabledSaysSoAndIsNotMissingAnything() {
        seedSwitch(List.of());
        var facts = switchFacts.facts("sw-1");
        var classes = new LinkedHashMap<>(facts.classes());
        classes.put("N7", new SwitchFactsReader.ClassRead(AT, 0, true));
        when(switchFacts.facts("sw-1")).thenReturn(new SwitchFactsReader.Facts(classes, facts.vrfs(), facts.features(),
                facts.hsrpGroups(), facts.interfaces(), facts.routes()));
        var run = new SwitchReadRepository.LastRun(AT, "COMPLETE",
                List.of(outcome("N7", "NOT_APPLICABLE", "FEATURE_DISABLED", 0)));
        when(switchReads.summaries(List.of("sw-1"))).thenReturn(Map.of("sw-1",
                new SwitchReadRepository.Summary(Optional.of(run), Optional.of(AT), List.of())));

        var body = page("sw-1", false);
        var hsrp = table(body, "hsrp");
        assertEquals("NOT_APPLICABLE", hsrp.get("state"));
        assertEquals("HSRP is not in use on this switch.", hsrp.get("note"));
        assertNull(hsrp.get("total"));
        assertEquals(List.of(), ((Map<String, Object>) body.get("last_read")).get("could_not_read"));

        // Sent again and refused: the older "not in use" does not stand.
        var refused = new SwitchReadRepository.LastRun(AT, "PARTIAL",
                List.of(outcome("N7", "NOT_READ", "COMMAND_REFUSED", 0)));
        when(switchReads.summaries(List.of("sw-1"))).thenReturn(Map.of("sw-1",
                new SwitchReadRepository.Summary(Optional.of(refused), Optional.of(AT), List.of())));
        var again = table(page("sw-1", false), "hsrp");
        assertEquals("NOT_READ", again.get("state"));
        assertEquals("Not read: command refused.", again.get("note"));
    }

    @Test
    void twentyThousandRoutesAreServedAPageAtATimeAndSearched() {
        seedSwitch(IntStream.range(0, 20_000)
                .mapToObj(i -> route("198.18.%d.%d/32".formatted(i / 256, i % 256), "192.0.2.129")).toList());
        var first = table(page("sw-1", false), "routes");
        assertEquals(50, rows(first).size());
        assertEquals(20_000, first.get("total"));

        var later = one("sw-1", "routes", null, 19_990, 50, false);
        assertEquals(10, rows(later).size());
        assertEquals("198.18.78.22/32", rows(later).get(0).get("destination"));

        var found = one("sw-1", "routes", "198.18.78.31/32", null, null, false);
        assertEquals(1, found.get("matched"));
        assertEquals(20_000, found.get("total"));
        assertEquals("198.18.78.31/32", rows(found).get(0).get("destination"));
    }

    @Test
    void theReplayViewerSeesNoStoredNameOrAddressAndCannotSearchForOne() {
        seedSwitch(List.of(route("198.51.100.0/24", "192.0.2.129")));
        var body = page("sw-1", true);
        String all = body.toString();
        for (String raw : List.of("SW-TANGO-04", "VRF-TANGO", "Vlan10", "192.0.2.130", "192.0.2.129", "198.51.100.0")) {
            assertFalse(all.contains(raw), raw);
        }
        assertEquals(names.maskPolicyName("vrf", "VRF-TANGO"), rows(table(body, "vrfs")).get(0).get("name"));
        assertNotEquals("192.0.2.129", rows(table(body, "routes")).get(0).get("next_hop"));

        assertEquals(0, one("sw-1", "routes", "192.0.2.129", null, null, true).get("matched"));
        assertEquals(0, one("sw-1", "vrfs", "VRF-TANGO", null, null, true).get("matched"));
        assertEquals(1, one("sw-1", "vrfs", names.maskPolicyName("vrf", "VRF-TANGO"), null, null, true).get("matched"));
    }

    // ---- ACI and NetScaler ---------------------------------------------------------------------------------------------

    private static Sealed seal(Namespace namespace, String identity) {
        return SEALER.seal(namespace, identity);
    }

    private static void put(Map<String, List<Map<String, String>>> tables, Request request, TopologyRow... rows) {
        for (TopologyRow row : rows) {
            Map<String, String> columns = new HashMap<>();
            row.columns().forEach((column, value) -> columns.put(column, value == null ? null : String.valueOf(value)));
            columns.put("request_id", request.name());
            tables.computeIfAbsent(row.table(), k -> new ArrayList<>()).add(columns);
        }
    }

    private void seedSource(String deviceId, Map<Request, Instant> read, Map<String, List<Map<String, String>>> tables,
            Map<Request, Outcome> outcomes) {
        var classes = new LinkedHashMap<Request, TopologySourceRepository.ClassRead>();
        read.forEach((request, at) -> classes.put(request, new TopologySourceRepository.ClassRead("run-1", at, 1)));
        when(sources.read(deviceId)).thenReturn(new TopologySourceRepository.Snapshot(classes, tables));
        var kind = "apic-1".equals(deviceId) ? TopologySourceRepository.SourceKind.ACI_APIC
                : TopologySourceRepository.SourceKind.CITRIX_ADC;
        when(sources.latestRun(deviceId)).thenReturn(Optional.of(new TopologySourceRepository.Run("run-2", kind,
                TopologySourceRepository.RunState.PARTIAL, null, AT, AT)));
        when(sources.outcomes("run-2")).thenReturn(outcomes);
    }

    private static Map<Request, Instant> readAt(Instant at, Request... requests) {
        Map<Request, Instant> read = new LinkedHashMap<>();
        for (Request request : requests) read.put(request, at);
        return read;
    }

    /** Everything but the VRF-wide contracts (never read) and the redirects (refused); no static route exists. */
    private Map<String, Sealed> seedApic() {
        Sealed tenant = seal(Namespace.TENANT, "synthetic-tenant");
        Sealed vrf = seal(Namespace.VRF, "synthetic-vrf");
        Sealed bd = seal(Namespace.BRIDGE_DOMAIN, "synthetic-bd");
        Sealed l3out = seal(Namespace.L3OUT, "synthetic-l3out");
        Sealed epg = seal(Namespace.EPG, "synthetic-epg");
        Sealed ext = seal(Namespace.EXTERNAL_EPG, "synthetic-ext");
        Sealed contract = seal(Namespace.CONTRACT, "synthetic-contract");
        var filter = seal(Namespace.FILTER, "synthetic-filter").key();
        var subject = seal(Namespace.SUBJECT, "synthetic-subject").key();
        Map<String, List<Map<String, String>>> tables = new HashMap<>();
        put(tables, Request.A1, new TopologyRow.AciObject("VRF", vrf, tenant, null, "enforced", null, null, null));
        put(tables, Request.A2, new TopologyRow.AciObject("BD", bd, tenant, vrf.key(), null, null, null, "yes"),
                new TopologyRow.AciSubnet("BD", bd.key(), "192.0.2.0/24", "192.0.2.1", List.of()));
        put(tables, Request.A3, new TopologyRow.AciObject("EPG", epg, tenant, bd.key(), "unenforced", "no", "no", null),
                new TopologyRow.ContractRelation(epg.key(), "CONSUMES", contract.key()));
        put(tables, Request.A4, new TopologyRow.AciObject("L3OUT", l3out, tenant, vrf.key(), null, null, null, null));
        put(tables, Request.A5, new TopologyRow.AciObject("EXTERNAL_EPG", ext, tenant, l3out.key(), null, "no", null, null),
                new TopologyRow.AciSubnet("EXTERNAL_EPG", ext.key(), "198.51.100.0/24", null, List.of()),
                new TopologyRow.ContractRelation(ext.key(), "PROVIDES", contract.key()));
        put(tables, Request.A8, new TopologyRow.Contract(contract, seal(Namespace.CONTRACT_NAME, "synthetic-name").key(), tenant,
                        "context"),
                new TopologyRow.ContractClause(contract.key(), subject, "FILTER", "BOTH", filter, "permit", "yes", null));
        put(tables, Request.A9, new TopologyRow.FilterEntry(filter, "ip", "tcp", "unspecified", "unspecified", "443", "443"));
        seedSource("apic-1", readAt(AT, Request.A1, Request.A2, Request.A3, Request.A4, Request.A5, Request.A7, Request.A8,
                Request.A9), tables, Map.of(Request.A1, Outcome.OK, Request.A13, Outcome.HTTP_ERROR));
        return Map.of("tenant", tenant, "vrf", vrf, "bd", bd, "epg", epg, "ext", ext, "contract", contract);
    }

    @Test
    void anApicShowsVrfsNetworksContractsAndTheirFilters() {
        var named = seedApic();
        var body = page("apic-1", false);
        assertEquals(List.of("vrfs", "bridge_domains", "external_networks", "static_routes", "endpoint_groups", "contracts",
                "redirects"), keys(body));
        String vrf = named.get("vrf").label();
        String contract = named.get("contract").label();

        assertEquals(vrf, rows(table(body, "vrfs")).get(0).get("name"));
        var domain = rows(table(body, "bridge_domains")).get(0);
        assertEquals(vrf, domain.get("vrf"));
        assertEquals("192.0.2.1 (192.0.2.0/24)", domain.get("networks"));
        var external = rows(table(body, "external_networks")).get(0);
        assertEquals(vrf, external.get("vrf"));
        assertEquals("198.51.100.0/24", external.get("prefixes"));
        assertEquals(contract, external.get("gives"));
        var group = rows(table(body, "endpoint_groups")).get(0);
        assertEquals(contract, group.get("uses"));
        assertNull(group.get("gives"));
        assertTrue(((String) table(body, "endpoint_groups").get("note")).contains("vzAny"));
        var line = rows(table(body, "contracts")).get(0);
        assertEquals(contract, line.get("name"));
        assertEquals("tcp", line.get("protocol"));
        assertEquals("443", line.get("destination_ports"));
        assertEquals("no", line.get("redirected"));

        var routes = table(body, "static_routes");
        assertEquals("READ", routes.get("state"), "read and empty");
        assertEquals(0, routes.get("total"));
        var redirects = table(body, "redirects");
        assertEquals("NOT_READ", redirects.get("state"));
        assertNull(redirects.get("total"));
        assertEquals("Not read: redirect policies (http error).", redirects.get("note"));
        assertEquals(List.of(Map.of("part", "redirect policies", "reason", "http error")),
                ((Map<String, Object>) body.get("last_read")).get("could_not_read"));
        assertEquals(AT.toString(), ((Map<String, Object>) body.get("device")).get("last_successful_read_at"));
    }

    @Test
    void theRedirectTableShowsNoUnspecifiedAddress() {
        Sealed policy = seal(Namespace.REDIRECT_POLICY, "synthetic-policy");
        Map<String, List<Map<String, String>>> tables = new HashMap<>();
        put(tables, Request.A13, new TopologyRow.RedirectPolicy(policy, "sip-dip-protocol", "no", "no", "deny", "L3"),
                new TopologyRow.RedirectDestination(policy.key(), "203.0.113.10"),
                new TopologyRow.RedirectDestination(policy.key(), "0.0.0.0"));
        seedSource("apic-1", readAt(AT, Request.A13), tables, Map.of());

        assertEquals("203.0.113.10", rows(table(page("apic-1", false), "redirects")).get(0).get("destinations"));
    }

    @Test
    void theReplayViewerSeesNoStoredAciAddress() {
        seedApic();
        String all = page("apic-1", true).toString();
        for (String raw : List.of("192.0.2.0", "192.0.2.1 ", "198.51.100.0", "APIC-TANGO-01")) {
            assertFalse(all.contains(raw), raw);
        }
    }

    @Test
    void aNetScalerShowsItsVirtualServersWithTheirRealServers() {
        Sealed server = seal(Namespace.VIRTUAL_SERVER, "synthetic-vs");
        Sealed group = seal(Namespace.SERVICE_GROUP, "synthetic-group");
        var real = seal(Namespace.REAL_SERVER, "synthetic-server").key();
        Map<String, List<Map<String, String>>> tables = new HashMap<>();
        put(tables, Request.N5, new TopologyRow.Address("LB_SNIP", null, "192.0.2.20/24", 0, null),
                new TopologyRow.SnipSetMember(0, "192.0.2.20/24"));
        put(tables, Request.N7, new TopologyRow.Route(null, 0, "0.0.0.0/0", "IP", "192.0.2.1", null));
        put(tables, Request.N9, new TopologyRow.VirtualServer(server, "LB", 0, "198.51.100.20", null, null, 0, 443, "SSL", "IP",
                "yes", "no", "unknown", "no", "no"));
        put(tables, Request.N11a, new TopologyRow.Binding(server.key(), "SERVICE_GROUP", group.key()));
        put(tables, Request.N12a, new TopologyRow.BackendGroup("SERVICE_GROUP", group, 0, "SSL", "no"));
        put(tables, Request.N12b, new TopologyRow.Backend("MEMBER", group.key(), real, "203.0.113.30", 8443, null, null));
        var read = readAt(AT, Request.N5, Request.N7, Request.N9, Request.N11a, Request.N12a, Request.N12b);
        read.put(Request.N7, EARLIER);
        seedSource("ns-1", read, tables, Map.of(Request.N7, Outcome.NO_OBJECTS_RETURNED));

        var body = page("ns-1", false);
        assertEquals(List.of("virtual_servers", "own_addresses", "routes", "translation_pools"), keys(body));
        var servers = table(body, "virtual_servers");
        var row = rows(servers).get(0);
        assertEquals(server.label(), row.get("name"));
        assertEquals("198.51.100.20", row.get("address"));
        assertEquals("443", row.get("port"));
        assertEquals("enabled", row.get("state"));
        var member = ((List<Map<String, Object>>) row.get("children")).get(0);
        assertEquals("203.0.113.30", member.get("address"));
        assertEquals("8443", member.get("port"));
        assertEquals("Not read: service bindings.", row.get("children_note"));
        assertEquals(1, one("ns-1", "virtual_servers", "203.0.113.30", null, null, false).get("matched"),
                "a real server finds its virtual server");

        assertEquals("192.0.2.20/24", rows(table(body, "own_addresses")).get(0).get("address"));
        assertEquals("192.0.2.20/24", rows(table(body, "translation_pools")).get(0).get("address"));
        var routes = table(body, "routes");
        assertEquals(EARLIER.toString(), routes.get("read_at"), "the age of the evidence shown");
        assertTrue(((String) routes.get("note")).contains("not confirmed empty"));
        assertEquals("192.0.2.1", rows(routes).get(0).get("next_hop"));

        String masked = page("ns-1", true).toString();
        for (String raw : List.of("198.51.100.20", "203.0.113.30", "192.0.2.20", "NS-TANGO-02")) {
            assertFalse(masked.contains(raw), raw);
        }
    }

    // ---- F5 and errors -------------------------------------------------------------------------------------------------

    private static final List<String> F5_TABLES = List.of("read_rows", "limits", "virtual_servers", "own_addresses",
            "routes", "route_domains", "translation_pools");

    @Test
    void anF5NeverReadSaysNotReadOnEveryTable() {
        when(sources.read("f5-1")).thenReturn(new TopologySourceRepository.Snapshot(Map.of(), Map.of()));
        var body = page("f5-1", false);
        assertEquals(F5_TABLES, keys(body));
        for (String key : keys(body)) {
            assertEquals("NOT_READ", table(body, key).get("state"), key);
            assertNull(table(body, key).get("total"), key);
            assertTrue(((String) table(body, key).get("note")).contains("TOPOLOGY_SOURCE_NOT_READ"), key);
        }
        assertNull(body.get("last_read"));
        assertNull(body.get("hold"));
    }

    /** S1 to S7 read (S5 not this time: refused), S8 and S9 counted only, S10 with no objects. */
    private Sealed seedF5() {
        Sealed server = seal(Namespace.VIRTUAL_SERVER, "synthetic-f5-vs");
        var pool = seal(Namespace.SERVICE_GROUP, "synthetic-f5-pool").key();
        Map<String, List<Map<String, String>>> tables = new HashMap<>();
        put(tables, Request.S3, new TopologyRow.RouteDomain(0, null, "yes", List.of()));
        put(tables, Request.S4, new TopologyRow.SelfAddress("192.0.2.20/24", 0, "yes", null, null));
        put(tables, Request.S5, new TopologyRow.Route(null, 0, "0.0.0.0/0", "IP", "192.0.2.1", null));
        put(tables, Request.S6, new TopologyRow.DeviceTableRoute(null, "203.0.113.0/24", "DISCARD", null));
        put(tables, Request.S7, new TopologyRow.F5VirtualServer(server, "STANDARD", 0, "198.51.100.20", "255.255.255.255",
                443, "TCP", "198.51.100.0/24", "yes", "unknown", "unknown", "disabled", List.of(), "yes", "UNKNOWN", null,
                "yes", "unknown"), new TopologyRow.Binding(server.key(), "SERVICE_GROUP", pool));
        var read = readAt(AT, Request.S1, Request.S2, Request.S3, Request.S4, Request.S5, Request.S6, Request.S7);
        read.put(Request.S5, EARLIER);
        var classes = new LinkedHashMap<Request, TopologySourceRepository.ClassRead>();
        read.forEach((request, at) -> classes.put(request, new TopologySourceRepository.ClassRead("run-1", at, 1)));
        when(sources.read("f5-1")).thenReturn(new TopologySourceRepository.Snapshot(classes, tables));
        var run = new TopologySourceRepository.Run("run-2", TopologySourceRepository.SourceKind.F5_BIGIP,
                TopologySourceRepository.RunState.PARTIAL, "CLASS_NOT_READ", AT, AT);
        when(sources.latestRun("f5-1")).thenReturn(Optional.of(run));
        when(sources.latestFinishedRun("f5-1")).thenReturn(Optional.of(run));
        var outcomes = new LinkedHashMap<Request, Outcome>();
        read.keySet().forEach(request -> outcomes.put(request, Outcome.OK));
        outcomes.put(Request.S5, Outcome.DEVICE_ERROR);
        outcomes.put(Request.S8, Outcome.PARSER_NOT_VALIDATED);
        outcomes.put(Request.S9, Outcome.PARSER_NOT_VALIDATED);
        outcomes.put(Request.S10, Outcome.NO_OBJECTS_RETURNED);
        when(sources.outcomes("run-2")).thenReturn(outcomes);
        when(sources.requestCounts("run-2")).thenReturn(Map.of(Request.S8, 3, Request.S9, 2));
        when(sources.classCounts("f5-1")).thenReturn(read.entrySet().stream().map(e -> new TopologySourceRepository.ClassCount(
                e.getKey(), e.getKey() == Request.S2 ? 2 : 1, e.getValue())).toList());
        return server;
    }

    @Test
    void anF5ShowsEachRowItsCountsAndEveryMissingPartInItsWords() {
        Sealed server = seedF5();
        var body = page("f5-1", false);
        assertEquals(F5_TABLES, keys(body));

        var parts = rows(table(body, "read_rows"));
        assertEquals(10, parts.size());
        assertEquals("refused", parts.get(4).get("state"));
        assertEquals("earlier data kept, shown with its age", parts.get(4).get("meaning"));
        assertEquals(EARLIER.toString(), parts.get(4).get("read_at"));
        assertEquals("3", parts.get(7).get("objects"));
        assertTrue(((String) parts.get(7).get("meaning")).startsWith("PARSER_NOT_VALIDATED"));
        assertEquals("not read", parts.get(9).get("objects"), "a blank answer is not zero");
        assertTrue(((String) parts.get(9).get("meaning")).startsWith("NO_OBJECTS_RETURNED"));

        var codes = rows(table(body, "limits")).stream().map(r -> r.get("code")).toList();
        assertEquals(List.of("LB_PAIR_SYNC_NOT_READ", "TOPOLOGY_SOURCE_SCOPE_NOT_READ", "LB_CONTEXT_UNPROVEN",
                "LB_SOURCE_TRANSLATION_UNKNOWN", "LB_PROGRAMMABLE_LOGIC", "PARSER_NOT_VALIDATED"), codes);

        var vs = rows(table(body, "virtual_servers")).get(0);
        assertEquals(server.label(), vs.get("name"));
        assertTrue(((String) vs.get("pool")).matches("POOL-[0-9a-f]{12} \\(members UNKNOWN\\)"), String.valueOf(vs));
        assertEquals("UNKNOWN", vs.get("translation"));
        assertEquals("UNKNOWN", vs.get("translate_address"));
        assertEquals("198.51.100.20", vs.get("address"));

        var routes = table(body, "routes");
        assertEquals(List.of("configured", "device table"), rows(routes).stream().map(r -> r.get("grade")).toList());
        assertEquals(EARLIER.toString(), routes.get("read_at"));
        assertEquals("yes", rows(table(body, "own_addresses")).get(0).get("floating"));
        var pools = table(body, "translation_pools");
        assertEquals("NOT_READ", pools.get("state"));
        assertTrue(((String) pools.get("note")).contains("2 object(s)"));
        assertEquals("CLASS_NOT_READ", ((Map<String, Object>) body.get("last_read")).get("failure_code"));
        assertFalse(body.toString().contains(seal(Namespace.SERVICE_GROUP, "synthetic-f5-pool").key().hex()));
    }

    @Test
    void theReplayViewerSeesNoStoredF5Address() {
        Sealed server = seedF5();
        String all = page("f5-1", true).toString();
        for (String raw : List.of("192.0.2.20", "192.0.2.1,", "198.51.100.20", "198.51.100.0", "203.0.113.0", "F5-TANGO-03",
                server.key().hex())) {
            assertFalse(all.contains(raw), raw);
        }
        assertTrue(all.contains(server.label()));
        assertTrue(all.contains("POOL-"));
    }

    @Test
    void aHeldF5AccountIsSaidOnThePageAndInTheListWithHowItIsCleared() {
        when(sources.read("f5-1")).thenReturn(new TopologySourceRepository.Snapshot(Map.of(), Map.of()));
        var record = mock(DeviceRecord.class);
        when(record.credentialReferenceId()).thenReturn("ref-synthetic");
        when(devices.find("f5-1")).thenReturn(Optional.of(record));
        var alerts = mock(CredentialFailureAlertRepository.class);
        // One refused unit opens the alert; that alone is no hold.
        when(alerts.hasOpenAlert("ref-synthetic")).thenReturn(true);
        when(alerts.isHeld("ref-synthetic")).thenReturn(false);
        var list = new GenericDeviceController(devices, DeviceDeclaredNameRepository.NONE,
                mock(GenericDeviceConnectionRepository.class), names, switchReads, mock(JobRecordDao.class), sources)
                .withF5Logins(alerts, F5LoginHistory.NONE);
        var held = new GenericDeviceDetailController(devices, list, switchReads, switchFacts, sources, names, masker)
                .withAlerts(alerts);

        assertNull(held.detail("f5-1", null, null, null, null, request(true)).getBody().body().get("hold"));
        when(alerts.isHeld("ref-synthetic")).thenReturn(true);
        var body = held.detail("f5-1", null, null, null, null, request(true)).getBody().body();
        var hold = (Map<String, Object>) body.get("hold");
        assertEquals("F5_CREDENTIAL_HOLD", hold.get("code"));
        assertTrue(((String) hold.get("how_cleared")).contains("security administrator"));
        var listed = (List<Map<String, Object>>) list.list(request(false)).getBody().body().get("devices");
        assertEquals(java.util.Arrays.asList(null, null, null, true, false),
                listed.stream().map(r -> r.get("login_held")).toList());
    }

    // ---- router --------------------------------------------------------------------------------------------------------

    @Test
    void aRouterNeverReadSaysNotReadForEveryTableAndNeverAnF5One() {
        when(switchFacts.facts("rt-1")).thenReturn(SwitchFactsReader.Facts.NEVER);
        var body = page("rt-1", false);
        assertEquals(List.of("vrfs", "interfaces", "routes", "hsrp"), keys(body));
        assertTrue(((List<Map<String, Object>>) body.get("tables")).stream()
                .allMatch(t -> "NOT_READ".equals(t.get("state")) && t.get("total") == null));
        assertNull(body.get("last_read"));
        assertNull(body.get("hold"));
    }

    /** The default table and the gateway groups read; the other tables' routes not. */
    private void seedRouter() {
        var classes = new LinkedHashMap<String, SwitchFactsReader.ClassRead>();
        for (String row : List.of("N5", "N6", "N7")) classes.put(row, new SwitchFactsReader.ClassRead(AT, 0));
        when(switchFacts.facts("rt-1")).thenReturn(new SwitchFactsReader.Facts(classes, List.of(), List.of(),
                List.of(new SwitchReadRepository.HsrpGroup("GigabitEthernet0/0/0", 1, false, Optional.empty(), null, "master",
                        Optional.of("192.0.2.3"), "vrrp")),
                List.of(new SwitchFactsReader.Interface("CUST-ROMEO-01", "GigabitEthernet0/0/0", "physical", "up",
                        List.of("192.0.2.1/30"))),
                List.of(new SwitchFactsReader.Route("default", "198.51.100.0/24", "192.0.2.2", "IP", "GigabitEthernet0/0/0",
                        "static", 1L, 0L, null, false))));
        var run = new SwitchReadRepository.LastRun(AT, "PARTIAL",
                List.of(outcome("N6", "OK", null, 0), outcome("N8", "NOT_READ", "IO7_TABLE_INCOMPLETE", 0)));
        when(switchReads.summaries(List.of("rt-1"))).thenReturn(Map.of("rt-1",
                new SwitchReadRepository.Summary(Optional.of(run), Optional.of(AT), List.of())));
    }

    @Test
    void aRouterShowsItsStoredReadAndSaysWhichRoutesAreMissing() {
        seedRouter();
        var body = page("rt-1", false);
        var routes = table(body, "routes");
        assertEquals("READ", routes.get("state"));
        assertEquals(1, routes.get("total"));
        assertEquals("The other tables' routes were not read (`show ip route vrf *`: table incomplete).", routes.get("note"));
        var gateway = rows(table(body, "hsrp")).get(0);
        assertEquals("VRRP", gateway.get("protocol"));
        assertEquals("master", gateway.get("state"));
        assertEquals("CUST-ROMEO-01", rows(table(body, "interfaces")).get(0).get("vrf"));
        assertEquals("NOT_READ", table(body, "vrfs").get("state"));
        var lastRead = (Map<String, Object>) body.get("last_read");
        assertEquals(List.of(Map.of("part", "other table routes", "reason", "`show ip route vrf *`: table incomplete")),
                lastRead.get("could_not_read"));
    }

    @Test
    void theReplayViewerSeesNoStoredNameOrAddressOfARouter() {
        seedRouter();
        var body = page("rt-1", true);
        String text = body.toString();
        for (String stored : List.of("RT-TANGO-05", "CUST-ROMEO-01", "GigabitEthernet0/0/0", "192.0.2.1", "192.0.2.2",
                "192.0.2.3", "198.51.100.0")) {
            assertFalse(text.contains(stored), stored);
        }
        assertEquals(1, table(body, "routes").get("total"));
    }

    @Test
    void aDeviceOutsideTheListAndAnUnknownTableAreRefused() {
        var missing = controller.detail("fw-1", null, null, null, null, request(false));
        assertEquals(404, missing.getStatusCode().value());
        assertEquals("NOT_A_GENERIC_DEVICE", missing.getBody().body().get("error"));
        when(sources.read("f5-1")).thenReturn(new TopologySourceRepository.Snapshot(Map.of(), Map.of()));
        var unknown = controller.detail("f5-1", "contracts", null, null, null, request(false));
        assertEquals(400, unknown.getStatusCode().value());
        assertEquals("UNKNOWN_TABLE", unknown.getBody().body().get("error"));
    }
}
