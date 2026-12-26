package com.securityexpert.nexus.ui2.service.device;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;

import com.securityexpert.nexus.ui2.persistence.device.DeviceDeclaredNameRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceSummaryRecord;
import com.securityexpert.nexus.ui2.persistence.device.switchread.SwitchFactsReader;
import com.securityexpert.nexus.ui2.persistence.device.switchread.SwitchReadRepository;
import com.securityexpert.nexus.ui2.persistence.diagnostic.GenericDeviceConnectionRepository;
import com.securityexpert.nexus.ui2.persistence.jobrecords.JobRecordDao;
import com.securityexpert.nexus.ui2.persistence.topology.TopologyNameSealer;
import com.securityexpert.nexus.ui2.persistence.topology.TopologyNameSealer.Namespace;
import com.securityexpert.nexus.ui2.persistence.topology.TopologyNameSealer.Sealed;
import com.securityexpert.nexus.ui2.persistence.topology.TopologyRow;
import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository;
import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.Request;
import com.securityexpert.nexus.ui2.platform.DeviceEnrollmentState;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;

/**
 * Who may talk to whom on an ACI fabric, from a synthetic stored read: one row per consumer, provider and contract, the
 * groups without a contract, the address search and the replay viewer's masked addresses.
 */
@SuppressWarnings("unchecked")
class AciContractsTest {

    private static final Instant AT = Instant.parse("2026-12-24T07:00:00Z");
    private static final TopologyNameSealer SEALER = new TopologyNameSealer("k".repeat(32).getBytes(StandardCharsets.UTF_8));

    private final DeviceRepository devices = mock(DeviceRepository.class);
    private final SwitchReadRepository switchReads = mock(SwitchReadRepository.class);
    private final TopologySourceRepository sources = mock(TopologySourceRepository.class);
    private final TopologyNamePseudonymizer names = new TopologyNamePseudonymizer(new byte[32]);
    private final SubnetPreservingIpMasker masker = new SubnetPreservingIpMasker(new byte[32]);
    private final GenericDeviceDetailController controller = new GenericDeviceDetailController(devices,
            new GenericDeviceController(devices, DeviceDeclaredNameRepository.NONE,
                    mock(GenericDeviceConnectionRepository.class), names, switchReads, mock(JobRecordDao.class), sources),
            switchReads, mock(SwitchFactsReader.class), sources, names, masker);

    private final Sealed tenant = seal(Namespace.TENANT, "synthetic-tenant");
    private final Sealed vrf = seal(Namespace.VRF, "synthetic-vrf");
    private final Sealed web = seal(Namespace.EPG, "synthetic-web");
    private final Sealed app = seal(Namespace.EPG, "synthetic-app");
    private final Sealed db = seal(Namespace.EPG, "synthetic-db");
    private final Sealed idle = seal(Namespace.EPG, "synthetic-idle");
    private final Sealed outside = seal(Namespace.EXTERNAL_EPG, "synthetic-outside");
    private final Sealed shared = seal(Namespace.CONTRACT, "synthetic-shared");
    private final Sealed unused = seal(Namespace.CONTRACT, "synthetic-unused");
    private final Sealed wide = seal(Namespace.CONTRACT, "synthetic-global");
    private final Sealed inspected = seal(Namespace.CONTRACT, "synthetic-inspected");

    private static Sealed seal(Namespace namespace, String identity) {
        return SEALER.seal(namespace, identity);
    }

    private static void put(Map<String, List<Map<String, String>>> tables, Request request, TopologyRow... rows) {
        for (TopologyRow row : rows) {
            Map<String, String> columns = new HashMap<>();
            row.columns().forEach((column, value) -> columns.put(column,
                    value instanceof String[] words ? Arrays.toString(words) : value == null ? null : String.valueOf(value)));
            columns.put("request_id", request.name());
            tables.computeIfAbsent(row.table(), k -> new ArrayList<>()).add(columns);
        }
    }

    /**
     * web and app consume "shared", db provides it. "unused" has a provider only. "global" is provided by db and consumed by
     * web. "inspected" goes through a redirect graph. idle has no relation and shares the network of web. An external group
     * consumes "global"; only one of its two prefixes classifies traffic.
     */
    @BeforeEach
    void seed() {
        when(devices.listGeneric()).thenReturn(List.of(new DeviceSummaryRecord("apic-1", "gateway", "cisco_apic",
                DeviceEnrollmentState.ENROLLED, Optional.of("APIC-TANGO-01"), Optional.empty(), Optional.empty(),
                Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty(),
                Optional.empty(), Optional.empty())));

        var frontBd = seal(Namespace.BRIDGE_DOMAIN, "synthetic-front");
        var appBd = seal(Namespace.BRIDGE_DOMAIN, "synthetic-app-bd");
        var dbBd = seal(Namespace.BRIDGE_DOMAIN, "synthetic-db-bd");
        var subject = seal(Namespace.SUBJECT, "synthetic-subject").key();
        var https = seal(Namespace.FILTER, "synthetic-https").key();
        var graph = seal(Namespace.GRAPH, "synthetic-graph");
        var graphName = seal(Namespace.GRAPH_NAME, "synthetic-graph-name").key();
        var inspectedName = seal(Namespace.CONTRACT_NAME, "synthetic-inspected-name").key();
        var policy = seal(Namespace.REDIRECT_POLICY, "synthetic-policy");

        Map<String, List<Map<String, String>>> tables = new HashMap<>();
        put(tables, Request.A1, new TopologyRow.AciObject("VRF", vrf, tenant, null, "enforced", null, null, null));
        put(tables, Request.A2,
                new TopologyRow.AciObject("BD", frontBd, tenant, vrf.key(), null, null, null, "yes"),
                new TopologyRow.AciSubnet("BD", frontBd.key(), "192.0.2.0/26", "192.0.2.1", List.of()),
                new TopologyRow.AciObject("BD", appBd, tenant, vrf.key(), null, null, null, "yes"),
                new TopologyRow.AciSubnet("BD", appBd.key(), "192.0.2.64/26", "192.0.2.65", List.of()),
                new TopologyRow.AciObject("BD", dbBd, tenant, vrf.key(), null, null, null, "yes"),
                new TopologyRow.AciSubnet("BD", dbBd.key(), "198.51.100.0/24", "198.51.100.1", List.of()));
        put(tables, Request.A3,
                epg(web, frontBd), epg(idle, frontBd), epg(app, appBd), epg(db, dbBd),
                relation(web, "CONSUMES", shared), relation(app, "CONSUMES", shared), relation(db, "PROVIDES", shared),
                relation(db, "PROVIDES", unused), relation(web, "CONSUMES", wide), relation(db, "PROVIDES", wide),
                relation(app, "CONSUMES", inspected), relation(db, "PROVIDES", inspected));
        var l3out = seal(Namespace.L3OUT, "synthetic-l3out");
        put(tables, Request.A4, new TopologyRow.AciObject("L3OUT", l3out, tenant, vrf.key(), null, null, null, null));
        put(tables, Request.A5,
                new TopologyRow.AciObject("EXTERNAL_EPG", outside, tenant, l3out.key(), null, "no", null, null),
                new TopologyRow.AciSubnet("EXTERNAL_EPG", outside.key(), "203.0.113.0/24", null, List.of("import-security")),
                new TopologyRow.AciSubnet("EXTERNAL_EPG", outside.key(), "198.18.0.0/24", null, List.of("export-rtctrl")),
                relation(outside, "CONSUMES", wide));
        put(tables, Request.A8,
                contract(shared, "context"), contract(unused, "context"), contract(wide, "global"),
                new TopologyRow.Contract(inspected, inspectedName, tenant, "context"),
                new TopologyRow.ContractClause(shared.key(), subject, "FILTER", "BOTH", https, "permit", "yes", null),
                new TopologyRow.ContractClause(inspected.key(), subject, "FILTER", "BOTH", https, "permit", "yes", null),
                new TopologyRow.ContractClause(inspected.key(), subject, "GRAPH", "BOTH", null, null, "yes", graph.key()));
        put(tables, Request.A9, new TopologyRow.FilterEntry(https, "ip", "6", "unspecified", "unspecified", "443", "443"));
        put(tables, Request.A11, new TopologyRow.GraphNode(graph, graphName,
                seal(Namespace.GRAPH_NODE, "synthetic-node").key(), null, null, "GoTo", "Redirect", null));
        put(tables, Request.A12, new TopologyRow.DeviceSelection(seal(Namespace.DEVICE_SELECTION, "synthetic-selection").key(),
                inspectedName, graphName, null, "consumer", policy.key(), null, null, null),
                new TopologyRow.DeviceSelection(seal(Namespace.DEVICE_SELECTION, "synthetic-selection").key(),
                        inspectedName, graphName, null, "provider", policy.key(), null, null, null));
        put(tables, Request.A13, new TopologyRow.RedirectDestination(policy.key(), "203.0.113.10"),
                new TopologyRow.RedirectDestination(policy.key(), "0.0.0.0"));

        var classes = new LinkedHashMap<Request, TopologySourceRepository.ClassRead>();
        for (Request request : List.of(Request.A1, Request.A2, Request.A3, Request.A4, Request.A5, Request.A8, Request.A9,
                Request.A10, Request.A11, Request.A12, Request.A13, Request.A14)) {
            classes.put(request, new TopologySourceRepository.ClassRead("run-1", AT, 1));
        }
        when(sources.read("apic-1")).thenReturn(new TopologySourceRepository.Snapshot(classes, tables));
        when(sources.latestRun("apic-1")).thenReturn(Optional.empty());
    }

    private TopologyRow epg(Sealed epg, Sealed bd) {
        return new TopologyRow.AciObject("EPG", epg, tenant, bd.key(), "unenforced", "no", "no", null);
    }

    private static TopologyRow relation(Sealed group, String relation, Sealed contract) {
        return new TopologyRow.ContractRelation(group.key(), relation, contract.key());
    }

    private TopologyRow contract(Sealed contract, String scope) {
        return new TopologyRow.Contract(contract, seal(Namespace.CONTRACT_NAME, contract.label()).key(), tenant, scope);
    }

    private Map<String, Object> get(boolean noContract, String address, boolean replayViewer) {
        var request = new MockHttpServletRequest();
        request.setAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE, "synthetic-actor");
        if (replayViewer) request.setAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE, Boolean.TRUE);
        var response = controller.contracts("apic-1", noContract, address, null, null, request);
        assertEquals(200, response.getStatusCode().value());
        assertEquals(replayViewer, response.getBody().masked());
        return response.getBody().body();
    }

    private static List<Map<String, Object>> rows(Map<String, Object> body) {
        return (List<Map<String, Object>>) ((Map<String, Object>) body.get("table")).get("rows");
    }

    private static List<Map<String, Object>> of(Map<String, Object> body, Sealed contract) {
        return rows(body).stream().filter(r -> contract.label().equals(r.get("contract"))).toList();
    }

    @Test
    void aContractWithTwoConsumersHasARowForEach() {
        var found = of(get(false, null, false), shared);
        assertEquals(2, found.size());
        assertEquals(java.util.Set.of(web.label(), app.label()),
                found.stream().map(r -> r.get("consumer")).collect(java.util.stream.Collectors.toSet()));
        assertTrue(found.stream().allMatch(r -> db.label().equals(r.get("provider"))));
        assertEquals("tcp 443", found.get(0).get("ports"));
        assertEquals("VRF", found.get(0).get("scope"));
        assertEquals("no service graph", found.get(0).get("firewall"));
        assertTrue(((String) found.get(0).get("networks")).contains("provider: 198.51.100.0/24"));
    }

    @Test
    void aContractWithoutAConsumerSaysSo() {
        var found = of(get(false, null, false), unused);
        assertEquals(1, found.size());
        assertEquals("no consumer read", found.get(0).get("consumer"));
        assertEquals(db.label(), found.get(0).get("provider"));
        assertEquals("no filter read", found.get(0).get("ports"));
    }

    @Test
    void aGlobalContractIsNamedGlobal() {
        var found = of(get(false, null, false), wide);
        assertEquals(2, found.size(), "the EPG and the external group consume it");
        assertTrue(found.stream().allMatch(r -> "global".equals(r.get("scope"))));
    }

    @Test
    void aGraphContractNamesTheRedirectAddressAndWhetherItWasApplied() {
        assertEquals("yes, redirected to 203.0.113.10 (not reported as applied)",
                of(get(false, null, false), inspected).get(0).get("firewall"));
    }

    @Test
    void aGroupWithoutARelationIsListedAsNoContractRead() {
        var body = get(true, null, false);
        assertEquals(1, rows(body).size());
        var row = rows(body).get(0);
        assertEquals(idle.label(), row.get("group"));
        assertEquals("no contract read", row.get("relation"));
        assertEquals("none read", row.get("vrf_wide"));
        assertFalse(body.toString().contains("blocked"));
    }

    @Test
    void anAddressInANetworkOfTwoGroupsFindsBoth() {
        var body = get(false, "192.0.2.10", false);
        assertEquals(java.util.stream.Stream.of(web.label(), idle.label()).sorted().toList(), body.get("found_groups"));
        assertNull(body.get("address_note"));
        var table = (Map<String, Object>) body.get("table");
        assertEquals(6, table.get("total"));
        assertEquals(2, table.get("matched"), "web consumes shared and global");
        assertTrue(rows(body).stream().allMatch(r -> web.label().equals(r.get("consumer"))));

        assertEquals(1, rows(get(true, "192.0.2.10", false)).size());
        assertEquals(List.of(outside.label()), get(false, "203.0.113.99", false).get("found_groups"));
        var exportOnly = get(false, "198.18.0.5", false);
        assertEquals(List.of(), rows(exportOnly), "an export-only prefix holds nobody");
        assertEquals("No read group's network holds this address.", exportOnly.get("address_note"));
        assertEquals("Not an IPv4 address: the search is not applied.", get(false, "synthetic", false).get("address_note"));
    }

    @Test
    void theReplayViewerSeesAndSearchesOnlyMaskedAddresses() {
        var body = get(false, null, true);
        String all = body.toString();
        for (String raw : List.of("192.0.2.0/26", "192.0.2.64", "198.51.100.0", "203.0.113.10", "APIC-TANGO-01")) {
            assertFalse(all.contains(raw), raw);
        }
        assertEquals(List.of(), rows(get(false, "192.0.2.10", true)), "a stored address finds nothing");

        String shown = masker.mask("198.51.100.0/24");
        String inside = shown.substring(0, shown.indexOf('/'));
        assertEquals(List.of(db.label()), get(false, inside, true).get("found_groups"));
    }
}
