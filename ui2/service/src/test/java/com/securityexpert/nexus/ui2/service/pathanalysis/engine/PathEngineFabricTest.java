package com.securityexpert.nexus.ui2.service.pathanalysis.engine;

import static com.securityexpert.nexus.ui2.service.pathanalysis.engine.PathFixtures.*;
import static com.securityexpert.nexus.ui2.service.pathanalysis.engine.PathReasons.*;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.EnumMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.stream.Collectors;

import jakarta.servlet.http.HttpServletRequest;

import org.junit.jupiter.api.Test;
import org.springframework.http.server.ServletServerHttpRequest;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.device.DeviceDeclaredNameRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceSummaryRecord;
import com.securityexpert.nexus.ui2.persistence.topology.TopologyNameSealer;
import com.securityexpert.nexus.ui2.persistence.topology.TopologyNameSealer.Namespace;
import com.securityexpert.nexus.ui2.persistence.topology.TopologyNameSealer.Sealed;
import com.securityexpert.nexus.ui2.persistence.topology.TopologyRow;
import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository;
import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.ClassRead;
import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.Request;
import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.Snapshot;
import com.securityexpert.nexus.ui2.platform.DeviceEnrollmentState;
import com.securityexpert.nexus.ui2.service.pathanalysis.query.PathResultView;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.FabricModel;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.FabricTopologySource;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.StoredFabricTopologySource;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyBuilder;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyConfiguration;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyFixtures;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyGraph;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyInput;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyView;
import com.securityexpert.nexus.ui2.service.privacy.PrivacyMaskingResponseBodyAdvice;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;

/**
 * ACI fabric VRFs as routing nodes (ACI-nodes amendment 2026-12-24). Synthetic estate, documentation addresses only:
 * FW-TANGO-04 (clients 198.51.100.0/24) -- 192.0.2.0/29 -- fabric -- 192.0.2.8/29 -- FW-BRAVO-02 (servers
 * 203.0.113.0/24). Behind the fabric: bridge domains 192.0.2.64/27 ("web") and 192.0.2.96/27 ("app"). The stored read
 * is built from the V439 row records and fed through the production source.
 */
class PathEngineFabricTest {

    private static final PathQuery TO_SERVER = PathQuery.of("198.51.100.20", "203.0.113.10", "tcp", 443);
    private static final PathQuery WEB_TO_APP = PathQuery.of("192.0.2.70", "192.0.2.100", "tcp", 443);
    private static final Instant READ_AT = Instant.parse("2026-11-04T06:30:00Z");
    private static final String APIC_NAME = "LABFABRIC-RAW-01";

    // ---- routing through the fabric -------------------------------------------------------------------------------

    @Test
    void firewallFabricFirewallInLine() {
        TopologyGraph g = graph(firewalls(), inLine());
        PathResult r = run(g, TO_SERVER);
        assertEquals(List.of("dev-t04", "dev-apic", "dev-b02"), devices(g, r.branches().get(0)));
        PathResult.Hop hop = r.branches().get(0).hops().get(1);
        assertEquals("FABRIC_VRF", hop.nodeKind());
        assertEquals(ROUTING_ONLY, hop.ownVerdict());
        assertEquals(List.of(FABRIC_CONFIG_DERIVED_ROUTING, FABRIC_CONTRACTS_NOT_EVALUATED, FABRIC_ESG_MULTISITE_NOT_READ),
                hop.caveats());
        assertTrue(hop.security().isEmpty() && hop.nat().isEmpty(), "the fabric neither allows nor denies");
        assertEquals("DELIVERED", r.branches().get(0).termination());
        assertEquals(ALLOWED, r.verdict());
        assertFalse(r.plain());
        assertEquals(PathReasons.SYMMETRIC, r.branches().get(0).returnPath().status());
    }

    @Test
    void anEndpointNetworkBehindABridgeDomainIsDeliveredByTheFabric() {
        TopologyGraph g = graph(firewalls(), inLine());
        PathResult r = run(g, PathQuery.of("198.51.100.20", "192.0.2.70", "tcp", 443));
        assertEquals(List.of("dev-t04", "dev-apic"), devices(g, r.branches().get(0)));
        assertEquals("DELIVERED", r.branches().get(0).termination());
        assertEquals(ALLOWED, r.verdict());
        PathResult back = run(g, PathQuery.of("192.0.2.70", "198.51.100.20", "tcp", 443));
        assertEquals(List.of("dev-apic", "dev-t04"), devices(g, back.branches().get(0)));
    }

    @Test
    void aDestinationOnlyALearnedRouteCouldExplainIsUnknownNeverTheDefaultRoute() {
        Fabric fabric = inLine().l3Out("red", "out2")
                .staticRoute("out", "0.0.0.0/0", "192.0.2.10")
                .external("out2", "192.0.2.128/26", "import-security");
        List<String> firewalls = firewalls("192.0.2.128/26");
        TopologyGraph g = graph(firewalls, fabric);
        PathResult r = run(g, PathQuery.of("198.51.100.20", "192.0.2.130", "tcp", 443));
        assertEquals(List.of("dev-t04", "dev-apic"), devices(g, r.branches().get(0)));
        assertEquals(FABRIC_DYNAMIC_ROUTE_NOT_READ, r.branches().get(0).termination());
        assertEquals(UNKNOWN, r.verdict());
        // A static route that covers an external network forwards it: the network is then not "learned only".
        PathResult covered = run(g, TO_SERVER);
        assertEquals("DELIVERED", covered.branches().get(0).termination());
    }

    @Test
    void routesNeverReadEndTheWalkOutsideConnectedNetworks() {
        TopologyGraph g = graph(firewalls(), inLine().without(Request.A7));
        PathResult r = run(g, TO_SERVER);
        assertEquals(FABRIC_ROUTES_NOT_READ, r.branches().get(0).termination());
        assertTrue(r.branches().get(0).hops().get(1).caveats().contains(FABRIC_EVIDENCE_INCOMPLETE));
    }

    @Test
    void anOldReadMarksTheHop() {
        TopologyGraph g = graph(firewalls(), inLine().readAt(COMPUTED_AT.minus(Duration.ofHours(25))));
        assertTrue(run(g, TO_SERVER).branches().get(0).hops().get(1).caveats().contains(FABRIC_EVIDENCE_STALE));
    }

    @Test
    void theSameNetworkInTwoVrfsIsNeverJoined() {
        Fabric fabric = inLine().vrf("blue", "enforced").bridgeDomain("blue", "blue-web", "192.0.2.64/27", "192.0.2.65");
        TopologyGraph g = graph(firewalls(), fabric);
        List<TopologyGraph.Node> nodes = g.nodes().stream()
                .filter(n -> n.kind() == TopologyGraph.NodeKind.FABRIC_VRF).toList();
        assertEquals(2, nodes.size());
        for (String segment : g.attachments().stream().map(TopologyGraph.Attachment::segmentId).distinct().toList()) {
            assertTrue(g.attachments().stream().filter(a -> a.segmentId().equals(segment))
                    .filter(a -> nodes.stream().anyMatch(n -> n.nodeId().equals(a.nodeId())))
                    .map(TopologyGraph.Attachment::nodeId).distinct().count() <= 1, "one VRF per segment");
        }
        PathResult r = run(g, PathQuery.of("198.51.100.20", "192.0.2.70", "tcp", 443));
        assertEquals(1, r.branches().size());
        assertEquals("DELIVERED", r.branches().get(0).termination());
        PathResult fromInside = run(g, PathQuery.of("192.0.2.70", "198.51.100.20", "tcp", 443));
        assertEquals(AMBIGUOUS_INGRESS, fromInside.ingress().status());
        assertEquals(UNKNOWN, fromInside.verdict());
    }

    // ---- redirect to a service device ------------------------------------------------------------------------------

    @Test
    void oneMatchingFirewallIsTheNextHopAndTheReplyTakesItToo() {
        TopologyGraph g = graph(serviceFirewalls(), redirecting("192.0.2.10"));
        PathResult r = run(g, WEB_TO_APP);
        PathResult.Branch branch = r.branches().get(0);
        assertEquals(List.of("dev-apic", "dev-b02", "dev-apic"), devices(g, branch), branch.termination());
        PathResult.Hop redirect = branch.hops().get(0);
        assertTrue(redirect.caveats().contains(FABRIC_REDIRECT_FROM_APIC_INTENT), redirect.caveats().toString());
        assertEquals(ROUTING_ONLY, redirect.ownVerdict());
        assertTrue(redirect.route().isEmpty());
        assertFalse(branch.hops().get(2).caveats().contains(FABRIC_REDIRECT_FROM_APIC_INTENT));
        assertEquals("DELIVERED", branch.termination());
        assertEquals(ALLOWED, r.verdict());
        assertEquals(PathReasons.SYMMETRIC, branch.returnPath().status());
        assertEquals(3, branch.returnPath().branches().get(0).hops().size());
    }

    @Test
    void trafficTheContractFilterDoesNotTakeIsRouted() {
        TopologyGraph g = graph(serviceFirewalls(), redirecting("192.0.2.10"));
        PathResult r = run(g, PathQuery.of("192.0.2.70", "192.0.2.100", "tcp", 8443));
        assertEquals(List.of("dev-apic"), devices(g, r.branches().get(0)));
        assertEquals(NO_FIREWALL_ON_PATH, r.reason());
    }

    @Test
    void aRedirectAddressNoFirewallHoldsEndsTheWalk() {
        TopologyGraph g = graph(serviceFirewalls(), redirecting("192.0.2.12"));
        PathResult r = run(g, WEB_TO_APP);
        assertEquals(List.of("dev-apic"), devices(g, r.branches().get(0)));
        assertEquals(FABRIC_REDIRECT_BINDING_MISSING, r.branches().get(0).termination());
        assertEquals(UNKNOWN, r.verdict());
    }

    @Test
    void aRedirectAddressTwoFirewallsHoldEndsTheWalk() {
        List<String> two = new ArrayList<>(serviceFirewalls());
        two.add(serviceFirewall("dev-j06", "FW-JULIET-06"));
        TopologyGraph g = graph(two, redirecting("192.0.2.10"));
        PathResult r = run(g, WEB_TO_APP);
        assertEquals(FABRIC_REDIRECT_BINDING_AMBIGUOUS, r.branches().get(0).termination());
        assertEquals(UNKNOWN, r.verdict());
    }

    @Test
    void whatIsNotModelledEndsTheWalkWithItsOwnReason() {
        assertEquals(FABRIC_REDIRECT_DIRECTION_UNPROVEN, ending(redirecting("192.0.2.10"),
                PathQuery.of("192.0.2.100", "192.0.2.70", "tcp", 443)));
        assertEquals(FABRIC_REDIRECT_NOT_EVALUABLE, ending(redirecting("192.0.2.10").without(Request.A8), WEB_TO_APP));
        assertEquals(FABRIC_REDIRECT_NOT_EVALUABLE, ending(redirecting("192.0.2.10").without(Request.A13), WEB_TO_APP));
    }

    @Test
    void anUnenforcedVrfRedirectsNothing() {
        TopologyGraph g = graph(serviceFirewalls(), redirecting("192.0.2.10", "unenforced"));
        PathResult r = run(g, WEB_TO_APP);
        assertEquals(List.of("dev-apic"), devices(g, r.branches().get(0)));
        assertTrue(r.branches().get(0).hops().get(0).caveats().contains(FABRIC_VRF_UNENFORCED));
    }

    // ---- the setting, and the masked view -----------------------------------------------------------------------------

    @Test
    void offReadsNoApicAndAFabricThatRoutesNothingChangesNothing() {
        assertSame(FabricTopologySource.NONE, new TopologyConfiguration().fabricTopologySource(false,
                mock(DeviceRepository.class), mock(DeviceDeclaredNameRepository.class), mock(TransactionBoundary.class)));
        assertTrue(FabricTopologySource.NONE.load().isEmpty() && FabricTopologySource.NONE.stamps().isEmpty());
        TopologyGraph without = graph(firewalls());
        TopologyGraph with = graph(firewalls(), new Fabric().vrf("red", "enforced"));
        assertEquals(TopologyView.topology(Optional.of(without), Optional.empty()),
                TopologyView.topology(Optional.of(with), Optional.empty()));
        assertEquals(PathResultView.body(run(without, TO_SERVER)), PathResultView.body(run(with, TO_SERVER)));
        String body = PathResultView.body(run(without, TO_SERVER)).toString();
        assertFalse(body.contains("evidence_collected_at"));
        assertFalse(body.contains("hostname"));
    }

    @Test
    void aiviewSeesTheFabricUnderTheDeviceListPseudonym() throws Exception {
        byte[] key = String.join("-", "synthetic", "fabric", "mask", "key", "0001").getBytes(StandardCharsets.UTF_8);
        TopologyNamePseudonymizer names = new TopologyNamePseudonymizer(key);
        PrivacyMaskingResponseBodyAdvice advice = new PrivacyMaskingResponseBodyAdvice(new SubnetPreservingIpMasker(key), names);
        HttpServletRequest http = mock(HttpServletRequest.class);
        when(http.getAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE)).thenReturn(true);
        ServletServerHttpRequest aiview = mock(ServletServerHttpRequest.class);
        when(aiview.getServletRequest()).thenReturn(http);

        TopologyGraph g = graph(firewalls(), inLine());
        ObjectMapper json = new ObjectMapper();
        String path = json.writeValueAsString(advice.beforeBodyWrite(PathResultView.body(run(g, TO_SERVER)), null, null, null,
                aiview, null));
        String topology = json.writeValueAsString(advice.beforeBodyWrite(
                TopologyView.topology(Optional.of(g), Optional.empty()), null, null, null, aiview, null));
        String shown = names.maskDeviceName(APIC_NAME, null, "dev-apic");
        for (String body : List.of(path, topology)) {
            assertFalse(body.contains(APIC_NAME), body);
            assertTrue(body.contains(shown), body);
        }
    }

    // ---- estate ----------------------------------------------------------------------------------------------------

    private static String ending(Fabric fabric, PathQuery query) {
        return run(graph(serviceFirewalls(), fabric), query).branches().get(0).termination();
    }

    private static PathResult run(TopologyGraph g, PathQuery query) {
        Policies policies = new Policies();
        for (String device : List.of("dev-t04", "dev-b02", "dev-j06")) {
            policies.bind(device, checkPoint(List.of(cpAccess("r1", 1, "any", "any", "any", "Accept")), List.of(), device),
                    cpDevice(device));
        }
        return PathEngine.analyze(g, policies, query, COMPUTED_AT);
    }

    private static List<String> devices(TopologyGraph g, PathResult.Branch branch) {
        return branch.hops().stream().map(h -> g.node(h.nodeId()).orElseThrow().members().get(0).deviceId()).toList();
    }

    /** FW-TANGO-04 toward the fabric for the servers and the bridge domains, and FW-BRAVO-02 behind the fabric. */
    private static List<String> firewalls(String... extraBehindFabric) {
        List<String> behind = new ArrayList<>(List.of("203.0.113.0/24", "192.0.2.64/27"));
        behind.addAll(Arrays.asList(extraBehindFabric));
        String routes = behind.stream().map(d -> """
                {"destination": "%s", "next_hop": "192.0.2.3", "interface": "eth2", "protocol": "static", "kind": "IP", "active": true}"""
                .formatted(d)).collect(Collectors.joining(","));
        return List.of(
                """
                {"device_id": "dev-t04", "vendor": "check_point", "hostname": "FW-TANGO-04",
                 "run": {"run_id": "run-t04", "collected_at": "2026-11-04T06:00:00Z", "contexts": [{"context": "physical",
                   "interfaces": [
                     {"name": "eth1", "addresses": [{"address": "198.51.100.1/24", "role": "member"}]},
                     {"name": "eth2", "addresses": [{"address": "192.0.2.1/29", "role": "member"}]}],
                   "routes": [
                     {"destination": "198.51.100.0/24", "interface": "eth1", "protocol": "kernel", "kind": "CONNECTED", "active": true},
                     {"destination": "192.0.2.0/29", "interface": "eth2", "protocol": "kernel", "kind": "CONNECTED", "active": true},
                     %s]}]}}
                """.formatted(routes),
                """
                {"device_id": "dev-b02", "vendor": "check_point", "hostname": "FW-BRAVO-02",
                 "run": {"run_id": "run-b02", "collected_at": "2026-11-04T06:00:00Z", "contexts": [{"context": "physical",
                   "interfaces": [
                     {"name": "eth1", "addresses": [{"address": "192.0.2.10/29", "role": "member"}]},
                     {"name": "eth2", "addresses": [{"address": "203.0.113.1/24", "role": "member"}]}],
                   "routes": [
                     {"destination": "192.0.2.8/29", "interface": "eth1", "protocol": "kernel", "kind": "CONNECTED", "active": true},
                     {"destination": "203.0.113.0/24", "interface": "eth2", "protocol": "kernel", "kind": "CONNECTED", "active": true},
                     {"destination": "198.51.100.0/24", "next_hop": "192.0.2.9", "interface": "eth1", "protocol": "static", "kind": "IP", "active": true}]}]}}
                """);
    }

    /** A one-arm service firewall on the fabric's service bridge domain, returning everything to the fabric. */
    private static String serviceFirewall(String id, String name) {
        return """
                {"device_id": "%s", "vendor": "check_point", "hostname": "%s",
                 "run": {"run_id": "run-%s", "collected_at": "2026-11-04T06:00:00Z", "contexts": [{"context": "physical",
                   "interfaces": [{"name": "eth1", "addresses": [{"address": "192.0.2.10/29", "role": "member"}]}],
                   "routes": [
                     {"destination": "192.0.2.8/29", "interface": "eth1", "protocol": "kernel", "kind": "CONNECTED", "active": true},
                     {"destination": "0.0.0.0/0", "next_hop": "192.0.2.9", "interface": "eth1", "protocol": "static", "kind": "IP", "active": true}]}]}}
                """.formatted(id, name, id);
    }

    private static List<String> serviceFirewalls() {
        return List.of(serviceFirewall("dev-b02", "FW-BRAVO-02"));
    }

    /** VRF red: an L3Out toward FW-TANGO-04, one toward FW-BRAVO-02 with the servers behind it, and the web domain. */
    private static Fabric inLine() {
        return new Fabric().vrf("red", "enforced")
                .l3Out("red", "in").l3OutAddress("in", "192.0.2.3/29")
                .l3Out("red", "out").l3OutAddress("out", "192.0.2.9/29")
                .staticRoute("out", "203.0.113.0/24", "192.0.2.10")
                .staticRoute("in", "198.51.100.0/24", "192.0.2.1")
                .bridgeDomain("red", "web", "192.0.2.64/27", "192.0.2.65");
    }

    private static Fabric redirecting(String destination) {
        return redirecting(destination, "enforced");
    }

    /** Web consumes, app provides one contract on tcp/443 with a one-node redirect graph to {@code destination}. */
    private static Fabric redirecting(String destination, String enforcement) {
        return new Fabric().vrf("red", enforcement)
                .bridgeDomain("red", "web", "192.0.2.64/27", "192.0.2.65")
                .bridgeDomain("red", "app", "192.0.2.96/27", "192.0.2.97")
                .bridgeDomain("red", "svc", "192.0.2.8/29", "192.0.2.9")
                .epg("web").epg("app")
                .redirectContract("web", "app", 443, destination);
    }

    private static TopologyGraph graph(List<String> firewalls, Fabric... fabrics) {
        try {
            var estate = new ObjectMapper().readTree("{\"devices\": [" + String.join(",", firewalls) + "]}");
            List<FabricModel.Facts> facts = new ArrayList<>();
            for (Fabric fabric : fabrics) {
                facts.addAll(fabric.source().load());
            }
            return TopologyBuilder.build(new TopologyInput("tps-fabric", BUILT_AT, TopologyFixtures.devices(estate), List.of(),
                    SALT, List.of(), Map.of(), List.of(), facts));
        } catch (java.io.IOException e) {
            throw new java.io.UncheckedIOException(e);
        }
    }

    /** One APIC's stored read, as the V439 rows the parsers write. */
    private static final class Fabric {
        private final TopologyNameSealer sealer = new TopologyNameSealer(
                String.join("-", "synthetic", "fabric", "seal", "key", "0001").getBytes(StandardCharsets.UTF_8));
        private final Map<Request, List<TopologyRow>> rows = new EnumMap<>(Request.class);
        private Instant readAt = READ_AT;

        private Fabric() {
            for (Request request : Request.values()) {
                if (request.data() && request.kind() == TopologySourceRepository.SourceKind.ACI_APIC) {
                    rows.put(request, new ArrayList<>());
                }
            }
        }

        private Sealed seal(Namespace namespace, String name) {
            return sealer.seal(namespace, name);
        }

        private Fabric add(Request request, TopologyRow row) {
            rows.get(request).add(row);
            return this;
        }

        Fabric without(Request request) {
            rows.remove(request);
            return this;
        }

        Fabric readAt(Instant at) {
            readAt = at;
            return this;
        }

        private Fabric object(Request request, String kind, Namespace namespace, String name,
                TopologyNameSealer.Key parent, String enforcement, String routing) {
            return add(request, new TopologyRow.AciObject(kind, seal(namespace, name), seal(Namespace.TENANT, "tenant"),
                    parent, enforcement, "no", "no", routing));
        }

        Fabric vrf(String name, String enforcement) {
            return object(Request.A1, "VRF", Namespace.VRF, name, null, enforcement, null);
        }

        Fabric bridgeDomain(String vrf, String name, String network, String gateway) {
            object(Request.A2, "BD", Namespace.BRIDGE_DOMAIN, name, seal(Namespace.VRF, vrf).key(), null, "yes");
            return add(Request.A2, new TopologyRow.AciSubnet("BD", seal(Namespace.BRIDGE_DOMAIN, name).key(), network,
                    gateway, List.of("private")));
        }

        /** An EPG of the bridge domain of the same name. */
        Fabric epg(String name) {
            return object(Request.A3, "EPG", Namespace.EPG, name, seal(Namespace.BRIDGE_DOMAIN, name).key(), null, null);
        }

        Fabric l3Out(String vrf, String name) {
            return object(Request.A4, "L3OUT", Namespace.L3OUT, name, seal(Namespace.VRF, vrf).key(), null, null);
        }

        Fabric l3OutAddress(String l3Out, String address) {
            return add(Request.A6, new TopologyRow.Address("ACI_L3OUT_IF", seal(Namespace.L3OUT, l3Out).key(), address, null,
                    null));
        }

        Fabric staticRoute(String l3Out, String destination, String nextHop) {
            return add(Request.A7, new TopologyRow.Route(seal(Namespace.L3OUT, l3Out).key(), null, destination, "IP",
                    nextHop, null));
        }

        Fabric external(String l3Out, String network, String flag) {
            object(Request.A5, "EXTERNAL_EPG", Namespace.EXTERNAL_EPG, l3Out + network,
                    seal(Namespace.L3OUT, l3Out).key(), null, null);
            return add(Request.A5, new TopologyRow.AciSubnet("EXTERNAL_EPG",
                    seal(Namespace.EXTERNAL_EPG, l3Out + network).key(), network, null, List.of(flag)));
        }

        Fabric redirectContract(String consumer, String provider, int port, String destination) {
            var contract = seal(Namespace.CONTRACT, "contract").key();
            var contractName = seal(Namespace.CONTRACT_NAME, "contract").key();
            var subject = seal(Namespace.SUBJECT, "subject").key();
            var filter = seal(Namespace.FILTER, "filter").key();
            Sealed graph = seal(Namespace.GRAPH, "graph");
            var graphName = seal(Namespace.GRAPH_NAME, "graph").key();
            Sealed policy = seal(Namespace.REDIRECT_POLICY, "policy");
            add(Request.A8, new TopologyRow.Contract(seal(Namespace.CONTRACT, "contract"), contractName,
                    seal(Namespace.TENANT, "tenant"), "context"));
            add(Request.A8, new TopologyRow.ContractClause(contract, subject, "FILTER", "BOTH", filter, "permit", "yes", null));
            add(Request.A8, new TopologyRow.ContractClause(contract, subject, "GRAPH", "BOTH", null, null, "yes",
                    graph.key()));
            add(Request.A3, new TopologyRow.ContractRelation(seal(Namespace.EPG, consumer).key(), "CONSUMES", contract));
            add(Request.A3, new TopologyRow.ContractRelation(seal(Namespace.EPG, provider).key(), "PROVIDES", contract));
            add(Request.A9, new TopologyRow.FilterEntry(filter, "ip", "6", "unspecified", "unspecified",
                    String.valueOf(port), String.valueOf(port)));
            add(Request.A11, new TopologyRow.GraphNode(graph, graphName, seal(Namespace.GRAPH_NODE, "node").key(), null,
                    null, "GoTo", "Redirect", null));
            add(Request.A14, new TopologyRow.GraphNode(graph, graphName, null, null, contract, null, null, "applied"));
            for (String connector : List.of("consumer", "provider")) {
                add(Request.A12, new TopologyRow.DeviceSelection(seal(Namespace.DEVICE_SELECTION, connector).key(),
                        contractName, graphName, null, connector, policy.key(), null, null, null));
            }
            add(Request.A13, new TopologyRow.RedirectPolicy(policy, "sip-dip-protocol", "no", "no", "deny", "L3"));
            return add(Request.A13, new TopologyRow.RedirectDestination(policy.key(), destination));
        }

        FabricTopologySource source() {
            DeviceSummaryRecord apic = new DeviceSummaryRecord("dev-apic", "controller", "cisco_apic",
                    DeviceEnrollmentState.ENROLLED, Optional.of(APIC_NAME), Optional.empty(), Optional.empty(),
                    Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty(),
                    Optional.empty(), Optional.empty(), Optional.empty(), false);
            DeviceRepository devices = mock(DeviceRepository.class);
            when(devices.listGeneric()).thenReturn(List.of(apic));
            TopologySourceRepository sources = mock(TopologySourceRepository.class);
            when(sources.read("dev-apic")).thenReturn(snapshot());
            return new StoredFabricTopologySource(devices, mock(DeviceDeclaredNameRepository.class), sources);
        }

        /** The rows as the repository returns them: column name to text, arrays as JSON text. */
        private Snapshot snapshot() {
            Map<Request, ClassRead> classes = new EnumMap<>(Request.class);
            Map<String, List<Map<String, String>>> tables = new LinkedHashMap<>();
            rows.forEach((request, list) -> {
                classes.put(request, new ClassRead("run-apic", readAt, list.size()));
                for (TopologyRow row : list) {
                    Map<String, String> text = new LinkedHashMap<>();
                    text.put("request_id", request.name());
                    row.columns().forEach((column, value) -> text.put(column, value == null ? null
                            : value instanceof String[] words
                                    ? Arrays.stream(words).map(w -> "\"" + w + "\"").collect(Collectors.joining(", ", "[", "]"))
                                    : value.toString()));
                    tables.computeIfAbsent(row.table(), k -> new ArrayList<>()).add(text);
                }
            });
            return new Snapshot(classes, tables);
        }
    }
}
