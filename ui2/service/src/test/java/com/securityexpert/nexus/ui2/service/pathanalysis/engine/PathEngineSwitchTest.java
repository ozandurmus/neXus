package com.securityexpert.nexus.ui2.service.pathanalysis.engine;

import static com.securityexpert.nexus.ui2.service.pathanalysis.engine.PathFixtures.*;
import static com.securityexpert.nexus.ui2.service.pathanalysis.engine.PathReasons.*;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;

import jakarta.servlet.http.HttpServletRequest;

import org.junit.jupiter.api.Test;
import org.springframework.http.server.ServletServerHttpRequest;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryAddress;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryContext;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryInterface;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryRoute;
import com.securityexpert.nexus.ui2.service.pathanalysis.query.PathResultView;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyBuilder;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyFixtures;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyGraph;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyInput;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyView;
import com.securityexpert.nexus.ui2.service.privacy.PrivacyMaskingResponseBodyAdvice;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;

/**
 * Switches as routing nodes (switch-nodes amendment 2026-12-24). Synthetic estate, documentation addresses only:
 * FW-TANGO-04 (clients 198.51.100.0/24) -- 192.0.2.0/29 -- switch(es) -- 192.0.2.8/29 -- FW-BRAVO-02 (servers
 * 203.0.113.0/24). The firewall's route points at the switches' virtual address 192.0.2.3.
 */
class PathEngineSwitchTest {

    private static final PathQuery TO_SERVER = PathQuery.of("198.51.100.20", "203.0.113.10", "tcp", 443);
    private static final Instant READ_AT = Instant.parse("2026-11-04T06:30:00Z");
    private static final String SWITCH_NAME = "LABSWITCH-RAW-01";

    // ---- a path crosses a switch ---------------------------------------------------------------------------------

    @Test
    void firewallSwitchFirewallInLine() {
        TopologyGraph g = graph(firewalls(), sw1("active"));
        PathResult r = run(g, TO_SERVER);
        assertEquals(List.of("dev-t04", "dev-sw1", "dev-b02"), devices(g, r.branches().get(0)));
        PathResult.Hop hop = r.branches().get(0).hops().get(1);
        assertEquals("ROUTER", hop.nodeKind());
        assertEquals(ROUTING_ONLY, hop.ownVerdict());
        assertEquals(List.of(SWITCH_ACL_NOT_READ), hop.caveats());
        assertTrue(hop.security().isEmpty() && hop.nat().isEmpty(), "a switch neither allows nor denies");
        assertEquals(hop.packetIn(), hop.packetOut());
        assertEquals("DELIVERED", r.branches().get(0).termination());
        assertEquals(ALLOWED, r.verdict());
        assertFalse(r.plain(), "the unread access lists are a caveat");
        // The switch keeps no connection state: forward and return are compared over the firewalls only.
        assertEquals(PathReasons.SYMMETRIC, r.branches().get(0).returnPath().status());
    }

    @Test
    void aRouterIsTheSameRoutingOnlyMiddleHop() {
        for (String vendor : List.of(TopologyInput.VENDOR_CISCO_IOSXR, TopologyInput.VENDOR_CISCO_IOS)) {
            TopologyGraph g = graph(firewalls(), sw1("active").router(vendor));
            PathResult r = run(g, TO_SERVER);
            assertEquals(List.of("dev-t04", "dev-sw1", "dev-b02"), devices(g, r.branches().get(0)));
            PathResult.Hop hop = r.branches().get(0).hops().get(1);
            assertEquals("ROUTER", hop.nodeKind());
            assertEquals(vendor, hop.vendor());
            assertEquals(ROUTING_ONLY, hop.ownVerdict());
            assertEquals(List.of(SWITCH_ACL_NOT_READ), hop.caveats(), "ACLs were not read");
            assertEquals(ALLOWED, r.verdict(), "the firewalls decide as before");
        }
    }

    @Test
    void theSwitchRunningStandbyIsNeitherTheNextHopNorAGateway() {
        Switch standby = switchOn("dev-sw2", "SW-BRAVO", 4, 12).hsrp("Vlan10", 10, "standby", "192.0.2.3")
                .svi("default", "Vlan30", "192.0.2.35/29").hsrp("Vlan30", 30, "standby", "192.0.2.33");
        Switch active = sw1("active").svi("default", "Vlan30", "192.0.2.34/29").hsrp("Vlan30", 30, "active", "192.0.2.33");
        TopologyGraph g = graph(firewalls(), active, standby);
        PathResult r = run(g, TO_SERVER);
        assertEquals(List.of("dev-t04", "dev-sw1", "dev-b02"), devices(g, r.branches().get(0)));
        assertEquals(1, r.branches().size());
        PathResult fromHost = run(g, PathQuery.of("192.0.2.38", "203.0.113.10", "tcp", 443));
        assertEquals(1, fromHost.ingress().candidates().size());
        assertEquals("dev-sw1", devices(g, fromHost.branches().get(0)).get(0));
    }

    @Test
    void twoActiveOrNoActiveSwitchLeaveTheVirtualAddressAmbiguous() {
        for (List<String> states : List.of(List.of("active", "active"), List.of("standby", "listen"))) {
            TopologyGraph g = graph(firewalls(), sw1(states.get(0)),
                    switchOn("dev-sw2", "SW-BRAVO", 4, 12).hsrp("Vlan10", 10, states.get(1), "192.0.2.3"));
            PathResult r = run(g, TO_SERVER);
            assertEquals(List.of("dev-t04"), devices(g, r.branches().get(0)), states.toString());
            assertEquals(NEXT_HOP_AMBIGUOUS, r.branches().get(0).termination(), states.toString());
            assertEquals(UNKNOWN, r.verdict(), states.toString());
        }
    }

    @Test
    void anAddressDisputedOnlyByAPassiveSiteSwitchGoesToTheMainActiveOne() {
        TopologyGraph g = graph(firewalls(), sw1("active"),
                switchOn("dev-sw2", "SW-BRAVO", 4, 12).hsrp("Vlan10", 10, "standby", "192.0.2.3"),
                switchOn("dev-sw3", "SW-ALPHA-ODM", 5, 13).hsrp("Vlan10", 10, "active", "192.0.2.3"));
        assertEquals(NEXT_HOP_AMBIGUOUS, run(g, TO_SERVER).branches().get(0).termination());
        PathResult r = run(g.withPassiveSite(Set.of("odm")), TO_SERVER);
        assertEquals(List.of("dev-t04", "dev-sw1", "dev-b02"), devices(g, r.branches().get(0)));
        assertTrue(r.branches().get(0).hops().get(0).caveats().contains(PASSIVE_SITE_HOLDER_LEFT_OUT));
        // Two active switches of the main site dispute the address whatever the passive site says.
        TopologyGraph main = graph(firewalls(), sw1("active"),
                switchOn("dev-sw2", "SW-BRAVO", 4, 12).hsrp("Vlan10", 10, "active", "192.0.2.3"),
                switchOn("dev-sw3", "SW-ALPHA-ODM", 5, 13).hsrp("Vlan10", 10, "active", "192.0.2.3"));
        assertEquals(NEXT_HOP_AMBIGUOUS,
                run(main.withPassiveSite(Set.of("odm")), TO_SERVER).branches().get(0).termination());
    }

    @Test
    void severalNextHopsAreBranches() {
        Switch ecmp = base("dev-sw1", "SW-ALPHA", 2, 9).hsrp("Vlan10", 10, "active", "192.0.2.3")
                .route("default", ecmpVia("203.0.113.0/24", "192.0.2.10", "Vlan20"))
                .route("default", ecmpVia("203.0.113.0/24", "192.0.2.11", "Vlan20"));
        List<String> three = new ArrayList<>(firewalls());
        three.add(firewall("dev-j06", "FW-JULIET-06", "192.0.2.11/29", "203.0.113.2/24", "192.0.2.9"));
        TopologyGraph g = graph(three, ecmp);
        PathResult r = run(g, TO_SERVER);
        assertEquals(2, r.branches().size());
        assertEquals(Set.of("dev-b02", "dev-j06"), r.branches().stream().map(b -> devices(g, b).get(2))
                .collect(Collectors.toSet()));
        assertEquals(ALLOWED, r.verdict());
    }

    @Test
    void theSamePrefixInTwoVrfsStaysTwoNodesAndTheWalkKeepsItsVrf() {
        Switch two = sw1("active").svi("red", "Vlan40", "192.0.2.17/29")
                .route("red", via("203.0.113.0/24", "192.0.2.18", "Vlan40"));
        List<String> three = new ArrayList<>(firewalls());
        three.add(firewall("dev-j06", "FW-JULIET-06", "192.0.2.18/29", "203.0.113.2/24", "192.0.2.17"));
        TopologyGraph g = graph(three, two);
        assertEquals(Set.of("default", "red"), g.nodes().stream().filter(n -> n.kind() == TopologyGraph.NodeKind.ROUTER)
                .map(n -> n.routingTable().orElseThrow()).collect(Collectors.toSet()));
        PathResult r = run(g, TO_SERVER);
        assertEquals(1, r.branches().size());
        assertEquals(List.of("dev-t04", "dev-sw1", "dev-b02"), devices(g, r.branches().get(0)));
    }

    // ---- where a switch cannot say -------------------------------------------------------------------------------

    @Test
    void aRouteIntoAnotherVrfEndsTheWalkAsUnknown() {
        PathResult r = stopsOnSwitch(route("203.0.113.0/24", "192.0.2.10", "Vlan20", InventoryRoute.PROTOCOL_STATIC,
                InventoryRoute.NEXT_HOP_NEXT_VR, false));
        assertEquals(NEXT_HOP_OTHER_VRF, r.branches().get(0).termination());
    }

    @Test
    void aDiscardRouteOnASwitchIsUnknownNeverDenied() {
        PathResult r = stopsOnSwitch(route("203.0.113.0/24", null, null, InventoryRoute.PROTOCOL_STATIC,
                InventoryRoute.NEXT_HOP_DISCARD, false));
        assertEquals(ROUTE_DISCARD, r.branches().get(0).termination());
    }

    @Test
    void aPathOfUnreadShapeIsNotTakenForAConnectedOne() {
        PathResult r = stopsOnSwitch(route("203.0.113.0/24", null, "Vlan20", InventoryRoute.PROTOCOL_STATIC, null, false));
        assertEquals(NEXT_HOP_KIND_UNKNOWN, r.branches().get(0).termination());
    }

    private static PathResult stopsOnSwitch(InventoryRoute route) {
        TopologyGraph g = graph(firewalls(),
                base("dev-sw1", "SW-ALPHA", 2, 9).hsrp("Vlan10", 10, "active", "192.0.2.3").route("default", route));
        PathResult r = run(g, TO_SERVER);
        assertEquals(List.of("dev-t04", "dev-sw1"), devices(g, r.branches().get(0)));
        assertEquals(UNKNOWN, r.branches().get(0).hops().get(1).ownVerdict());
        assertEquals(UNKNOWN, r.verdict());
        return r;
    }

    @Test
    void aBranchWithoutAnyFirewallIsNeverAllowed() {
        TopologyGraph g = graph(firewalls(), sw1("active").svi("default", "Vlan30", "192.0.2.34/29")
                .direct("default", "192.0.2.32/29", "192.0.2.34", "Vlan30")
                .svi("default", "Vlan50", "192.0.2.49/29").direct("default", "192.0.2.48/29", "192.0.2.49", "Vlan50"));
        PathResult r = run(g, PathQuery.of("192.0.2.38", "192.0.2.54", "tcp", 443));
        assertEquals("DELIVERED", r.branches().get(0).termination());
        assertEquals(UNKNOWN, r.verdict());
        assertEquals(NO_FIREWALL_ON_PATH, r.reason());
    }

    @Test
    void routesOlderThanTheInventoryFreshnessLimitMarkTheHop() {
        TopologyGraph g = graph(firewalls(), sw1("active").readAt(COMPUTED_AT.minus(Duration.ofHours(25))));
        assertTrue(run(g, TO_SERVER).branches().get(0).hops().get(1).caveats().contains(SWITCH_EVIDENCE_STALE));
    }

    // ---- what never joins, and what does not change --------------------------------------------------------------

    @Test
    void theManagementVrfAndManagementInterfacesNeverJoin() {
        Switch managed = sw1("active").svi("management", "mgmt0", "192.0.2.4/29").svi("default", "mgmt0", "192.0.2.5/29")
                .route("management", via("203.0.113.0/24", "192.0.2.1", "mgmt0"));
        TopologyGraph g = graph(firewalls(), managed);
        assertTrue(g.attachments().stream().noneMatch(a -> a.interfaceName().filter("mgmt0"::equals).isPresent()));
        assertTrue(g.nodes().stream().noneMatch(n -> n.routingTable().filter("management"::equals).isPresent()));
    }

    @Test
    void aSwitchWithoutRoutesChangesNeitherTopologyNorPaths() {
        Switch silent = new Switch("dev-sw1", "SW-ALPHA").svi("default", "Vlan10", "192.0.2.2/29")
                .svi("default", "Vlan20", "192.0.2.9/29").hsrp("Vlan10", 10, "active", "192.0.2.3");
        TopologyGraph without = graph(firewalls());
        TopologyGraph with = graph(firewalls(), silent);
        assertEquals(TopologyView.topology(Optional.of(without), Optional.empty()),
                TopologyView.topology(Optional.of(with), Optional.empty()));
        assertEquals(PathResultView.body(run(without, TO_SERVER)), PathResultView.body(run(with, TO_SERVER)));
    }

    @Test
    void aPathWithoutASwitchCarriesNoSwitchField() {
        String body = PathResultView.body(run(graph(firewalls()), TO_SERVER)).toString();
        assertFalse(body.contains("evidence_collected_at"));
        assertFalse(body.contains("hostname"));
    }

    // ---- masked view ---------------------------------------------------------------------------------------------

    @Test
    void aiviewSeesTheSwitchUnderTheDeviceListPseudonym() throws Exception {
        byte[] key = String.join("-", "synthetic", "switch", "mask", "key", "0001").getBytes(StandardCharsets.UTF_8);
        TopologyNamePseudonymizer names = new TopologyNamePseudonymizer(key);
        PrivacyMaskingResponseBodyAdvice advice = new PrivacyMaskingResponseBodyAdvice(new SubnetPreservingIpMasker(key), names);
        HttpServletRequest http = mock(HttpServletRequest.class);
        when(http.getAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE)).thenReturn(true);
        ServletServerHttpRequest aiview = mock(ServletServerHttpRequest.class);
        when(aiview.getServletRequest()).thenReturn(http);

        TopologyGraph g = graph(firewalls(), sw1("active").named(SWITCH_NAME));
        ObjectMapper json = new ObjectMapper();
        String path = json.writeValueAsString(advice.beforeBodyWrite(PathResultView.body(run(g, TO_SERVER)), null, null, null,
                aiview, null));
        String topology = json.writeValueAsString(advice.beforeBodyWrite(
                TopologyView.topology(Optional.of(g), Optional.empty()), null, null, null, aiview, null));
        // The same call the device list makes for a switch with a known name.
        String shown = names.maskDeviceName(SWITCH_NAME, null, "dev-sw1");
        for (String body : List.of(path, topology)) {
            assertFalse(body.contains(SWITCH_NAME), body);
            assertTrue(body.contains(shown), body);
        }
    }

    // ---- estate --------------------------------------------------------------------------------------------------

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

    private static List<String> firewalls() {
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
                     {"destination": "203.0.113.0/24", "next_hop": "192.0.2.3", "interface": "eth2", "protocol": "static", "kind": "IP", "active": true}]}]}}
                """,
                firewall("dev-b02", "FW-BRAVO-02", "192.0.2.10/29", "203.0.113.1/24", "192.0.2.9"));
    }

    private static String firewall(String id, String name, String inside, String servers, String back) {
        String network = inside.startsWith("192.0.2.18") ? "192.0.2.16/29" : "192.0.2.8/29";
        return """
                {"device_id": "%s", "vendor": "check_point", "hostname": "%s",
                 "run": {"run_id": "run-%s", "collected_at": "2026-11-04T06:00:00Z", "contexts": [{"context": "physical",
                   "interfaces": [
                     {"name": "eth1", "addresses": [{"address": "%s", "role": "member"}]},
                     {"name": "eth2", "addresses": [{"address": "%s", "role": "member"}]}],
                   "routes": [
                     {"destination": "%s", "interface": "eth1", "protocol": "kernel", "kind": "CONNECTED", "active": true},
                     {"destination": "203.0.113.0/24", "interface": "eth2", "protocol": "kernel", "kind": "CONNECTED", "active": true},
                     {"destination": "198.51.100.0/24", "next_hop": "%s", "interface": "eth1", "protocol": "static", "kind": "IP", "active": true}]}]}}
                """.formatted(id, name, id, inside, servers, network, back);
    }

    private static TopologyGraph graph(List<String> firewalls, Switch... switches) {
        try {
            var estate = new ObjectMapper().readTree("{\"devices\": [" + String.join(",", firewalls) + "]}");
            return TopologyBuilder.build(new TopologyInput("tps-switch", BUILT_AT, TopologyFixtures.devices(estate), List.of(),
                    SALT, List.of(), Map.of(), java.util.Arrays.stream(switches).map(Switch::facts).toList()));
        } catch (java.io.IOException e) {
            throw new java.io.UncheckedIOException(e);
        }
    }

    /** A switch with its two SVIs, connected routes, the way back to the clients and no route to the servers yet. */
    private static Switch base(String deviceId, String name, int clientSide, int serverSide) {
        return new Switch(deviceId, name)
                .svi("default", "Vlan10", "192.0.2." + clientSide + "/29")
                .svi("default", "Vlan20", "192.0.2." + serverSide + "/29")
                .direct("default", "192.0.2.0/29", "192.0.2." + clientSide, "Vlan10")
                .direct("default", "192.0.2.8/29", "192.0.2." + serverSide, "Vlan20")
                .local("default", "192.0.2." + clientSide + "/32", "Vlan10")
                .route("default", via("198.51.100.0/24", "192.0.2.1", "Vlan10"));
    }

    private static Switch switchOn(String deviceId, String name, int clientSide, int serverSide) {
        return base(deviceId, name, clientSide, serverSide)
                .route("default", via("203.0.113.0/24", "192.0.2.10", "Vlan20"));
    }

    private static Switch sw1(String state) {
        return switchOn("dev-sw1", "SW-ALPHA", 2, 9).hsrp("Vlan10", 10, state, "192.0.2.3");
    }

    private static InventoryRoute via(String destination, String nextHop, String iface) {
        return route(destination, nextHop, iface, InventoryRoute.PROTOCOL_STATIC, InventoryRoute.NEXT_HOP_IP, false);
    }

    private static InventoryRoute ecmpVia(String destination, String nextHop, String iface) {
        return route(destination, nextHop, iface, InventoryRoute.PROTOCOL_STATIC, InventoryRoute.NEXT_HOP_IP, true);
    }

    private static InventoryRoute route(String destination, String nextHop, String iface, String protocol, String kind,
            boolean ecmp) {
        return new InventoryRoute("route-" + destination + "-" + nextHop + "-" + iface, destination,
                Optional.ofNullable(nextHop), Optional.ofNullable(iface), protocol, Optional.empty(), Optional.of(true),
                Optional.of(ecmp), Optional.empty(), Optional.ofNullable(kind));
    }

    /** Switch facts as the stored switch read holds them. */
    private static final class Switch {
        private final String deviceId;
        private String name;
        private Instant readAt = READ_AT;
        private String vendor = TopologyInput.VENDOR_CISCO_NXOS;
        private final Map<String, List<InventoryInterface>> interfaces = new java.util.LinkedHashMap<>();
        private final Map<String, List<InventoryRoute>> routes = new java.util.LinkedHashMap<>();
        private final Map<String, String> sources = new java.util.HashMap<>();
        private final List<TopologyInput.HsrpGroup> hsrp = new ArrayList<>();
        private int sequence;

        private Switch(String deviceId, String name) {
            this.deviceId = deviceId;
            this.name = name;
        }

        /** The same facts as a router read gives them. */
        Switch router(String value) {
            vendor = value;
            return this;
        }

        Switch named(String value) {
            name = value;
            return this;
        }

        Switch readAt(Instant value) {
            readAt = value;
            return this;
        }

        Switch svi(String vrf, String interfaceName, String address) {
            String id = deviceId + "-if-" + sequence++;
            interfaces.computeIfAbsent(vrf, k -> new ArrayList<>()).add(new InventoryInterface(id, interfaceName,
                    Optional.empty(), InventoryInterface.KIND_VLAN, InventoryInterface.STATE_UP,
                    List.of(new InventoryAddress(id + "-a", address, InventoryAddress.FAMILY_IPV4,
                            InventoryAddress.ROLE_MEMBER)),
                    Optional.empty(), Optional.empty(), Optional.empty(), Optional.of(vrf),
                    Optional.of(InventoryInterface.GRADE_RUNTIME)));
            return this;
        }

        Switch route(String vrf, InventoryRoute route) {
            add(vrf, route, "static");
            return this;
        }

        /** As stored: a direct route names the switch's own address as next hop. */
        Switch direct(String vrf, String destination, String own, String interfaceName) {
            add(vrf, PathEngineSwitchTest.route(destination, own, interfaceName, InventoryRoute.PROTOCOL_CONNECTED,
                    InventoryRoute.NEXT_HOP_IP, false), "direct");
            return this;
        }

        Switch local(String vrf, String destination, String interfaceName) {
            add(vrf, PathEngineSwitchTest.route(destination, destination.substring(0, destination.indexOf('/')),
                    interfaceName, InventoryRoute.PROTOCOL_UNKNOWN, InventoryRoute.NEXT_HOP_IP, false), "local");
            return this;
        }

        private void add(String vrf, InventoryRoute r, String source) {
            String id = deviceId + "-r-" + sequence++;
            routes.computeIfAbsent(vrf, k -> new ArrayList<>()).add(new InventoryRoute(id, r.destination(), r.nextHop(),
                    r.interfaceName(), r.protocol(), r.routeTable(), r.active(), r.ecmp(), r.metric(), r.nextHopKind()));
            sources.put(id, source);
        }

        Switch hsrp(String interfaceName, int group, String state, String virtualAddress) {
            hsrp.add(new TopologyInput.HsrpGroup(interfaceName, group, state, virtualAddress));
            return this;
        }

        TopologyInput.SwitchFacts facts() {
            var vrfs = new java.util.LinkedHashSet<>(interfaces.keySet());
            vrfs.addAll(routes.keySet());
            return new TopologyInput.SwitchFacts(deviceId, Optional.of(name), readAt, vrfs.stream()
                    .map(v -> new InventoryContext(v, interfaces.getOrDefault(v, List.of()), routes.getOrDefault(v, List.of())))
                    .toList(), sources, hsrp, Set.of(), "read-" + deviceId, vendor);
        }
    }
}
