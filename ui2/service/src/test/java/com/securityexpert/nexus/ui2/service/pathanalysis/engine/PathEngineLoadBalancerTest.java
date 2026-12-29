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
import java.util.List;
import java.util.Map;
import java.util.Optional;

import jakarta.servlet.http.HttpServletRequest;

import org.junit.jupiter.api.Test;
import org.springframework.http.server.ServletServerHttpRequest;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.Request;
import com.securityexpert.nexus.ui2.service.pathanalysis.query.PathResultView;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.LoadBalancerFixtures;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.LoadBalancerFixtures.Balancer;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.LoadBalancerFixtures.Server;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.LoadBalancerTopologySource;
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
 * Load balancers as nodes and hops (load balancer path hop contract sections 1 and 2). Synthetic estate, documentation
 * addresses only: FW-TANGO-04 (clients 198.51.100.0/25) -- 192.0.2.0/29 -- load balancer(s) -- servers 203.0.113.0/24.
 * The firewall's route points at the floating address 192.0.2.3.
 */
class PathEngineLoadBalancerTest {

    private static final PathQuery TO_SERVER = PathQuery.of("198.51.100.20", "203.0.113.10", "tcp", 443);
    private static final Instant READ_AT = Instant.parse("2026-11-04T06:30:00Z");

    // ---- the node and the pair ----------------------------------------------------------------------------------

    @Test
    void aForwardingServerPassesThePacketOnAndTheFirewallDecides() {
        TopologyGraph g = graph("192.0.2.3", forwarder("dev-lb1", "LB-TANGO-01", 4, Server.forwarding()));
        PathResult r = run(g, TO_SERVER);
        PathResult.Branch branch = r.branches().get(0);
        assertEquals(List.of("dev-t04", "dev-lb1"), devices(g, branch));
        PathResult.Hop hop = branch.hops().get(1);
        assertEquals("LOAD_BALANCER", hop.nodeKind());
        assertEquals(ROUTING_ONLY, hop.ownVerdict());
        assertEquals(List.of(ROUTING_ONLY), hop.reasons());
        assertEquals(List.of(LB_PAIR_SYNC_NOT_READ, LB_FILTERS_NOT_READ, LB_STANDALONE_SNAT_NOT_READ), hop.caveats());
        assertEquals(hop.packetIn(), hop.packetOut());
        assertTrue(hop.security().isEmpty() && hop.nat().isEmpty() && hop.route().isPresent());
        assertTrue(hop.routingUnit().orElseThrow().paired().isEmpty());
        assertEquals(DELIVERED, branch.termination());
        assertEquals(SYMMETRIC, branch.returnPath().status());
        assertEquals(ALLOWED, r.verdict());
        assertFalse(r.plain(), "the caveats are named");
    }

    @Test
    void aPairThatAnswersAlikeIsOneAnswerAndNamesBoth() {
        TopologyGraph g = graph("192.0.2.3", forwarder("dev-lb1", "LB-TANGO-01", 4, Server.forwarding()),
                forwarder("dev-lb2", "LB-TANGO-02", 5, Server.forwarding()));
        PathResult r = run(g, TO_SERVER);
        assertEquals(1, r.branches().size());
        PathResult.Hop hop = r.branches().get(0).hops().get(1);
        assertEquals(List.of(ROUTING_ONLY), hop.reasons());
        assertEquals("LB-TANGO-01", hop.routingUnit().orElseThrow().name().orElseThrow());
        assertEquals("LB-TANGO-02", hop.routingUnit().orElseThrow().paired().orElseThrow().name().orElseThrow());
        assertEquals(SYMMETRIC, r.branches().get(0).returnPath().status());
        assertEquals(ALLOWED, r.verdict());
        assertEquals(new TopologyGraph.LoadBalancerCounts(2, Map.of(), Map.of(), 1, 1),
                g.loadBalancerCounts().orElseThrow());
        assertEquals(2, g.nodes().stream().filter(n -> n.kind() == TopologyGraph.NodeKind.LOAD_BALANCER).count(),
                "nothing is merged");
        assertTrue(g.conflicts().stream().noneMatch(c -> c.kind() == TopologyGraph.ConflictKind.NEXT_HOP_AMBIGUOUS));

        // A next hop at one unit's own address is that unit alone.
        PathResult own = run(graph("192.0.2.4", lb("dev-lb1", "LB-TANGO-01", 4), lb("dev-lb2", "LB-TANGO-02", 5)),
                TO_SERVER);
        assertTrue(own.branches().get(0).hops().get(1).routingUnit().orElseThrow().paired().isEmpty());

        // On their own network the two are one start.
        PathResult near = run(g, PathQuery.of("192.0.2.6", "203.0.113.10", "tcp", 443));
        assertEquals(2, near.ingress().candidates().size(), "the firewall and the pair");
    }

    @Test
    void aPairWhoseRulesDifferIsUnknownAndTheWalkGoesOn() {
        TopologyGraph g = graph("192.0.2.3", forwarder("dev-lb1", "LB-TANGO-01", 4, Server.forwarding()),
                forwarder("dev-lb2", "LB-TANGO-02", 5, Server.forwarding().rules("yes")));
        PathResult r = run(g, TO_SERVER);
        PathResult.Hop hop = r.branches().get(0).hops().get(1);
        assertEquals(List.of(LB_PAIR_DIFFERS), hop.reasons());
        assertEquals(List.of(LB_PAIR_SYNC_NOT_READ, LB_FILTERS_NOT_READ), hop.caveats());
        assertEquals(DELIVERED, r.branches().get(0).termination());
        assertEquals(UNKNOWN, r.verdict());
    }

    @Test
    void aPairThatWouldRouteDifferentlyEndsThere() {
        TopologyGraph g = graph("192.0.2.3", forwarder("dev-lb1", "LB-TANGO-01", 4, Server.forwarding()),
                forwarder("dev-lb2", "LB-TANGO-02", 5, Server.forwarding()).route("203.0.113.10/32", "192.0.2.1"));
        PathResult r = run(g, TO_SERVER);
        PathResult.Hop hop = r.branches().get(0).hops().get(1);
        assertEquals(List.of(LB_PAIR_DIFFERS), hop.reasons());
        assertEquals(UNKNOWN, hop.ownVerdict());
        assertTrue(hop.route().isEmpty(), "neither unit's route is the answer");
        assertEquals(LB_PAIR_DIFFERS, r.branches().get(0).termination());
        assertEquals(UNKNOWN, r.verdict());
    }

    // ---- rule F1 and the refutations of table 2.4 ---------------------------------------------------------------

    @Test
    void anotherServerThatMayTakeThePacketEndsF1() {
        // A more specific ordinary virtual server.
        assertHop(f5(Server.forwarding(), Server.forwarding().ordinary("203.0.113.0", "255.255.255.0", 443)),
                LB_VS_MATCH_AMBIGUOUS);
        // One defined by an address or port list: its address is not stored, so it always may cover.
        assertHop(f5(Server.forwarding(), Server.forwarding().ordinary(null, null, 443).noAddress()),
                LB_VS_MATCH_AMBIGUOUS);
        // One that cannot take the packet changes nothing.
        assertHop(f5(Server.forwarding(), Server.forwarding().ordinary("203.0.113.0", "255.255.255.0", 8443)),
                ROUTING_ONLY);
        assertHop(f5(Server.forwarding(), Server.forwarding().ordinary("203.0.113.0", "255.255.255.0", 443)
                .protocol("UDP")), ROUTING_ONLY);
        assertHop(f5(Server.forwarding(), Server.forwarding().ordinary("203.0.113.0", "255.255.255.0", 443)
                .from("192.0.2.128/25")), ROUTING_ONLY);
        assertHop(f5(Server.forwarding(), Server.forwarding().ordinary("198.51.100.128", "255.255.255.128", 443)),
                ROUTING_ONLY);
    }

    @Test
    void aServerInAPartitionThatWasNotReadKeepsTheUnitOffThePath() {
        TopologyGraph g = graph("192.0.2.3", forwarder("dev-lb1", "LB-TANGO-01", 4, Server.forwarding())
                .read(Request.S2, READ_AT, 2));
        assertEquals(Map.of("LB_CONTEXT_UNPROVEN", 1), g.loadBalancerCounts().orElseThrow().notEntered());
        assertEquals(List.of("dev-t04"), devices(g, run(g, TO_SERVER).branches().get(0)));
    }

    @Test
    void anIRuleAPolicyOrAnUnmodelledSettingIsUnknown() {
        assertHop(f5(Server.forwarding().rules("yes")), LB_PROGRAMMABLE_LOGIC);
        assertHop(f5(Server.forwarding().policies("yes")), LB_PROGRAMMABLE_LOGIC);
        assertHop(f5(Server.forwarding().policies("unknown")), LB_PROGRAMMABLE_LOGIC);
        assertHop(f5(Server.forwarding().unmodelled()), LB_PROGRAMMABLE_LOGIC);
    }

    @Test
    void aServerOnAnotherVlanDoesNotCover() {
        assertHop(f5(Server.forwarding().vlans("enabled", List.of("vlan-in"))), ROUTING_ONLY);
        assertHop(f5(Server.forwarding().vlans("disabled", List.of("vlan-other"))), ROUTING_ONLY);
        assertHop(f5(Server.forwarding().vlans("enabled", List.of("vlan-other"))),
                LB_ROUTED_TRAFFIC_SEMANTICS_UNKNOWN);
        assertHop(f5(Server.forwarding().vlans("disabled", List.of("vlan-in"))), LB_ROUTED_TRAFFIC_SEMANTICS_UNKNOWN);
        assertHop(f5(Server.forwarding().vlans("enabled", List.of())), LB_ROUTED_TRAFFIC_SEMANTICS_UNKNOWN);
        // A list that was not read: it may cover, so nothing is proven to.
        assertHop(f5(Server.forwarding().vlans("disabled", null)), LB_ROUTED_TRAFFIC_SEMANTICS_UNKNOWN);
    }

    @Test
    void noRouteOrABlackholeIsUnknownAndNeverDenied() {
        TopologyGraph discard = graph("192.0.2.3", lb("dev-lb1", "LB-TANGO-01", 4, Server.forwarding())
                .route("203.0.113.10/32", "DISCARD", null, 0));
        assertHop(discard, ROUTE_DISCARD);
        TopologyGraph pool = graph("192.0.2.3", lb("dev-lb1", "LB-TANGO-01", 4, Server.forwarding())
                .route("203.0.113.10/32", "POOL", null, 0));
        assertHop(pool, NEXT_HOP_KIND_UNKNOWN);
        TopologyGraph none = graph("192.0.2.3", Balancer.f5("dev-lb1", "LB-TANGO-01", READ_AT)
                .selfOn("192.0.2.3/29", "yes", "vlan-in").server(Server.forwarding()));
        assertHop(none, NO_ROUTE);
        for (TopologyGraph g : List.of(discard, pool, none)) {
            assertEquals(UNKNOWN, run(g, TO_SERVER).verdict());
        }
    }

    @Test
    void theUnreadNatSnatAndFiltersAreNamedOnThePassedHop() {
        // A separate NAT object, the packet filter and the firewall module are not read: a caveat each time.
        PathResult.Hop passed = run(f5(Server.forwarding()), TO_SERVER).branches().get(0).hops().get(1);
        assertTrue(passed.caveats().containsAll(List.of(LB_FILTERS_NOT_READ, LB_STANDALONE_SNAT_NOT_READ)));
    }

    @Test
    void aSenderThatAnotherDeviceWouldSeeIsNotProvenUnchanged() {
        // The server network is behind a further router: a separate SNAT object could change what a firewall there sees.
        TopologyGraph onward = graph("192.0.2.3", Balancer.f5("dev-lb1", "LB-TANGO-01", READ_AT)
                .selfOn("192.0.2.3/29", "yes", "vlan-in").selfOn("192.0.2.17/29", "no", "vlan-out")
                .route("0.0.0.0/0", "192.0.2.1").route("203.0.113.0/24", "192.0.2.18").server(Server.forwarding()));
        PathResult.Hop hop = run(onward, TO_SERVER).branches().get(0).hops().get(1);
        assertEquals(List.of(LB_SOURCE_TRANSLATION_UNKNOWN), hop.reasons());
        assertEquals(List.of(LB_PAIR_SYNC_NOT_READ, LB_FILTERS_NOT_READ), hop.caveats());
    }

    @Test
    void aServerThatTranslatesTheSenderOrMayDoSoIsUnknown() {
        for (String translation : List.of("automap", "snat", "UNKNOWN")) {
            assertHop(f5(Server.forwarding().translation(translation)), LB_SOURCE_TRANSLATION_UNKNOWN);
        }
        assertHop(f5(Server.forwarding(), Server.forwarding().to("203.0.113.0", "255.255.255.0")
                .translation("automap")), LB_SOURCE_TRANSLATION_UNKNOWN);
    }

    // ---- rule F3 ------------------------------------------------------------------------------------------------

    @Test
    void noCoveringRowIsUnknown() {
        assertHop(f5(), LB_ROUTED_TRAFFIC_SEMANTICS_UNKNOWN);
        assertHop(f5(Server.forwarding().to("198.51.100.128", "255.255.255.128")),
                LB_ROUTED_TRAFFIC_SEMANTICS_UNKNOWN);
        assertHop(f5(Server.forwarding().port(8443)), LB_ROUTED_TRAFFIC_SEMANTICS_UNKNOWN);
        // Whether port 0 means any is not known, nor what an absent protocol means: such a server only may cover.
        assertHop(f5(Server.forwarding().port(0)), LB_ROUTED_TRAFFIC_SEMANTICS_UNKNOWN);
        assertHop(f5(Server.forwarding().protocol(null)), LB_ROUTED_TRAFFIC_SEMANTICS_UNKNOWN);
        assertHop(f5(Server.forwarding().from("192.0.2.128/25")), LB_ROUTED_TRAFFIC_SEMANTICS_UNKNOWN);
        assertHop(f5(Server.forwarding().from("198.51.100.0/25")), ROUTING_ONLY);
    }

    @Test
    void aDisabledServerThatCoversIsUnknown() {
        assertHop(f5(Server.forwarding(), Server.forwarding().disabled()), LB_DISABLED_VS_PRECEDENCE);
    }

    @Test
    void anUnknownHopLetsTheWalkGoOnAndMarksWhatFollows() {
        TopologyGraph g = f5();
        PathResult r = run(g, TO_SERVER);
        assertEquals(DELIVERED, r.branches().get(0).termination());
        assertEquals(UNKNOWN, r.verdict());
        PathResult near = run(g, PathQuery.of("192.0.2.6", "198.51.100.20", "tcp", 443).withIngress(
                g.nodes().stream().filter(n -> n.kind() == TopologyGraph.NodeKind.LOAD_BALANCER).findFirst()
                        .orElseThrow().nodeId(), null));
        assertEquals(List.of("dev-lb1", "dev-t04"), devices(g, near.branches().get(0)));
        assertEquals(CONDITIONAL, near.branches().get(0).hops().get(1).verdict());
    }

    @Test
    void rowsReadBeforeV483NeverPass() {
        PathResult.Hop hop = run(f5(Server.forwarding().beforeV483()), TO_SERVER).branches().get(0).hops().get(1);
        assertEquals(List.of(LB_PROGRAMMABLE_LOGIC, LB_ROUTED_TRAFFIC_SEMANTICS_UNKNOWN), hop.reasons());
    }

    @Test
    void aPathWithoutAFirewallIsNeverAllowed() {
        TopologyGraph g = f5(Server.forwarding());
        String lb = g.nodes().stream().filter(n -> n.kind() == TopologyGraph.NodeKind.LOAD_BALANCER).findFirst()
                .orElseThrow().nodeId();
        PathResult r = run(g, PathQuery.of("192.0.2.6", "203.0.113.10", "tcp", 443).withIngress(lb, null));
        assertEquals(NO_FIREWALL_ON_PATH, r.reason());
        assertEquals(UNKNOWN, r.verdict());
    }

    // ---- the destination is a virtual address (stage 2 is not built) -------------------------------------------

    @Test
    void aVirtualAddressEndsTheWalk() {
        Balancer netscaler = netscaler().vip("203.0.113.10").modes("yes", "yes");
        Balancer served = netscaler().vserver("203.0.113.10", 8443, "HTTP").modes("yes", "yes");
        for (TopologyGraph g : List.of(f5(Server.forwarding(),
                Server.forwarding().ordinary("203.0.113.10", "255.255.255.255", 443)),
                graph("192.0.2.3", netscaler), graph("192.0.2.3", served))) {
            PathResult r = run(g, TO_SERVER);
            PathResult.Hop hop = r.branches().get(0).hops().get(1);
            assertEquals(List.of(LB_VIRTUAL_SERVER_NOT_EVALUATED), hop.reasons());
            assertTrue(hop.route().isEmpty());
            assertEquals(LB_VIRTUAL_SERVER_NOT_EVALUATED, r.branches().get(0).termination());
            assertEquals(UNKNOWN, r.verdict());
        }
    }

    // ---- NetScaler: rules C1 and C2 and table 2.5 ---------------------------------------------------------------

    @Test
    void useSourceIpAndLayer3ModePassARoutedPacketUnchanged() {
        TopologyGraph g = graph("192.0.2.3", netscaler().modes("yes", "yes"));
        PathResult r = run(g, TO_SERVER);
        PathResult.Hop hop = r.branches().get(0).hops().get(1);
        assertEquals(List.of(ROUTING_ONLY), hop.reasons());
        // RNAT, policy routes, ACLs, srcnat, partitions and the reading of the global setting stay named.
        assertEquals(List.of(LB_PAIR_SYNC_NOT_READ, CONFIG_DERIVED, LB_ROUTED_SOURCE_FROM_GLOBAL_SETTING,
                LB_RNAT_PBR_ACL_NOT_READ), hop.caveats());
        assertEquals(hop.packetIn(), hop.packetOut());
        assertEquals("td0", hop.routingTable().orElseThrow());
        assertEquals(ALLOWED, r.verdict());
    }

    @Test
    void withoutUseSourceIpOrLayer3ModeARoutedPacketIsUnknown() {
        for (Balancer unit : List.of(netscaler(), netscaler().modes("no", "yes"), netscaler().modes("unknown", "yes"),
                netscaler().modes("yes", "no"), netscaler().modes("yes", null))) {
            TopologyGraph g = graph("192.0.2.3", unit);
            assertHop(g, LB_ROUTED_TRAFFIC_SEMANTICS_UNKNOWN);
            assertEquals(DELIVERED, run(g, TO_SERVER).branches().get(0).termination(), "the walk goes on");
            assertEquals(UNKNOWN, run(g, TO_SERVER).verdict(), "never denied");
        }
    }

    @Test
    void aVirtualServerOrServiceThatMayTakeThePacketEndsC2() {
        for (Balancer unit : List.of(netscaler().vserver("0.0.0.0", 65535, "ANY"),
                netscaler().vserver(null, 443, "SSL"), netscaler().service("203.0.113.10", 443, "SSL"),
                netscaler().service(null, 65535, "ANY"))) {
            assertHop(graph("192.0.2.3", unit.modes("yes", "yes")), LB_VS_MATCH_AMBIGUOUS);
        }
        for (Balancer unit : List.of(netscaler().vserver("203.0.113.11", 443, "SSL"),
                netscaler().vserver("0.0.0.0", 53, "DNS"), netscaler().vserver("0.0.0.0", 443, "UDP"),
                netscaler().service("203.0.113.11", 443, "SSL"), netscaler().service(null, 80, "HTTP"))) {
            assertHop(graph("192.0.2.3", unit.modes("yes", "yes")), ROUTING_ONLY);
        }
    }

    @Test
    void servicesThatWereNotAllReadEndC2() {
        assertHop(graph("192.0.2.3", netscaler().modes("yes", "yes").without(Request.N12b)), LB_VS_MATCH_AMBIGUOUS);
    }

    // ---- the return way -----------------------------------------------------------------------------------------

    @Test
    void aReplyThatTheBalancerRoutesElsewhereIsNotProven() {
        TopologyGraph g = graph("192.0.2.3", Balancer.f5("dev-lb1", "LB-TANGO-01", READ_AT)
                .selfOn("192.0.2.3/29", "yes", "vlan-in").selfOn("203.0.113.1/24", "yes", "vlan-out")
                .route("0.0.0.0/0", "192.0.2.2").server(Server.forwarding()));
        PathResult r = run(g, TO_SERVER);
        PathResult.Branch branch = r.branches().get(0);
        assertEquals(RETURN_PATH_UNPROVEN, branch.returnPath().reason());
        assertEquals(INCOMPLETE, branch.returnPath().status());
        assertTrue(branch.caveats().contains(RETURN_PATH_UNPROVEN));
        assertFalse(r.plain());
    }

    @Test
    void aReplyThatSkipsTheBalancerIsAsymmetric() {
        // The firewall is on the server network too and reaches this one server through the load balancer.
        TopologyGraph g = graph("""
                {"name": "eth3", "addresses": [{"address": "203.0.113.2/24", "role": "member"}]}""", """
                {"destination": "203.0.113.10/32", "next_hop": "192.0.2.3", "interface": "eth2", "protocol": "static", "kind": "IP", "active": true},
                {"destination": "198.18.0.0/24", "next_hop": "203.0.113.1", "interface": "eth3", "protocol": "static", "kind": "IP", "active": true}""",
                forwarder("dev-lb1", "LB-TANGO-01", 4, Server.forwarding()));
        PathResult r = run(g, TO_SERVER);
        assertEquals(List.of("dev-t04", "dev-lb1"), devices(g, r.branches().get(0)));
        assertEquals(ASYMMETRIC_RETURN, r.reason());
        assertEquals(UNKNOWN, r.verdict());
    }

    // ---- reads, staleness, masking, the setting -----------------------------------------------------------------

    @Test
    void withTheSettingOffThereIsNoLoadBalancerAndNoRowIsRead() {
        assertTrue(LoadBalancerTopologySource.NONE.load().isEmpty());
        TopologyGraph g = build(firewallJson("192.0.2.3", null, null), LoadBalancerTopologySource.NONE.load());
        assertTrue(g.nodes().stream().noneMatch(n -> n.kind() == TopologyGraph.NodeKind.LOAD_BALANCER));
        assertTrue(g.loadBalancerCounts().isEmpty());
        assertEquals(EXITS_KNOWN_TOPOLOGY, run(g, TO_SERVER).branches().get(0).termination());
    }

    @Test
    void unequalSharedAddressesOrThreeHoldersStayAmbiguous() {
        List<TopologyGraph> graphs = List.of(
                graph("192.0.2.3", lb("dev-lb1", "LB-TANGO-01", 4),
                        lb("dev-lb2", "LB-TANGO-02", 5).self("198.51.100.129/25", "yes")),
                graph("192.0.2.3", lb("dev-lb1", "LB-TANGO-01", 4), lb("dev-lb2", "LB-TANGO-02", 5),
                        lb("dev-lb3", "LB-TANGO-03", 6)));
        for (TopologyGraph g : graphs) {
            PathResult r = run(g, TO_SERVER);
            assertEquals(List.of("dev-t04"), devices(g, r.branches().get(0)));
            assertEquals(NEXT_HOP_AMBIGUOUS, r.branches().get(0).termination());
        }
        assertEquals(1, graphs.get(0).loadBalancerCounts().orElseThrow().nextHopAddressesHeldByTwo());
        assertEquals(0, graphs.get(0).loadBalancerCounts().orElseThrow().answeredTogether());
    }

    @Test
    void aUnitWithAnIncompleteReadIsNotOnThePath() {
        TopologyGraph g = graph("192.0.2.3", lb("dev-lb1", "LB-TANGO-01", 4)
                .without(Request.S7));
        PathResult r = run(g, TO_SERVER);
        assertEquals(List.of("dev-t04"), devices(g, r.branches().get(0)));
        assertEquals(UNKNOWN, r.verdict());
        assertEquals(Map.of("LB_CLASS_MISSING", 1), g.loadBalancerCounts().orElseThrow().notEntered());
    }

    @Test
    void aReadOlderThanADayIsStale() {
        TopologyGraph g = graph("192.0.2.3",
                lb("dev-lb1", "LB-TANGO-01", 4, READ_AT.minus(Duration.ofHours(30))).server(Server.forwarding()));
        PathResult.Hop hop = run(g, TO_SERVER).branches().get(0).hops().get(1);
        assertEquals(List.of(TOPOLOGY_SOURCE_STALE), hop.reasons());
        assertEquals(UNKNOWN, hop.ownVerdict());
    }

    @Test
    void aiviewSeesBothUnitsUnderTheDeviceListPseudonyms() throws Exception {
        byte[] key = String.join("-", "synthetic", "balancer", "mask", "key", "0001").getBytes(StandardCharsets.UTF_8);
        TopologyNamePseudonymizer names = new TopologyNamePseudonymizer(key);
        PrivacyMaskingResponseBodyAdvice advice = new PrivacyMaskingResponseBodyAdvice(new SubnetPreservingIpMasker(key), names);
        HttpServletRequest http = mock(HttpServletRequest.class);
        when(http.getAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE)).thenReturn(true);
        ServletServerHttpRequest aiview = mock(ServletServerHttpRequest.class);
        when(aiview.getServletRequest()).thenReturn(http);

        TopologyGraph g = graph("192.0.2.3", lb("dev-lb1", "LAB-BALANCER-RAW-01", 4),
                lb("dev-lb2", "LAB-BALANCER-RAW-02", 5));
        ObjectMapper json = new ObjectMapper();
        for (Map<String, Object> body : List.of(PathResultView.body(run(g, TO_SERVER)),
                TopologyView.topology(Optional.of(g), Optional.empty()), TopologyView.map(Optional.of(g)))) {
            String shown = json.writeValueAsString(advice.beforeBodyWrite(body, null, null, null, aiview, null));
            assertFalse(shown.contains("LAB-BALANCER-RAW"), shown);
            assertTrue(shown.contains(names.maskDeviceName("LAB-BALANCER-RAW-01", null, "dev-lb1")), shown);
        }
    }

    // ---- estate --------------------------------------------------------------------------------------------------

    /** A BIG-IP of the pair: its own address .{@code own}, the floating .3 and the floating server address. */
    private static Balancer lb(String deviceId, String name, int own) {
        return lb(deviceId, name, own, READ_AT);
    }

    private static Balancer lb(String deviceId, String name, int own, Instant readAt) {
        return Balancer.f5(deviceId, name, readAt).selfOn("192.0.2." + own + "/29", "no", "vlan-in")
                .selfOn("192.0.2.3/29", "yes", "vlan-in").selfOn("203.0.113.1/24", "yes", "vlan-servers")
                .route("0.0.0.0/0", "192.0.2.1");
    }

    private static Balancer lb(String deviceId, String name, int own, Server... servers) {
        Balancer unit = lb(deviceId, name, own);
        for (Server server : servers) {
            unit.server(server);
        }
        return unit;
    }

    private static Balancer forwarder(String deviceId, String name, int own, Server server) {
        return lb(deviceId, name, own).server(server);
    }

    private static TopologyGraph f5(Server... servers) {
        return graph("192.0.2.3", lb("dev-lb1", "LB-TANGO-01", 4, servers));
    }

    private static Balancer netscaler() {
        return Balancer.netscaler("dev-ns1", "LB-BRAVO-01", READ_AT).snip("192.0.2.3/29", 0).snip("203.0.113.1/24", 0)
                .route("0.0.0.0/0", "192.0.2.1");
    }

    /** The load balancer is the second hop; its first reason and nothing else is as named. */
    private static void assertHop(TopologyGraph g, String reason) {
        PathResult.Hop hop = run(g, TO_SERVER).branches().get(0).hops().get(1);
        assertEquals(reason, hop.reason(), hop.reasons().toString());
        assertEquals(ROUTING_ONLY.equals(reason) ? ROUTING_ONLY : UNKNOWN, hop.ownVerdict());
    }

    private static PathResult run(TopologyGraph g, PathQuery query) {
        Policies policies = new Policies();
        policies.bind("dev-t04", checkPoint(List.of(cpAccess("r1", 1, "any", "any", "any", "Accept")), List.of(), "dev-t04"),
                cpDevice("dev-t04"));
        return PathEngine.analyze(g, policies, query, COMPUTED_AT);
    }

    private static List<String> devices(TopologyGraph g, PathResult.Branch branch) {
        return branch.hops().stream().map(h -> g.node(h.nodeId()).orElseThrow().members().get(0).deviceId()).toList();
    }

    private static TopologyGraph graph(String nextHop, Balancer... balancers) {
        return build(firewallJson(nextHop, null, null), LoadBalancerFixtures.source(balancers).load());
    }

    /** As {@link #graph(String, Balancer...)}, with one more firewall interface and one more route. */
    private static TopologyGraph graph(String extraInterface, String extraRoute, Balancer... balancers) {
        return build(firewallJson("192.0.2.3", extraInterface, extraRoute),
                LoadBalancerFixtures.source(balancers).load());
    }

    private static String firewallJson(String nextHop, String extraInterface, String extraRoute) {
        return """
                {"devices": [{"device_id": "dev-t04", "vendor": "check_point", "hostname": "FW-TANGO-04",
                 "run": {"run_id": "run-t04", "collected_at": "2026-11-04T06:00:00Z", "contexts": [{"context": "physical",
                   "interfaces": [%s
                     {"name": "eth1", "addresses": [{"address": "198.51.100.1/25", "role": "member"}]},
                     {"name": "eth2", "addresses": [{"address": "192.0.2.1/29", "role": "member"}]}],
                   "routes": [%s
                     {"destination": "198.51.100.0/25", "interface": "eth1", "protocol": "kernel", "kind": "CONNECTED", "active": true},
                     {"destination": "192.0.2.0/29", "interface": "eth2", "protocol": "kernel", "kind": "CONNECTED", "active": true},
                     %s]}]}}]}
                """.formatted(extraInterface == null ? "" : extraInterface + ",",
                extraRoute == null ? "" : extraRoute + ",", extraInterface == null
                        ? "{\"destination\": \"203.0.113.0/24\", \"next_hop\": \"" + nextHop
                                + "\", \"interface\": \"eth2\", \"protocol\": \"static\", \"kind\": \"IP\", \"active\": true}"
                        : "{\"destination\": \"203.0.113.0/24\", \"interface\": \"eth3\", \"protocol\": \"kernel\", "
                                + "\"kind\": \"CONNECTED\", \"active\": true}");
    }

    private static TopologyGraph build(String firewall,
            Optional<List<TopologyInput.LoadBalancerFacts>> balancers) {
        try {
            return TopologyBuilder.build(new TopologyInput("tps-lb", BUILT_AT,
                    TopologyFixtures.devices(new ObjectMapper().readTree(firewall)), List.of(), SALT, List.of(), Map.of(),
                    List.of(), List.of(), balancers));
        } catch (java.io.IOException e) {
            throw new java.io.UncheckedIOException(e);
        }
    }
}
