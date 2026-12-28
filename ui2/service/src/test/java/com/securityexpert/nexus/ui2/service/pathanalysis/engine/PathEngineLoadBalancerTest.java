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
import com.securityexpert.nexus.ui2.service.pathanalysis.query.PathResultView;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.LoadBalancerFixtures;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.LoadBalancerFixtures.Balancer;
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
 * Load balancers as nodes (load balancer path hop contract section 1). Synthetic estate, documentation addresses only:
 * FW-TANGO-04 (clients 198.51.100.0/24) -- 192.0.2.0/29 -- load balancer(s) -- servers 203.0.113.0/24. The firewall's
 * route points at the floating address 192.0.2.3.
 */
class PathEngineLoadBalancerTest {

    private static final PathQuery TO_SERVER = PathQuery.of("198.51.100.20", "203.0.113.10", "tcp", 443);
    private static final Instant READ_AT = Instant.parse("2026-11-04T06:30:00Z");

    @Test
    void aPacketThatReachesALoadBalancerEndsUnknownAndTheWalkShowsIt() {
        TopologyGraph g = graph("192.0.2.3", lb("dev-lb1", "LB-TANGO-01", 4));
        PathResult r = run(g, TO_SERVER);
        PathResult.Branch branch = r.branches().get(0);
        assertEquals(List.of("dev-t04", "dev-lb1"), devices(g, branch));
        PathResult.Hop hop = branch.hops().get(1);
        assertEquals("LOAD_BALANCER", hop.nodeKind());
        assertEquals(UNKNOWN, hop.ownVerdict());
        assertEquals(List.of(LB_RULES_NOT_EVALUATED), hop.reasons());
        assertEquals(List.of(LB_PAIR_SYNC_NOT_READ), hop.caveats(), "a single unit carries it too");
        assertTrue(hop.security().isEmpty() && hop.nat().isEmpty() && hop.route().isEmpty());
        assertTrue(hop.routingUnit().orElseThrow().paired().isEmpty());
        assertEquals(LB_RULES_NOT_EVALUATED, branch.termination());
        assertEquals(UNKNOWN, r.verdict());
    }

    @Test
    void aPairWithEqualAddressesIsAnsweredTogetherAndNamesBoth() {
        TopologyGraph g = graph("192.0.2.3", lb("dev-lb1", "LB-TANGO-01", 4), lb("dev-lb2", "LB-TANGO-02", 5));
        PathResult r = run(g, TO_SERVER);
        assertEquals(1, r.branches().size());
        PathResult.Hop hop = r.branches().get(0).hops().get(1);
        assertEquals(List.of(LB_RULES_NOT_EVALUATED), hop.reasons());
        assertEquals("LB-TANGO-01", hop.routingUnit().orElseThrow().name().orElseThrow());
        assertEquals("LB-TANGO-02", hop.routingUnit().orElseThrow().paired().orElseThrow().name().orElseThrow());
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
    void aPairThatWouldRouteDifferentlyIsUnknownForThatReason() {
        TopologyGraph g = graph("192.0.2.3", lb("dev-lb1", "LB-TANGO-01", 4),
                lb("dev-lb2", "LB-TANGO-02", 5).route("203.0.113.10/32", "192.0.2.1"));
        PathResult.Hop hop = run(g, TO_SERVER).branches().get(0).hops().get(1);
        assertEquals(List.of(LB_PAIR_DIFFERS, LB_RULES_NOT_EVALUATED), hop.reasons());
        assertEquals(UNKNOWN, hop.ownVerdict());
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
                .without(com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.Request.S7));
        PathResult r = run(g, TO_SERVER);
        assertEquals(List.of("dev-t04"), devices(g, r.branches().get(0)));
        assertEquals(UNKNOWN, r.verdict());
        assertEquals(Map.of("LB_CLASS_MISSING", 1), g.loadBalancerCounts().orElseThrow().notEntered());
    }

    @Test
    void aReadOlderThanADayIsStale() {
        TopologyGraph g = graph("192.0.2.3", lb("dev-lb1", "LB-TANGO-01", 4, READ_AT.minus(Duration.ofHours(30))));
        PathResult.Hop hop = run(g, TO_SERVER).branches().get(0).hops().get(1);
        assertEquals(List.of(TOPOLOGY_SOURCE_STALE, LB_RULES_NOT_EVALUATED), hop.reasons());
        assertEquals(TOPOLOGY_SOURCE_STALE, hop.reason());
    }

    @Test
    void aNetScalerHopSaysItsRoutesComeFromConfiguration() {
        TopologyGraph g = graph("192.0.2.4", Balancer.netscaler("dev-ns1", "LB-BRAVO-01", READ_AT)
                .snip("192.0.2.4/29", 0).snip("203.0.113.1/24", 0).route("0.0.0.0/0", "192.0.2.1"));
        PathResult.Hop hop = run(g, TO_SERVER).branches().get(0).hops().get(1);
        assertEquals(List.of(LB_PAIR_SYNC_NOT_READ, CONFIG_DERIVED), hop.caveats());
        assertEquals("td0", hop.routingTable().orElseThrow());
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
        return Balancer.f5(deviceId, name, readAt).self("192.0.2." + own + "/29", "no").self("192.0.2.3/29", "yes")
                .self("203.0.113.1/24", "yes").route("0.0.0.0/0", "192.0.2.1");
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
        String firewall = """
                {"devices": [{"device_id": "dev-t04", "vendor": "check_point", "hostname": "FW-TANGO-04",
                 "run": {"run_id": "run-t04", "collected_at": "2026-11-04T06:00:00Z", "contexts": [{"context": "physical",
                   "interfaces": [
                     {"name": "eth1", "addresses": [{"address": "198.51.100.1/25", "role": "member"}]},
                     {"name": "eth2", "addresses": [{"address": "192.0.2.1/29", "role": "member"}]}],
                   "routes": [
                     {"destination": "198.51.100.0/25", "interface": "eth1", "protocol": "kernel", "kind": "CONNECTED", "active": true},
                     {"destination": "192.0.2.0/29", "interface": "eth2", "protocol": "kernel", "kind": "CONNECTED", "active": true},
                     {"destination": "203.0.113.0/24", "next_hop": "%s", "interface": "eth2", "protocol": "static", "kind": "IP", "active": true}]}]}}]}
                """.formatted(nextHop);
        try {
            return TopologyBuilder.build(new TopologyInput("tps-lb", BUILT_AT,
                    TopologyFixtures.devices(new ObjectMapper().readTree(firewall)), List.of(), SALT, List.of(), Map.of(),
                    List.of(), List.of(), LoadBalancerFixtures.source(balancers).load()));
        } catch (java.io.IOException e) {
            throw new java.io.UncheckedIOException(e);
        }
    }
}
