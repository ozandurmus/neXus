package com.securityexpert.nexus.ui2.service.pathanalysis.topology;

import static com.securityexpert.nexus.ui2.service.pathanalysis.topology.LoadBalancerFixtures.source;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoInteractions;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.device.DeviceDeclaredNameRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.device.inventory.DeviceInventoryRepository;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryRoute;
import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.Request;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.LoadBalancerFixtures.Balancer;

/** The stored BIG-IP and NetScaler reads as topology input, and the server setting that keeps them off. Synthetic data only. */
class StoredLoadBalancerTopologySourceTest {

    private static final Instant OLDER = Instant.parse("2026-11-03T06:00:00Z");
    private static final Instant NEWER = Instant.parse("2026-11-04T06:00:00Z");

    private static TopologyInput.LoadBalancerFacts only(Balancer unit) {
        List<TopologyInput.LoadBalancerFacts> facts = source(unit).load().orElseThrow();
        assertEquals(1, facts.size());
        return facts.get(0);
    }

    @Test
    void aBigIpHoldsItsSelfAddressesItsConnectedNetworksAndItsDeviceRoutes() {
        Balancer unit = Balancer.f5("dev-lb1", "LB-TANGO-01", NEWER).read(Request.S4, OLDER, 3)
                .self("192.0.2.4/29", "no").self("192.0.2.3/29", "yes").self(null, "no")
                .route("0.0.0.0/0", "192.0.2.1")
                // The device's own entry for a connected network and the loopback say nothing more.
                .route("192.0.2.0/29", "UNKNOWN", null, 0).route("127.1.1.0/24", "192.0.2.1")
                .route("198.51.100.128/25", "POOL", null, 0).route("203.0.113.0/24", "DISCARD", null, 0)
                .route(null, "IP", "192.0.2.2", 0);
        TopologyInput.LoadBalancerFacts facts = only(unit);

        assertEquals(Optional.empty(), facts.notEntered());
        assertEquals(Optional.of("LB-TANGO-01"), facts.name());
        assertEquals(Optional.of(OLDER), facts.evidenceAt(), "the age is that of the oldest class used");
        TopologyInput.LoadBalancerContext context = facts.contexts().get(0);
        assertEquals("rd0", context.context().context());
        assertEquals(List.of("192.0.2.4/29", "192.0.2.3/29"), context.context().interfaces().get(0).addresses().stream()
                .map(a -> a.address()).toList());
        assertEquals(Set.of(), context.sharedAddresses(), "one self address is unreadable: no partner can be judged");
        assertFalse(context.configDerivedRoutes());
        assertEquals(List.of("192.0.2.0/29|CONNECTED", "0.0.0.0/0|IP", "198.51.100.128/25|", "203.0.113.0/24|DISCARD",
                "UNKNOWN|IP"), context.context().routes().stream()
                        .map(r -> r.destination() + "|" + r.nextHopKind().orElse("")).toList());
    }

    @Test
    void floatingAddressesAreSharedAndConfiguredRoutesServeOnlyWithoutTheDeviceTable() {
        Balancer unit = Balancer.f5("dev-lb1", "LB-TANGO-01", NEWER).without(Request.S6).read(Request.S5, NEWER, 1)
                .self("192.0.2.4/29", "no").self("192.0.2.3/29", "yes").route("0.0.0.0/0", "192.0.2.1");
        TopologyInput.LoadBalancerContext context = only(unit).contexts().get(0);
        assertEquals(Set.of("192.0.2.3"), context.sharedAddresses());
        assertTrue(context.configDerivedRoutes());
    }

    @Test
    void aNetScalerHasOneContextPerTrafficDomainFromConfiguration() {
        Balancer unit = Balancer.netscaler("dev-ns1", "LB-BRAVO-01", NEWER).snip("192.0.2.4/29", 0)
                .snip("192.0.2.12/29", 7).route("0.0.0.0/0", "IP", "192.0.2.1", 0)
                .route("192.0.2.0/29", "IP", "192.0.2.4", 0);
        List<TopologyInput.LoadBalancerContext> contexts = only(unit).contexts();
        assertEquals(List.of("td0", "td7"), contexts.stream().map(c -> c.context().context()).toList());
        assertEquals(Set.of("192.0.2.4"), contexts.get(0).sharedAddresses());
        assertTrue(contexts.get(0).configDerivedRoutes());
        assertEquals(List.of(InventoryRoute.PROTOCOL_CONNECTED, "static"),
                contexts.get(0).context().routes().stream().map(InventoryRoute::protocol).toList(),
                "the own entry for the connected network is not a second route");
    }

    @Test
    void aUnitThatIsNotProvenIsCountedWithItsReasonAndNeverGuessed() {
        Map<Balancer, TopologyInput.LoadBalancerRefusal> cases = new java.util.LinkedHashMap<>();
        cases.put(Balancer.f5("a", "LB-A", NEWER).neverRead(), TopologyInput.LoadBalancerRefusal.LB_NEVER_READ);
        cases.put(Balancer.f5("b", "LB-B", NEWER).without(Request.S7), TopologyInput.LoadBalancerRefusal.LB_CLASS_MISSING);
        cases.put(Balancer.f5("c", "LB-C", NEWER).read(Request.S2, NEWER, 2),
                TopologyInput.LoadBalancerRefusal.LB_CONTEXT_UNPROVEN);
        cases.put(Balancer.f5("d", "LB-D", NEWER).routeDomain(5), TopologyInput.LoadBalancerRefusal.LB_CONTEXT_UNPROVEN);
        cases.put(Balancer.netscaler("e", "LB-E", NEWER).snip("192.0.2.4/29", 0).clusterAddress("yes"),
                TopologyInput.LoadBalancerRefusal.LB_CONTEXT_UNPROVEN);
        cases.put(Balancer.netscaler("f", "LB-F", NEWER).snip("192.0.2.4/29", null),
                TopologyInput.LoadBalancerRefusal.LB_CONTEXT_UNPROVEN);
        cases.forEach((unit, why) -> {
            TopologyInput.LoadBalancerFacts facts = only(unit);
            assertEquals(Optional.of(why), facts.notEntered(), facts.deviceId());
            assertEquals(List.of(), facts.contexts());
        });
        assertEquals(List.of("S4", "S5_OR_S6"),
                only(Balancer.f5("g", "LB-G", NEWER).without(Request.S4).without(Request.S6)).missingClasses());
        assertEquals(List.of("N13a"),
                only(Balancer.netscaler("h", "LB-H", NEWER).without(Request.N13a)).missingClasses());
        assertEquals(List.of(), source(Balancer.f5("i", "LB-I", NEWER).draft()).load().orElseThrow());
    }

    @Test
    void theLiveFingerprintSeesTheSameReadsAsTheBuild() {
        var source = source(Balancer.f5("dev-lb1", "LB-TANGO-01", NEWER).self("192.0.2.4/29", "no"),
                Balancer.f5("dev-lb2", "LB-TANGO-02", NEWER).without(Request.S7),
                Balancer.f5("dev-lb3", "LB-TANGO-03", NEWER).neverRead());
        assertEquals(Set.of("dev-lb1", "dev-lb2"), source.stamps().keySet());

        var service = service(source);
        var rebuilt = service.rebuild("synthetic-actor");
        assertEquals(rebuilt.graph().fingerprints().inventory(), service.liveInventoryFingerprint());
        assertEquals(1, rebuilt.graph().nodes().stream()
                .filter(n -> n.kind() == TopologyGraph.NodeKind.LOAD_BALANCER).count());
        var counts = rebuilt.graph().loadBalancerCounts().orElseThrow();
        assertEquals(1, counts.entered());
        assertEquals(Map.of("LB_CLASS_MISSING", 1, "LB_NEVER_READ", 1), counts.notEntered());
        assertEquals(Map.of("S7", 1), counts.missingClasses());
        @SuppressWarnings("unchecked")
        Map<String, Object> shown = (Map<String, Object>) TopologyView.map(Optional.of(rebuilt.graph())).get("counts");
        assertTrue(shown.containsKey("load_balancers"));
    }

    @Test
    void switchedOffNothingIsReadAndTheBodiesAreWhatTheyWere() {
        DeviceRepository devices = mock(DeviceRepository.class);
        DeviceDeclaredNameRepository declared = mock(DeviceDeclaredNameRepository.class);
        TransactionBoundary transactions = mock(TransactionBoundary.class);
        LoadBalancerTopologySource off = new TopologyConfiguration()
                .loadBalancerTopologySource(false, devices, declared, transactions);
        assertSame(LoadBalancerTopologySource.NONE, off);
        assertEquals(Optional.empty(), off.load());
        assertEquals(Map.of(), off.stamps());
        verifyNoInteractions(devices, declared, transactions);

        TopologyGraph graph = service(off).rebuild("synthetic-actor").graph();
        assertEquals(Optional.empty(), graph.loadBalancerCounts());
        assertFalse(TopologyView.map(Optional.of(graph)).toString().contains("load_balancers"));
    }

    private static TopologyService service(LoadBalancerTopologySource source) {
        return new TopologyService(mock(DeviceRepository.class), mock(DeviceInventoryRepository.class),
                new InMemoryTopologyRepository(), Clock.fixed(NEWER, ZoneOffset.UTC), ManagementVsSource.NONE,
                InterfaceNameSource.NONE, SwitchTopologySource.NONE, FabricTopologySource.NONE, Set.of(), source);
    }
}
