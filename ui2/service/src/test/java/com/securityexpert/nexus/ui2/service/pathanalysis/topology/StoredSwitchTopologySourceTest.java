package com.securityexpert.nexus.ui2.service.pathanalysis.topology;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.device.DeviceDeclaredNameRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceSummaryRecord;
import com.securityexpert.nexus.ui2.persistence.device.inventory.DeviceInventoryRepository;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryAddress;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryContext;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryInterface;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryRoute;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryRun;
import com.securityexpert.nexus.ui2.persistence.device.switchread.SwitchReadRepository;
import com.securityexpert.nexus.ui2.persistence.device.switchread.SwitchReadRepository.ClassRead;
import com.securityexpert.nexus.ui2.platform.DeviceEnrollmentState;
import com.securityexpert.nexus.ui2.testsupport.TestTimeouts;

/** The stored switch read as topology input, and the server setting that keeps it off. Synthetic data only. */
class StoredSwitchTopologySourceTest {

    private static final Instant OLDER = Instant.parse("2026-11-03T06:00:00Z");
    private static final Instant NEWER = Instant.parse("2026-11-04T06:00:00Z");

    private final DeviceRepository devices = mock(DeviceRepository.class);
    private final DeviceDeclaredNameRepository declared = mock(DeviceDeclaredNameRepository.class);
    private final DeviceInventoryRepository inventory = mock(DeviceInventoryRepository.class);
    private final SwitchReadRepository reads = mock(SwitchReadRepository.class);

    private static DeviceSummaryRecord generic(String id, String vendor) {
        return new DeviceSummaryRecord(id, "generic", vendor, DeviceEnrollmentState.ENROLLED, Optional.empty(),
                Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty(),
                Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty());
    }

    @Test
    void eachClassComesFromTheNewestRunThatReadItAndASwitchWithoutRoutesIsLeftOut() {
        when(devices.listGeneric()).thenReturn(List.of(generic("dev-sw1", TopologyInput.VENDOR_CISCO_NXOS),
                generic("dev-sw2", TopologyInput.VENDOR_CISCO_NXOS), generic("dev-lb1", "f5")));
        when(declared.findAll()).thenReturn(Map.of("dev-sw1",
                new DeviceDeclaredNameRepository.DeclaredName("dev-sw1", "SW-ALPHA", "operator")));
        // Interfaces were last read in an older run than the routes; dev-sw2's routes were never read.
        when(reads.latestClassReads(anyList(), anyList())).thenReturn(Map.of(
                "dev-sw1", Map.of("N5", new ClassRead("read-1", Optional.of("inv-1"), OLDER, 0),
                        "N6", new ClassRead("read-2", Optional.of("inv-2"), NEWER, 0),
                        "N10", new ClassRead("read-2", Optional.of("inv-2"), NEWER, 0)),
                "dev-sw2", Map.of("N5", new ClassRead("read-3", Optional.of("inv-3"), NEWER, 0))));
        InventoryInterface svi = new InventoryInterface("if-1", "Vlan10", Optional.empty(), InventoryInterface.KIND_VLAN,
                InventoryInterface.STATE_UP, List.of(), Optional.empty(), Optional.empty(), Optional.empty(),
                Optional.of("default"), Optional.empty());
        InventoryRoute route = new InventoryRoute("r-1", "203.0.113.0/24", Optional.of("192.0.2.1"), Optional.empty(),
                InventoryRoute.PROTOCOL_STATIC, Optional.empty(), Optional.of(true), Optional.of(false), Optional.empty(),
                Optional.of(InventoryRoute.NEXT_HOP_IP));
        when(inventory.findRun("inv-1")).thenReturn(Optional.of(run("inv-1", new InventoryContext("default",
                List.of(svi), List.of()))));
        when(inventory.findRun("inv-2")).thenReturn(Optional.of(run("inv-2", new InventoryContext("default",
                List.of(), List.of(route)))));
        when(reads.features("read-2")).thenReturn(List.of(new SwitchReadRepository.Feature("hsrp", "enabled"),
                new SwitchReadRepository.Feature("nat", "enabled")));
        when(reads.routeSources("inv-2")).thenReturn(Map.of("r-1", "static"));

        var source = new StoredSwitchTopologySource(devices, declared, inventory, reads);
        List<TopologyInput.SwitchFacts> facts = source.load();

        assertEquals(1, facts.size());
        TopologyInput.SwitchFacts sw = facts.get(0);
        assertEquals(Optional.of("SW-ALPHA"), sw.name());
        assertEquals(OLDER, sw.evidenceAt(), "the age is that of the oldest class used");
        assertEquals(List.of(new InventoryContext("default", List.of(svi), List.of(route))), sw.contexts());
        assertEquals(Map.of("r-1", "static"), sw.routeSources());
        assertEquals(Set.of(TopologyGraph.NodeFlag.SWITCH_HSRP_NOT_READ, TopologyGraph.NodeFlag.SWITCH_NAT_PRESENT),
                sw.flags());
        assertEquals(Map.of("dev-sw1", sw.stamp()), source.stamps(), "the live fingerprint sees the same reads");

        // The same stamps give the live check and the build one fingerprint, so no endless automatic rebuild.
        var service = new TopologyService(devices, inventory, new InMemoryTopologyRepository(),
                Clock.fixed(NEWER, ZoneOffset.UTC), ManagementVsSource.NONE, InterfaceNameSource.NONE, source);
        var rebuilt = service.rebuild("synthetic-actor");
        assertEquals(rebuilt.graph().fingerprints().inventory(), service.liveInventoryFingerprint());
        assertEquals(1, rebuilt.graph().nodes().stream().filter(n -> n.kind() == TopologyGraph.NodeKind.ROUTER).count());
    }

    @Test
    void aNotApplicableHsrpReadIsNoGroupAndNotUnreadWhileTheFeatureIsStillOff() {
        when(devices.listGeneric()).thenReturn(List.of(generic("dev-sw1", TopologyInput.VENDOR_CISCO_NXOS)));
        when(declared.findAll()).thenReturn(Map.of());
        when(reads.latestClassReads(anyList(), anyList())).thenReturn(Map.of("dev-sw1", Map.of(
                "N5", new ClassRead("read-1", Optional.empty(), NEWER, 0),
                "N6", new ClassRead("read-1", Optional.empty(), NEWER, 0),
                "N7", new ClassRead("read-1", Optional.empty(), NEWER, 0, true),
                "N10", new ClassRead("read-1", Optional.empty(), NEWER, 0))));
        var source = new StoredSwitchTopologySource(devices, declared, inventory, reads);

        when(reads.features("read-1")).thenReturn(List.of(new SwitchReadRepository.Feature("hsrp", "disabled")));
        assertEquals(Set.of(), source.load().get(0).flags());
        assertEquals(List.of(), source.load().get(0).hsrp());

        // A later features read finds HSRP on: the old "not in use" no longer answers.
        when(reads.features("read-1")).thenReturn(List.of(new SwitchReadRepository.Feature("hsrp", "enabled")));
        assertEquals(Set.of(TopologyGraph.NodeFlag.SWITCH_HSRP_NOT_READ), source.load().get(0).flags());
    }

    @Test
    void aRouterWithACompleteReadIsASourceAndOneWithAClassMissingIsNot() {
        when(devices.listGeneric()).thenReturn(List.of(generic("dev-rt1", TopologyInput.VENDOR_CISCO_IOSXR),
                generic("dev-rt2", TopologyInput.VENDOR_CISCO_IOS)));
        when(declared.findAll()).thenReturn(Map.of());
        // dev-rt1's interfaces and other tables were last read in an older run; dev-rt2's other tables were never read.
        when(reads.latestClassReads(anyList(), anyList())).thenReturn(Map.of(
                "dev-rt1", Map.of("N5", new ClassRead("read-1", Optional.of("inv-1"), OLDER, 0),
                        "N6", new ClassRead("read-2", Optional.of("inv-2"), NEWER, 0),
                        "N7", new ClassRead("read-2", Optional.of("inv-2"), NEWER, 0),
                        "N8", new ClassRead("read-1", Optional.of("inv-1"), OLDER, 0)),
                "dev-rt2", Map.of("N5", new ClassRead("read-3", Optional.of("inv-3"), NEWER, 0),
                        "N6", new ClassRead("read-3", Optional.of("inv-3"), NEWER, 0),
                        "N7", new ClassRead("read-3", Optional.of("inv-3"), NEWER, 0))));
        InventoryInterface uplink = port("if-1", "GigabitEthernet0/0/0/1", "default", "192.0.2.2/29");
        InventoryInterface management = port("if-2", "GigabitEthernet0", "Mgmt-intf", "198.51.100.2/24");
        // Each stored run holds both route classes: only the class's own tables are taken from it.
        when(inventory.findRun("inv-1")).thenReturn(Optional.of(run("inv-1",
                new InventoryContext("default", List.of(uplink), List.of(to("old-default", "203.0.113.0/26"))),
                new InventoryContext("Mgmt-intf", List.of(management), List.of(to("r-m", "0.0.0.0/0"))),
                new InventoryContext("BLUE", List.of(), List.of(to("r-blue", "203.0.113.128/25"))))));
        when(inventory.findRun("inv-2")).thenReturn(Optional.of(run("inv-2",
                new InventoryContext("default", List.of(), List.of(to("r-1", "203.0.113.0/25"))),
                new InventoryContext("BLUE", List.of(), List.of(to("new-blue", "203.0.113.192/26"))))));
        when(reads.hsrpGroups("read-2")).thenReturn(List.of(
                gateway("GigabitEthernet0/0/0/1", 1, "active", "192.0.2.1", SwitchReadRepository.HsrpGroup.HSRP),
                gateway("GigabitEthernet0/0/0/1", 2, "master", "192.0.2.3", SwitchReadRepository.HsrpGroup.VRRP),
                gateway("GigabitEthernet0/0/0/1", 3, "backup", "192.0.2.4", SwitchReadRepository.HsrpGroup.VRRP)));

        var source = new StoredSwitchTopologySource(devices, declared, inventory, reads);
        List<TopologyInput.SwitchFacts> facts = source.load();

        assertEquals(1, facts.size());
        TopologyInput.SwitchFacts router = facts.get(0);
        assertEquals(TopologyInput.VENDOR_CISCO_IOSXR, router.vendor());
        assertEquals(OLDER, router.evidenceAt());
        assertEquals(Set.of(), router.flags(), "a router reads no features: no switch feature flag");
        assertEquals(List.of("r-1", "r-blue", "r-m"), router.contexts().stream().flatMap(c -> c.routes().stream())
                .map(InventoryRoute::routeId).sorted().toList());
        assertEquals(List.of("active", "active", "standby"),
                router.hsrp().stream().map(TopologyInput.HsrpGroup::state).toList(), "VRRP master holds the address");
        assertEquals(Map.of("dev-rt1", router.stamp()), source.stamps());

        var service = new TopologyService(devices, inventory, new InMemoryTopologyRepository(),
                Clock.fixed(NEWER, ZoneOffset.UTC), ManagementVsSource.NONE, InterfaceNameSource.NONE, source);
        var rebuilt = service.rebuild("synthetic-actor");
        assertEquals(rebuilt.graph().fingerprints().inventory(), service.liveInventoryFingerprint());
        var nodes = rebuilt.graph().nodes().stream().filter(n -> n.kind() == TopologyGraph.NodeKind.ROUTER).toList();
        assertEquals(List.of("BLUE", "default"),
                nodes.stream().map(n -> n.routingTable().orElseThrow()).sorted().toList(),
                "the built-in management VRF never enters");
        assertEquals(Set.of(TopologyInput.VENDOR_CISCO_IOSXR),
                nodes.stream().map(TopologyGraph.Node::vendor).collect(java.util.stream.Collectors.toSet()));
    }

    /** Eight routers at the largest table measured stay far inside the input ceiling and build in bounded time. */
    @Test
    void routersWithTheLargestMeasuredTablesStayInsideTheBuildBound() {
        int routers = 8;
        int routesEach = 12_514;
        int interfacesEach = 200;
        List<DeviceSummaryRecord> listed = new ArrayList<>();
        Map<String, Map<String, ClassRead>> classReads = new HashMap<>();
        for (int r = 0; r < routers; r++) {
            String id = "dev-rt" + r;
            listed.add(generic(id, TopologyInput.VENDOR_CISCO_IOSXR));
            ClassRead read = new ClassRead("read-" + r, Optional.of("inv-" + r), NEWER, 0);
            classReads.put(id, Map.of("N5", read, "N6", read, "N7", read, "N8", read));
            List<InventoryInterface> ports = new ArrayList<>();
            for (int i = 0; i < interfacesEach; i++) {
                ports.add(port(id + "-if" + i, "GigabitEthernet0/0/0/" + i, "default",
                        "10." + i + ".0." + (r + 1) + "/24"));
            }
            List<InventoryRoute> routes = new ArrayList<>();
            for (int i = 0; i < routesEach; i++) {
                // The next hop is the next router on one of the shared networks.
                routes.add(to(id + "-r" + i, "172." + (16 + i / 65_536) + "." + (i / 256 % 256) + "." + (i % 256) + "/32",
                        "10." + (i % interfacesEach) + ".0." + ((r + 1) % routers + 1),
                        "GigabitEthernet0/0/0/" + (i % interfacesEach)));
            }
            when(inventory.findRun("inv-" + r)).thenReturn(Optional.of(run("inv-" + r,
                    new InventoryContext("default", ports, routes))));
        }
        when(devices.listGeneric()).thenReturn(listed);
        when(declared.findAll()).thenReturn(Map.of());
        when(reads.latestClassReads(anyList(), anyList())).thenReturn(classReads);
        var source = new StoredSwitchTopologySource(devices, declared, inventory, reads);
        long rows = (long) routers * (routesEach + 2L * interfacesEach);
        assertTrue(rows < TopologyService.MAX_INPUT_ROWS / 10, "input rows " + rows);
        var service = new TopologyService(devices, inventory, new InMemoryTopologyRepository(),
                Clock.fixed(NEWER, ZoneOffset.UTC), ManagementVsSource.NONE, InterfaceNameSource.NONE, source);

        var rebuilt = assertTimeoutPreemptively(TestTimeouts.scaled(Duration.ofSeconds(60)),
                () -> service.rebuild("synthetic-actor"));

        var nodes = rebuilt.graph().nodes().stream().filter(n -> n.kind() == TopologyGraph.NodeKind.ROUTER).toList();
        assertEquals(routers, nodes.size());
        assertTrue(nodes.stream().allMatch(n -> n.routes().size() == routesEach));
    }

    private static InventoryInterface port(String id, String name, String vrf, String address) {
        return new InventoryInterface(id, name, Optional.empty(), InventoryInterface.KIND_PHYSICAL,
                InventoryInterface.STATE_UP, List.of(new InventoryAddress(id + "-a", address,
                        InventoryAddress.FAMILY_IPV4, InventoryAddress.ROLE_MEMBER)),
                Optional.empty(), Optional.empty(), Optional.empty(), Optional.of(vrf), Optional.empty());
    }

    private static InventoryRoute to(String id, String destination) {
        return to(id, destination, "192.0.2.1", "GigabitEthernet0/0/0/1");
    }

    private static InventoryRoute to(String id, String destination, String nextHop, String interfaceName) {
        return new InventoryRoute(id, destination, Optional.of(nextHop), Optional.of(interfaceName),
                InventoryRoute.PROTOCOL_STATIC, Optional.empty(), Optional.of(true), Optional.of(false), Optional.empty(),
                Optional.of(InventoryRoute.NEXT_HOP_IP));
    }

    private static SwitchReadRepository.HsrpGroup gateway(String port, int group, String state, String virtual,
            String protocol) {
        return new SwitchReadRepository.HsrpGroup(port, group, false, Optional.empty(), null, state,
                Optional.of(virtual), protocol);
    }

    private static InventoryRun run(String runId, InventoryContext... contexts) {
        return new InventoryRun(runId, "dev-rt", "job-" + runId, NEWER, contexts.length, List.of(contexts));
    }

    @Test
    void withTheSettingOffNothingIsReadAtAll() {
        TransactionBoundary transactions = mock(TransactionBoundary.class);
        SwitchTopologySource off = new TopologyConfiguration().switchTopologySource(false, devices, declared, inventory,
                transactions);
        assertSame(SwitchTopologySource.NONE, off);
        assertEquals(List.of(), off.load());
        assertEquals(Map.of(), off.stamps());
        verifyNoInteractions(devices, declared, inventory, transactions);
    }

}
