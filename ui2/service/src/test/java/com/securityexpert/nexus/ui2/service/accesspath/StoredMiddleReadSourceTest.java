package com.securityexpert.nexus.ui2.service.accesspath;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.accesspath.AccessPathStore;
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
import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository;
import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.ClassCount;
import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.Request;
import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.Snapshot;
import com.securityexpert.nexus.ui2.platform.DeviceEnrollmentState;
import com.securityexpert.nexus.ui2.service.pathanalysis.query.PathFirewallRules;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.Ipv4Prefix;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyGraph;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;

/** What the stored switch, APIC and NetScaler reads say a device holds itself. Synthetic data only. */
class StoredMiddleReadSourceTest {

    private static final Instant OLDER = Instant.parse("2026-12-23T06:00:00Z");
    private static final Instant NEWER = Instant.parse("2026-12-24T06:00:00Z");

    private final DeviceRepository devices = mock(DeviceRepository.class);
    private final DeviceDeclaredNameRepository declared = mock(DeviceDeclaredNameRepository.class);
    private final DeviceInventoryRepository inventory = mock(DeviceInventoryRepository.class);
    private final SwitchReadRepository switches = mock(SwitchReadRepository.class);
    private final TopologySourceRepository sources = mock(TopologySourceRepository.class);
    private final StoredMiddleReadSource source = new StoredMiddleReadSource(devices, declared, inventory, switches,
            sources);

    private static DeviceSummaryRecord generic(String id, String vendor, DeviceEnrollmentState state) {
        return new DeviceSummaryRecord(id, "generic", vendor, state, Optional.empty(), Optional.empty(), Optional.empty(),
                Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty(),
                Optional.empty(), Optional.empty(), Optional.empty());
    }

    private void listed(DeviceSummaryRecord... records) {
        when(devices.listGeneric()).thenReturn(List.of(records));
        when(declared.findAll()).thenReturn(Map.of());
    }

    private static InventoryInterface port(String name, String state, String address) {
        return new InventoryInterface("if-" + name, name, Optional.empty(), InventoryInterface.KIND_VLAN, state,
                List.of(new InventoryAddress("ad-" + name, address, InventoryAddress.FAMILY_IPV4,
                        InventoryAddress.ROLE_MEMBER)), Optional.empty());
    }

    private static SwitchReadRepository.HsrpGroup hsrp(String port, int group, boolean ipv6, String virtual) {
        return new SwitchReadRepository.HsrpGroup(port, group, ipv6, Optional.empty(), false, "active",
                Optional.of(virtual));
    }

    private static MiddleReadSource.Held held(String address, Integer group) {
        return new MiddleReadSource.Held(Ipv4Prefix.parseHost(address).orElseThrow(), group);
    }

    @Test
    void aSwitchHoldsItsInterfaceAddressesAndHsrpVirtualAddressesOfInterfacesThatAreNotDown() {
        listed(generic("dev-sw", "cisco_nxos", DeviceEnrollmentState.ENROLLED),
                generic("dev-draft", "cisco_nxos", DeviceEnrollmentState.DRAFT),
                generic("dev-other", "f5", DeviceEnrollmentState.ENROLLED));
        when(switches.latestClassReads(anyList(), anyList())).thenReturn(Map.of("dev-sw", Map.of(
                "N5", new ClassRead("read-1", Optional.of("inv-1"), OLDER, 0),
                "N7", new ClassRead("read-2", Optional.empty(), NEWER, 0))));
        when(inventory.findRun("inv-1")).thenReturn(Optional.of(new InventoryRun("inv-1", "dev-sw", "job-1", OLDER, 1,
                List.of(new InventoryContext("default", List.of(
                        port("Vlan10", InventoryInterface.STATE_UP, "192.0.2.2/24"),
                        port("Vlan20", InventoryInterface.STATE_DOWN, "198.51.100.2/24")), List.of())))));
        when(switches.hsrpGroups("read-2")).thenReturn(List.of(hsrp("Vlan10", 10, false, "192.0.2.1"),
                hsrp("Vlan20", 20, false, "198.51.100.1"), hsrp("Vlan10", 11, true, "192.0.2.9")));

        assertEquals(List.of(new MiddleReadSource.Read("dev-sw", "switch", "cisco_nxos", Optional.empty(), OLDER,
                List.of(held("192.0.2.2/24", null), held("192.0.2.1/24", 10)))), source.load());
    }

    @Test
    void aRouterHoldsItsAddressesAndGatewayGroupsAndSendsByBothRouteClasses() {
        listed(generic("dev-rt", "cisco_iosxr", DeviceEnrollmentState.ENROLLED));
        when(switches.latestClassReads(anyList(), anyList())).thenReturn(Map.of("dev-rt", Map.of(
                "N5", new ClassRead("read-1", Optional.of("inv-1"), NEWER, 0),
                "N6", new ClassRead("read-1", Optional.of("inv-1"), NEWER, 0),
                "N7", new ClassRead("read-1", Optional.of("inv-1"), NEWER, 0),
                "N8", new ClassRead("read-2", Optional.of("inv-2"), OLDER, 0))));
        when(inventory.findRun("inv-1")).thenReturn(Optional.of(new InventoryRun("inv-1", "dev-rt", "job-1", NEWER, 1,
                List.of(new InventoryContext("default", List.of(
                        port("BVI10", InventoryInterface.STATE_UP, "192.0.2.2/24")),
                        List.of(defaultVia("r-1", "192.0.2.9")))))));
        when(inventory.findRun("inv-2")).thenReturn(Optional.of(new InventoryRun("inv-2", "dev-rt", "job-2", OLDER, 1,
                List.of(new InventoryContext("BLUE", List.of(), List.of(defaultVia("r-2", "198.51.100.9")))))));
        when(switches.hsrpGroups("read-1")).thenReturn(List.of(new SwitchReadRepository.HsrpGroup("BVI10", 7, false,
                Optional.empty(), null, "master", Optional.of("192.0.2.1"), SwitchReadRepository.HsrpGroup.VRRP)));

        assertEquals(List.of(new MiddleReadSource.Read("dev-rt", "router", "cisco_iosxr", Optional.empty(), OLDER,
                List.of(held("192.0.2.2/24", null), held("192.0.2.1/24", 7)),
                List.of(new MiddleReadSource.NextHop("192.0.2.9", true),
                        new MiddleReadSource.NextHop("198.51.100.9", true)), 0)), source.load());
    }

    private static InventoryRoute defaultVia(String id, String nextHop) {
        return new InventoryRoute(id, "0.0.0.0/0", Optional.of(nextHop), Optional.empty(), "static", Optional.empty());
    }

    @Test
    void aFabricHoldsItsRoutedSubnetGatewaysAndL3OutAddressesAndABalancerItsOwnAddresses() {
        listed(generic("dev-apic", "cisco_apic", DeviceEnrollmentState.ENROLLED),
                generic("dev-ns", "citrix_adc", DeviceEnrollmentState.ENROLLED),
                generic("dev-unread", "citrix_adc", DeviceEnrollmentState.ENROLLED));
        Map<String, String> external = new HashMap<>(Map.of("owner_kind", "EXTERNAL_EPG", "owner_key", "ext",
                "network", "203.0.113.0/24"));
        external.put("gateway", null);
        when(sources.read("dev-apic")).thenReturn(new Snapshot(
                Map.of(Request.A2, new TopologySourceRepository.ClassRead("run-1", NEWER, 2),
                        Request.A6, new TopologySourceRepository.ClassRead("run-1", OLDER, 1)),
                Map.of("ts_aci_object", List.of(
                        Map.of("kind", "BD", "object_key", "bd1", "unicast_routing", "yes"),
                        Map.of("kind", "BD", "object_key", "bd2", "unicast_routing", "no"),
                        Map.of("kind", "EPG", "object_key", "epg", "parent_key", "bd1")),
                        "ts_aci_subnet", List.of(
                                // As the collector writes it: the gateway bare, the length with the network.
                                Map.of("owner_kind", "BD", "owner_key", "bd1", "network", "192.0.2.0/24",
                                        "gateway", "192.0.2.1"),
                                Map.of("owner_kind", "BD", "owner_key", "bd2", "network", "192.0.2.64/26",
                                        "gateway", "192.0.2.65"),
                                Map.of("owner_kind", "EPG", "owner_key", "epg", "network", "192.0.2.128/25",
                                        "gateway", "192.0.2.129"),
                                external),
                        "ts_address", List.of(Map.of("role", "ACI_L3OUT_IF", "address", "198.51.100.5/29")))));
        when(sources.read("dev-ns")).thenReturn(new Snapshot(
                Map.of(Request.N5, new TopologySourceRepository.ClassRead("run-2", NEWER, 3)),
                Map.of("ts_address", List.of(Map.of("role", "LB_SNIP", "address", "198.51.100.10/24"),
                        Map.of("role", "LB_VIP", "address", "203.0.113.10"),
                        Map.of("role", "LB_VLAN_BINDING", "address", "198.51.100.11/24")))));
        when(sources.read("dev-unread")).thenReturn(new Snapshot(Map.of(), Map.of()));

        List<MiddleReadSource.Read> reads = source.load();
        assertEquals(List.of(
                new MiddleReadSource.Read("dev-apic", "aci", "cisco_apic", Optional.empty(), OLDER,
                        List.of(held("192.0.2.1/24", null), held("192.0.2.129/25", null),
                                held("198.51.100.5/29", null))),
                new MiddleReadSource.Read("dev-ns", "load_balancer", "citrix_adc", Optional.empty(), NEWER,
                        List.of(held("198.51.100.10/24", null), service("203.0.113.10")))), reads);
    }

    private static MiddleReadSource.Held service(String address) {
        return new MiddleReadSource.Held(Ipv4Prefix.parseHost(address).orElseThrow(), null, false, true);
    }

    private static Map<String, String> row(String... pairs) {
        Map<String, String> out = new HashMap<>();
        for (int i = 0; i < pairs.length; i += 2) {
            out.put(pairs[i], pairs[i + 1]);
        }
        return out;
    }

    @Test
    void anF5HoldsItsSelfAndVirtualServerAddressesOfTheDefaultRouteDomainAndItsNextHops() {
        listed(generic("dev-f5", "f5_bigip", DeviceEnrollmentState.ENROLLED));
        when(sources.read("dev-f5")).thenReturn(new Snapshot(
                Map.of(Request.S4, new TopologySourceRepository.ClassRead("run-1", NEWER, 4),
                        Request.S6, new TopologySourceRepository.ClassRead("run-0", OLDER, 3)),
                Map.of("ts_address", List.of(
                        row("role", "LB_SELF", "address", "192.0.2.5/24", "td", "0", "floating", "no"),
                        row("role", "LB_SELF", "address", "192.0.2.4/24", "floating", "yes"),
                        row("role", "LB_SELF", "address", "198.51.100.5/24", "td", "2", "floating", "no"),
                        row("role", "LB_SELF", "address", null, "floating", "no")),
                        "ts_virtual_server", List.of(row("address", "203.0.113.10", "td", "0"),
                                row("address", "0.0.0.0"), row("address", "203.0.113.11", "td", "2")),
                        "ts_route", List.of(
                                row("destination", "0.0.0.0/0", "next_hop_kind", "IP", "next_hop", "192.0.2.1"),
                                row("destination", "203.0.113.0/24", "next_hop_kind", "IP", "next_hop", "192.0.2.1"),
                                row("destination", "198.51.100.0/24", "next_hop_kind", "IP", "next_hop", "192.0.2.2"),
                                row("destination", "0.0.0.0/0", "next_hop_kind", "IP", "next_hop", "192.0.2.9", "td",
                                        "2"),
                                row("destination", null, "next_hop_kind", "UNKNOWN", "next_hop", null)))));

        assertEquals(List.of(new MiddleReadSource.Read("dev-f5", "load_balancer", "f5_bigip", Optional.empty(), OLDER,
                List.of(held("192.0.2.5/24", null),
                        new MiddleReadSource.Held(Ipv4Prefix.parseHost("192.0.2.4/24").orElseThrow(), null, true,
                                false),
                        service("203.0.113.10")),
                List.of(new MiddleReadSource.NextHop("192.0.2.1", true),
                        new MiddleReadSource.NextHop("192.0.2.2", false)), 3)), source.load());

        when(sources.classCounts("dev-f5")).thenReturn(List.of(new ClassCount(Request.S4, 4, OLDER)));
        String first = source.stamp();
        when(sources.classCounts("dev-f5")).thenReturn(List.of(new ClassCount(Request.S4, 4, NEWER)));
        assertNotEquals(first, source.stamp());
    }

    @Test
    void aSwitchForwardsOnlyByItsDefaultRoutes() {
        listed(generic("dev-sw", "cisco_nxos", DeviceEnrollmentState.ENROLLED));
        when(switches.latestClassReads(anyList(), anyList())).thenReturn(Map.of("dev-sw", Map.of(
                "N6", new ClassRead("read-1", Optional.of("inv-1"), OLDER, 0))));
        when(inventory.findRun("inv-1")).thenReturn(Optional.of(new InventoryRun("inv-1", "dev-sw", "job-1", OLDER, 1,
                List.of(new InventoryContext("default", List.of(), List.of(
                        new InventoryRoute("r1", "0.0.0.0/0", Optional.of("192.0.2.1"), Optional.empty(), "static",
                                Optional.empty()),
                        new InventoryRoute("r2", "198.51.100.0/24", Optional.of("192.0.2.2"), Optional.empty(), "static",
                                Optional.empty())))))));

        assertEquals(List.of(new MiddleReadSource.Read("dev-sw", "switch", "cisco_nxos", Optional.empty(), OLDER,
                List.of(), List.of(new MiddleReadSource.NextHop("192.0.2.1", true)), 0)), source.load());
    }

    @Test
    void aSwitchMarksManagementAndKeepaliveAddressesAndInterfacesNotUp() {
        listed(generic("dev-sw", "cisco_nxos", DeviceEnrollmentState.ENROLLED));
        when(switches.latestClassReads(anyList(), anyList())).thenReturn(Map.of("dev-sw", Map.of(
                "N5", new ClassRead("read-1", Optional.of("inv-1"), OLDER, 0),
                "N6", new ClassRead("read-2", Optional.of("inv-1"), OLDER, 0))));
        when(inventory.findRun("inv-1")).thenReturn(Optional.of(new InventoryRun("inv-1", "dev-sw", "job-1", OLDER, 1,
                List.of(new InventoryContext("default", List.of(
                        port("Vlan10", InventoryInterface.STATE_UP, "192.0.2.2/24"),
                        port("Vlan20", InventoryInterface.STATE_UNKNOWN, "192.0.2.66/30"),
                        port("Vlan30", InventoryInterface.STATE_DOWN, "192.0.2.70/30")), List.of()),
                        new InventoryContext("management", List.of(
                                port("mgmt0", InventoryInterface.STATE_UP, "198.51.100.2/24")),
                                List.of(gatewayRoute("r1", "198.51.100.1"))),
                        new InventoryContext("vPC-Keep_Alive", List.of(
                                port("Ethernet1/1", InventoryInterface.STATE_UP, "203.0.113.1/30")),
                                List.of(gatewayRoute("r2", "203.0.113.2")))))));

        MiddleReadSource.Read read = source.load().get(0);
        assertEquals(List.of(held("192.0.2.2/24", null), marked("192.0.2.66/30", false, true),
                marked("198.51.100.2/24", true, false), marked("203.0.113.1/30", false, true)), read.addresses());
        assertEquals(List.of(), read.nextHops(), "neither leads anywhere for a switch with another network");
    }

    @Test
    void aSwitchWithOnlyItsManagementNetworkKeepsThatDefaultRoute() {
        listed(generic("dev-sw", "cisco_nxos", DeviceEnrollmentState.ENROLLED));
        when(switches.latestClassReads(anyList(), anyList())).thenReturn(Map.of("dev-sw", Map.of(
                "N5", new ClassRead("read-1", Optional.of("inv-1"), OLDER, 0),
                "N6", new ClassRead("read-2", Optional.of("inv-1"), OLDER, 0))));
        when(inventory.findRun("inv-1")).thenReturn(Optional.of(new InventoryRun("inv-1", "dev-sw", "job-1", OLDER, 1,
                List.of(new InventoryContext("management", List.of(
                        port("mgmt0", InventoryInterface.STATE_UP, "198.51.100.2/24")),
                        List.of(gatewayRoute("r1", "198.51.100.1")))))));

        assertEquals(List.of(new MiddleReadSource.NextHop("198.51.100.1", true)), source.load().get(0).nextHops());
    }

    private static InventoryRoute gatewayRoute(String id, String nextHop) {
        return new InventoryRoute(id, "0.0.0.0/0", Optional.of(nextHop), Optional.empty(), "static", Optional.empty());
    }

    private static MiddleReadSource.Held marked(String address, boolean management, boolean noLink) {
        return new MiddleReadSource.Held(Ipv4Prefix.parseHost(address).orElseThrow(), null, false, false, management,
                noLink);
    }

    @Test
    void theFabricSubnetsAreReadOncePerStamp() {
        listed(generic("dev-apic", "cisco_apic", DeviceEnrollmentState.ENROLLED));
        when(sources.read("dev-apic")).thenReturn(new Snapshot(
                Map.of(Request.A2, new TopologySourceRepository.ClassRead("run-1", OLDER, 1)),
                Map.of("ts_aci_subnet", List.of(Map.of("owner_kind", "BD", "owner_key", "bd1",
                        "network", "192.0.2.0/24", "gateway", "192.0.2.1")))));
        when(sources.classCounts("dev-apic")).thenReturn(List.of(new ClassCount(Request.A2, 1, OLDER)));
        var store = mock(AccessPathStore.class);
        when(store.pathRecordStamp()).thenReturn(new AccessPathStore.PathRecordStamp(0, null));
        byte[] key = new byte[32];
        var service = new PathMiddleService(store, () -> n -> PathFirewallRules.Identifiers.NONE, null,
                new TopologyNamePseudonymizer(key), new SubnetPreservingIpMasker(key), source);
        var graph = new TopologyGraph("tps-1", OLDER, List.of(), List.of(), List.of(), List.of(), List.of(), List.of(),
                new TopologyGraph.Counts(0, 0, 0, 0, 0, 0, 0, 0, 0, 0), new TopologyGraph.Fingerprints("i", "o"));

        assertTrue(service.middle(graph, false).isPresent());
        assertTrue(service.middle(graph, false).isPresent());
        verify(sources, times(1)).read("dev-apic");

        when(sources.classCounts("dev-apic")).thenReturn(List.of(new ClassCount(Request.A2, 1, NEWER)));
        assertTrue(service.middle(graph, false).isPresent());
        verify(sources, times(2)).read("dev-apic");
    }

    @Test
    void theStampChangesWithANewReadOfAnyKind() {
        listed(generic("dev-sw", "cisco_nxos", DeviceEnrollmentState.ENROLLED),
                generic("dev-ns", "citrix_adc", DeviceEnrollmentState.ENROLLED));
        when(switches.latestClassReads(anyList(), anyList())).thenReturn(Map.of("dev-sw", Map.of(
                "N5", new ClassRead("read-1", Optional.of("inv-1"), OLDER, 0))));
        when(sources.classCounts("dev-ns")).thenReturn(List.of(new ClassCount(Request.N5, 1, OLDER)));
        String first = source.stamp();
        assertEquals(first, source.stamp());

        when(sources.classCounts("dev-ns")).thenReturn(List.of(new ClassCount(Request.N5, 1, NEWER)));
        String second = source.stamp();
        assertNotEquals(first, second);

        when(switches.latestClassReads(anyList(), anyList())).thenReturn(Map.of("dev-sw", Map.of(
                "N5", new ClassRead("read-2", Optional.of("inv-2"), NEWER, 0))));
        assertNotEquals(second, source.stamp());
    }
}
