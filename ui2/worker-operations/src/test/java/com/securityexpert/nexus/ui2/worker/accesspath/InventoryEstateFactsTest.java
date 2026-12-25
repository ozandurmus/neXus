package com.securityexpert.nexus.ui2.worker.accesspath;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.reflect.Proxy;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.function.BiFunction;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.accesspath.rulequery.FirewallContext;
import com.securityexpert.nexus.ui2.persistence.device.DeviceDeclaredNameRepository;
import com.securityexpert.nexus.ui2.persistence.device.DevicePolicyInstall;
import com.securityexpert.nexus.ui2.persistence.device.DevicePolicyInstallRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceReadRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceSummaryRecord;
import com.securityexpert.nexus.ui2.persistence.device.inventory.DeviceInventoryRepository;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryAddress;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryContext;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryInterface;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryRoute;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryRun;
import com.securityexpert.nexus.ui2.platform.DeviceEnrollmentState;

class InventoryEstateFactsTest {

    private static final Instant OLDER = Instant.parse("2026-01-01T00:00:00Z");

    private static DeviceSummaryRecord device(String id, String vendor, String hostname, String cluster) {
        return new DeviceSummaryRecord(id, "gateway", vendor, DeviceEnrollmentState.values()[0], Optional.of(hostname),
                Optional.empty(), Optional.empty(), Optional.empty(), Optional.ofNullable(cluster));
    }

    private static InventoryInterface iface(String name, String zone, String address) {
        return new InventoryInterface("if-" + name, name, Optional.empty(), InventoryInterface.KIND_PHYSICAL,
                InventoryInterface.STATE_UP,
                List.of(new InventoryAddress("a-" + name, address, InventoryAddress.FAMILY_IPV4, InventoryAddress.ROLE_MEMBER)),
                Optional.empty(), Optional.empty(), Optional.ofNullable(zone));
    }

    private static InventoryRun run(String deviceId, Instant at, InventoryInterface... interfaces) {
        var defaultRoute = new InventoryRoute("r-1", "0.0.0.0/0", Optional.empty(), Optional.of("eth1"),
                InventoryRoute.PROTOCOL_DEFAULT, Optional.empty());
        return new InventoryRun("run-" + deviceId, deviceId, "job-1", at, 1,
                List.of(new InventoryContext(InventoryContext.PHYSICAL, List.of(interfaces), List.of(defaultRoute))));
    }

    @SuppressWarnings("unchecked")
    private static <T> T stub(Class<T> type, BiFunction<String, Object[], Object> answer) {
        return (T) Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[] {type},
                (proxy, method, args) -> answer.apply(method.getName(), args));
    }

    private static InventoryEstateFacts facts(List<DeviceSummaryRecord> devices, Map<String, InventoryRun> runs) {
        return new InventoryEstateFacts(stub(DeviceReadRepository.class, (method, args) -> devices),
                stub(DeviceInventoryRepository.class, (method, args) -> Optional.ofNullable(runs.get((String) args[0]))),
                stub(DevicePolicyInstallRepository.class, (method, args) -> Optional.of(new DevicePolicyInstall(
                        (String) args[0], Optional.of("synthetic-policy"), Optional.empty(), Optional.empty(), "synthetic",
                        Optional.empty()))),
                DeviceDeclaredNameRepository.NONE, PolicyBindings.NONE);
    }

    @Test
    void aClusterNameTakesAllItsMembersNetworksAndTheDefaultRouteInterfaceIsOutside() {
        var found = facts(List.of(device("d1", "check_point", "FW-TANGO-04-1", "FW-TANGO-04"),
                device("d2", "check_point", "FW-TANGO-04-2", "FW-TANGO-04")),
                Map.of("d1", run("d1", Instant.parse("2026-01-02T00:00:00Z"), iface("eth1", "untrust", "192.0.2.5/24"),
                        iface("eth2", "dmz", "203.0.113.9/28")),
                        "d2", run("d2", OLDER, iface("eth2", "dmz", "198.51.100.7/32"))))
                .find("FW-TANGO-04", FirewallContext.Family.CHECK_POINT);

        assertNull(found.problem());
        assertEquals(List.of("192.0.2.0/24", "203.0.113.0/28", "198.51.100.7/32"), found.interfaceNetworks());
        assertEquals(Set.of("outside", "eth1"), found.outsideInterfaces());
        assertEquals(Map.of("untrust", true, "dmz", false), found.externalZones());
        assertEquals("synthetic-policy", found.installedPolicy());
        assertEquals(OLDER, found.collectedAt());
    }

    @Test
    void aNameThatIsNotOneFirewallFindsNothing() {
        var facts = facts(List.of(device("d1", "check_point", "FW-TANGO-04", null),
                device("d2", "check_point", "FW-TANGO-04", null), device("d3", "palo_alto", "FW-JULIET-06", null)), Map.of());

        assertEquals("AMBIGUOUS_IN_INVENTORY", facts.find("FW-TANGO-04", FirewallContext.Family.CHECK_POINT).problem());
        assertEquals("NOT_IN_INVENTORY", facts.find("FW-JULIET-06", FirewallContext.Family.CHECK_POINT).problem());
        assertEquals("NO_SNAPSHOT", facts.find("FW-JULIET-06", FirewallContext.Family.PALO_ALTO).problem());
    }

    /** A gateway's run: its virtual systems as text, context 3 with one network and context 4 with another. */
    private static InventoryRun vsRun(String deviceId, Instant at, String virtualSystems) {
        return new InventoryRun("run-" + deviceId, deviceId, "job-1", at, 3, List.of(
                new InventoryContext(InventoryContext.PHYSICAL, List.of(iface("eth1", null, "192.0.2.1/24")), List.of()),
                new InventoryContext("3", List.of(iface("eth3", null, "198.51.100.1/24")), List.of()),
                new InventoryContext("4", List.of(iface("eth4", null, "203.0.113.1/24")), List.of())),
                List.of(), Optional.of(virtualSystems));
    }

    private static EstateFacts.Facts virtualSystem(String firstCluster, String first, String secondCluster, String second) {
        return facts(List.of(device("d1", "check_point", "FW-TANGO-04-1", firstCluster),
                device("d2", "check_point", "FW-TANGO-04-2", secondCluster)),
                Map.of("d1", vsRun("d1", Instant.parse("2026-01-02T00:00:00Z"), first), "d2", vsRun("d2", OLDER, second)))
                .find("FW-JULIET-VS1", FirewallContext.Family.CHECK_POINT);
    }

    @Test
    void aVirtualSystemNameOfOneClusterTakesTheNetworksOfItsVsid() {
        var found = virtualSystem("CLS-ROMEO-01", "FW-JULIET-VS1 (VSID 3), VSID 5", "CLS-ROMEO-01",
                "FW-JULIET-VS2 (VSID 4), FW-JULIET-VS1 (VSID 3)");

        assertNull(found.problem());
        assertTrue(found.byVirtualSystemName());
        assertEquals(List.of("198.51.100.0/24"), found.interfaceNetworks());
        // The stored policy is the gateway's own, not the virtual system's.
        assertNull(found.installedPolicy());
        assertEquals(OLDER, found.collectedAt());

        // One standalone gateway; a member that does not report the name adds nothing.
        var one = virtualSystem(null, "FW-JULIET-VS1 (VSID 4)", null, "FW-JULIET-VS2 (VSID 3)");
        assertEquals(List.of("203.0.113.0/24"), one.interfaceNetworks());
    }

    @Test
    void aVirtualSystemNameThatIsNotOneVirtualSystemFindsNothing() {
        String vs = "FW-JULIET-VS1 (VSID 3)";
        for (var found : List.of(
                virtualSystem("CLS-ROMEO-01", vs, "CLS-ROMEO-02", vs),
                virtualSystem(null, vs, null, vs),
                virtualSystem("CLS-ROMEO-01", vs, "CLS-ROMEO-01", "FW-JULIET-VS1 (VSID 4)"),
                virtualSystem("CLS-ROMEO-01", "FW-JULIET-VS1 VSID 3", "CLS-ROMEO-01", "FW-JULIET-VS1 (VSID x)"),
                virtualSystem("CLS-ROMEO-01", "FW-JULIET-VS10 (VSID 3)", "CLS-ROMEO-01", "fw-juliet-vs1 (VSID 3)"),
                virtualSystem("CLS-ROMEO-01", "FW-JULIET-VS1 (VSID 7)", "CLS-ROMEO-01", "FW-JULIET-VS1 (VSID 7)"))) {
            assertEquals("NOT_IN_INVENTORY", found.problem());
            assertEquals(List.of(), found.interfaceNetworks());
        }
    }

    @Test
    void loopbackAndUnsetAddressesAreNoOwnNetwork() {
        for (String address : List.of("127." + "0.0.1/8", "0.0.0.0/0", "192.0.2.1/0", "not-an-address")) {
            assertNull(InventoryEstateFacts.network(
                    new InventoryAddress("a", address, InventoryAddress.FAMILY_IPV4, InventoryAddress.ROLE_MEMBER)), address);
        }
    }
}
