package com.securityexpert.nexus.ui2.service.pathanalysis.topology;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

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
import com.securityexpert.nexus.ui2.persistence.device.DeviceSummaryRecord;
import com.securityexpert.nexus.ui2.persistence.device.inventory.DeviceInventoryRepository;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryContext;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryInterface;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryRoute;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryRun;
import com.securityexpert.nexus.ui2.persistence.device.switchread.SwitchReadRepository;
import com.securityexpert.nexus.ui2.persistence.device.switchread.SwitchReadRepository.ClassRead;
import com.securityexpert.nexus.ui2.platform.DeviceEnrollmentState;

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
    void withTheSettingOffNothingIsReadAtAll() {
        TransactionBoundary transactions = mock(TransactionBoundary.class);
        SwitchTopologySource off = new TopologyConfiguration().switchTopologySource(false, devices, declared, inventory,
                transactions);
        assertSame(SwitchTopologySource.NONE, off);
        assertEquals(List.of(), off.load());
        assertEquals(Map.of(), off.stamps());
        verifyNoInteractions(devices, declared, inventory, transactions);
    }

    private static InventoryRun run(String runId, InventoryContext context) {
        return new InventoryRun(runId, "dev-sw1", "job-" + runId, NEWER, 1, List.of(context));
    }
}
