package com.securityexpert.nexus.ui2.worker.inventory.routerread;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.io.IOException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Function;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import com.securityexpert.nexus.ui2.capability.GateRegistryFixtureLoader;
import com.securityexpert.nexus.ui2.capability.GateRegistryPort;
import com.securityexpert.nexus.ui2.capability.GateRow;
import com.securityexpert.nexus.ui2.jobs.JobState;
import com.securityexpert.nexus.ui2.jobs.lease.JobLeaseRepository;
import com.securityexpert.nexus.ui2.jobs.stepattempt.JobStepAttemptRepository;
import com.securityexpert.nexus.ui2.jobs.transport.ApiTarget;
import com.securityexpert.nexus.ui2.jobs.transport.ConnectResult;
import com.securityexpert.nexus.ui2.jobs.transport.ConnectSpec;
import com.securityexpert.nexus.ui2.jobs.transport.ConnectionTarget;
import com.securityexpert.nexus.ui2.jobs.transport.DeviceTransport;
import com.securityexpert.nexus.ui2.jobs.transport.ExecResult;
import com.securityexpert.nexus.ui2.jobs.transport.ExecSpec;
import com.securityexpert.nexus.ui2.jobs.transport.FetchResult;
import com.securityexpert.nexus.ui2.jobs.transport.FetchSpec;
import com.securityexpert.nexus.ui2.jobs.transport.LineSink;
import com.securityexpert.nexus.ui2.jobs.transport.StreamedInteractiveResult;
import com.securityexpert.nexus.ui2.jobs.transport.StreamedInteractiveResult.Kind;
import com.securityexpert.nexus.ui2.jobs.transport.TransportSession;
import com.securityexpert.nexus.ui2.jobs.transport.XmlApiResult;
import com.securityexpert.nexus.ui2.jobs.transport.XmlApiSpec;
import com.securityexpert.nexus.ui2.persistence.device.DeviceConfirmFacts;
import com.securityexpert.nexus.ui2.persistence.device.DeviceInventoryWriteRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRecord;
import com.securityexpert.nexus.ui2.persistence.device.EndpointRecord;
import com.securityexpert.nexus.ui2.persistence.device.inventory.DeviceInventoryRepository;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryRun;
import com.securityexpert.nexus.ui2.persistence.device.switchread.RouterLoginHold;
import com.securityexpert.nexus.ui2.persistence.device.switchread.SwitchReadRepository;
import com.securityexpert.nexus.ui2.platform.DeviceEnrollmentState;

/**
 * The router confirm and read against a scripted IOS and IOS XR shell: no socket or device contact; synthetic names, serials
 * and addresses only (FW-TANGO-04, SYNTH..., 192.0.2.x). Proves the literals, their order, one session, the size guard, what a
 * refused command, a refused login, a closed connection and a changed host key leave, and the chassis-serial enrolment rules.
 */
class CiscoRouterReadJobExecutorTest {

    /** The approved literals of the decision, copied by hand. */
    private static final List<String> IOS = List.of("show version", "show inventory", "show vrf", "show ip interface",
            "show ip route summary", "show ip route", "show ip route vrf *", "show standby brief", "show vrrp brief");
    private static final List<String> XR = List.of("show version", "show inventory", "show vrf all", "show ipv4 interface",
            "show ipv4 vrf all interface", "show route ipv4 unicast summary", "show route vrf all ipv4 unicast summary",
            "show route ipv4 unicast", "show route vrf all ipv4 unicast", "show hsrp brief", "show vrrp brief");

    private static final Map<String, String> IOS_ROUTER = Map.of(
            "show version", """
                    Cisco IOS XE Software, Version 17.03.04a
                    cisco ASR1001-X (1NG) processor (revision 1NG) with 3755125K/6147K bytes of memory.
                    FW-TANGO-04 uptime is 1 year, 2 weeks
                    """,
            "show inventory", """
                    NAME: "Chassis", DESCR: "Cisco ASR1001-X Chassis"
                    PID: SYNTH-CHASSIS      , VID: V02  , SN: SYNTHSER0001
                    NAME: "module R0", DESCR: "Cisco ASR1001-X Route Processor"
                    PID: SYNTH-RP           , VID: V01  , SN: SYNTHSER0002
                    """,
            "show vrf", """
                      Name                             Default RD            Protocols   Interfaces
                      CUST-ROMEO-01                    65000:1               ipv4        Gi0/0/1
                    """,
            "show ip interface", """
                    GigabitEthernet0/0/0 is up, line protocol is up
                      Internet address is 192.0.2.1/30
                      Broadcast address is 255.255.255.255
                      Outgoing access list is not set
                      Inbound  access list is not set
                      BGP Policy Mapping is disabled
                    GigabitEthernet0/0/1.20 is administratively down, line protocol is down
                      Internet address is 198.51.100.1/25
                      VPN Routing/Forwarding "CUST-ROMEO-01"
                      BGP Policy Mapping is disabled
                    """,
            "show ip route summary", """
                    IP routing table name is default (0x0)
                    Route Source    Networks    Subnets     Replicates  Overhead    Memory (bytes)
                    connected       0           2           0           192         360
                    Total           2           2           0           384         720
                    """,
            "show ip route", """
                    Codes: L - local, C - connected, S - static, R - RIP, M - mobile, B - BGP

                    Gateway of last resort is 192.0.2.2 to network 0.0.0.0

                    S*    0.0.0.0/0 [1/0] via 192.0.2.2
                          192.0.2.0/24 is variably subnetted, 2 subnets, 2 masks
                    C        192.0.2.0/30 is directly connected, GigabitEthernet0/0/0
                    L        192.0.2.1/32 is directly connected, GigabitEthernet0/0/0
                    """,
            "show ip route vrf *", """
                    Routing Table: CUST-ROMEO-01
                    Codes: L - local, C - connected, S - static, R - RIP, M - mobile, B - BGP

                    Gateway of last resort is not set

                          198.51.100.0/24 is variably subnetted, 2 subnets, 2 masks
                    C        198.51.100.0/25 is directly connected, GigabitEthernet0/0/1.20
                    L        198.51.100.1/32 is directly connected, GigabitEthernet0/0/1.20
                    """,
            "show standby brief", """
                    Interface   Grp Prio P State    Active addr     Standby addr    Group addr
                    Gi0/0/0     1   120    Active   local           192.0.2.2       192.0.2.3
                    """,
            "show vrrp brief", "");

    private static final String XR_DATE = "Sat Dec 26 10:00:00.123 UTC\n";
    private static final String XR_INTERFACES = XR_DATE + """
            TenGigE0/0/0/3 is Up, ipv4 protocol is Up
              Vrf is default (vrfid 0x60000000)
              Internet address is 192.0.2.129/25
              Outgoing access list is not set
              Inbound  common access list is not set, access list is not set
              Table Id is 0xe0000000
            """;

    private static final Map<String, String> XR_ROUTER = Map.ofEntries(
            Map.entry("show version", XR_DATE + """
                    Cisco IOS XR Software, Version 7.3.2
                    cisco ASR9K () processor
                    """),
            Map.entry("show inventory", XR_DATE + """
                    NAME: "Rack 0", DESCR: "ASR 9006 Chassis"
                    PID: SYNTH-CHASSIS       , VID: V01, SN: SYNTHSER0009
                    """),
            Map.entry("show vrf all", XR_DATE + "CUST-ROMEO-01\n"),
            Map.entry("show ipv4 interface", XR_INTERFACES),
            Map.entry("show ipv4 vrf all interface", XR_INTERFACES),
            Map.entry("show route ipv4 unicast summary", XR_DATE + """
                    Route Source                     Routes     Backup     Deleted     Memory(bytes)
                    connected                        1          0          0           100
                    Total                            2          0          0           200
                    """),
            Map.entry("show route vrf all ipv4 unicast summary", XR_DATE + """
                    Route Source                     Routes     Backup     Deleted     Memory(bytes)
                    connected                        1          0          0           100
                    Total                            1          0          0           100
                    """),
            Map.entry("show route ipv4 unicast", XR_DATE + """
                    Gateway of last resort is not set

                    C    192.0.2.128/25 is directly connected, 3w4d, TenGigE0/0/0/3
                    L    192.0.2.129/32 is directly connected, 3w4d, TenGigE0/0/0/3
                    """),
            Map.entry("show route vrf all ipv4 unicast", XR_DATE + """
                    VRF: CUST-ROMEO-01

                    Gateway of last resort is not set

                    C    198.51.100.0/25 is directly connected, 3w4d, TenGigE0/0/0/4
                    """),
            Map.entry("show hsrp brief", XR_DATE),
            Map.entry("show vrrp brief", XR_DATE));

    private static final class Shell implements DeviceTransport {
        final List<String> commands = new ArrayList<>();
        Function<String, Kind> kind = command -> Kind.COMPLETED;
        Function<String, String> answer = IOS_ROUTER::get;
        ConnectResult refusal;
        /** Answered in order before anything else: one entry per connect. */
        final List<ConnectResult> firstConnects = new ArrayList<>();
        int connects;
        int disconnects;

        @Override public ConnectResult connect(ConnectionTarget target, ConnectSpec spec, Duration timeout) {
            connects++;
            if (!firstConnects.isEmpty()) return firstConnects.remove(0);
            return refusal != null ? refusal : new ConnectResult.Authenticated(() -> "s1");
        }

        @Override public StreamedInteractiveResult execInteractiveStreaming(TransportSession session, ExecSpec spec,
                Duration timeout, String pagerMarker, LineSink sink) {
            commands.add(spec.command());
            Kind ended = kind.apply(spec.command());
            if (ended == Kind.COMPLETED) {
                try {
                    for (String line : answer.apply(spec.command()).split("\n")) sink.line(line);
                } catch (IOException refused) {
                    return new StreamedInteractiveResult(Kind.SINK_ABORTED, 0, 0, 0);
                }
            }
            return new StreamedInteractiveResult(ended, 1, 1, 0);
        }

        @Override public ExecResult exec(TransportSession session, ExecSpec spec, Duration timeout) {
            throw new AssertionError("only the persistent interactive shell is used");
        }

        @Override public ExecResult execInteractive(TransportSession session, ExecSpec spec, Duration timeout) {
            throw new AssertionError("the streaming form keeps the answer out of the transcript");
        }

        @Override public FetchResult fetch(TransportSession session, FetchSpec spec, Duration timeout) { throw new AssertionError(); }
        @Override public XmlApiResult xmlApiCall(ApiTarget target, XmlApiSpec spec, Duration timeout) { throw new AssertionError(); }
        @Override public void disconnect(TransportSession session) { disconnects++; }
    }

    private final JobLeaseRepository leases = mock(JobLeaseRepository.class);
    private final JobStepAttemptRepository attempts = mock(JobStepAttemptRepository.class);
    private final DeviceInventoryWriteRepository devices = mock(DeviceInventoryWriteRepository.class);
    private final DeviceInventoryRepository inventory = mock(DeviceInventoryRepository.class);
    private final SwitchReadRepository reads = mock(SwitchReadRepository.class);
    private final RouterLoginHold hold = mock(RouterLoginHold.class);
    private final Shell shell = new Shell();
    private final List<Duration> pauses = new ArrayList<>();
    private String finalState;
    private String finalReason;

    private static final List<GateRow> FIXTURE = GateRegistryFixtureLoader.loadFromStream(CiscoRouterReadJobExecutorTest.class
            .getClassLoader().getResourceAsStream("capabilities/gate_registry_fixture.yaml"));

    @BeforeEach
    void harness() {
        when(leases.transitionState(anyString(), anyLong(), any(), any(), anyString(), anyString())).thenReturn(true);
        when(leases.transitionState(anyString(), anyLong(), any(), any(), anyString(), anyString(), any())).thenAnswer(call -> {
            finalState = call.getArgument(3, JobState.class).name();
            finalReason = call.getArgument(6);
            return true;
        });
        when(attempts.findByJobAndStep(anyString(), anyInt())).thenReturn(List.of());
        when(attempts.insertPreContact(anyString(), anyLong(), anyInt(), anyString(), anyString(), anyInt())).thenReturn("attempt-1");
        when(attempts.markBoundaryCrossed(anyString(), anyLong())).thenReturn(true);
        when(attempts.writeOutcome(anyString(), anyLong(), anyString(), any(), anyBoolean(), any(), any(), any())).thenReturn(true);
        when(devices.findEndpointByDeviceId("rt-1")).thenReturn(Optional.of(
                new EndpointRecord("endpoint-1", "rt-1", "ssh_exec", "192.0.2.10", Instant.EPOCH)));
        when(devices.recordConfirmSuccess(anyString(), any(), anyString(), anyString())).thenReturn(true);
    }

    private void device(String vendor, DeviceEnrollmentState state, String recordedSerial) {
        when(devices.find("rt-1")).thenReturn(Optional.of(new DeviceRecord("rt-1", "gateway", vendor, "manual_registration",
                Instant.EPOCH, false, state, false, "credential-ref")));
        when(devices.findConfirmFacts("rt-1")).thenReturn(recordedSerial == null ? Optional.empty()
                : Optional.of(new DeviceConfirmFacts(Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty(),
                        Optional.of(recordedSerial), Optional.empty(), DeviceConfirmFacts.IDENTITY_MISMATCH_NONE,
                        Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty(),
                        DeviceConfirmFacts.PEER_FOLLOW_NONE, Optional.empty())));
    }

    private void ios(DeviceEnrollmentState state) {
        device("cisco_ios", state, state == DeviceEnrollmentState.DRAFT ? null : "SYNTHSER0001");
    }

    private CiscoRouterReadJobExecutor executor() {
        GateRegistryPort gates = key -> FIXTURE.stream().filter(r -> r.key().equals(key)).toList();
        return new CiscoRouterReadJobExecutor(leases, attempts, devices, shell, gates, inventory, reads, hold, false,
                Clock.fixed(Instant.parse("2026-12-26T10:00:00Z"), ZoneOffset.UTC), pauses::add);
    }

    private void read() {
        executor().read("job-1", 1, "rt-1", "192.0.2.10", 22, "credential-ref");
    }

    private void confirm() {
        executor().confirm("job-1", 1, "rt-1", "192.0.2.10", 22, "credential-ref");
    }

    private SwitchReadRepository.Run saved() {
        ArgumentCaptor<SwitchReadRepository.Run> run = ArgumentCaptor.forClass(SwitchReadRepository.Run.class);
        verify(reads).save(run.capture(), anyString(), anyString());
        return run.getValue();
    }

    private InventoryRun storedInventory() {
        ArgumentCaptor<InventoryRun> stored = ArgumentCaptor.forClass(InventoryRun.class);
        verify(inventory).recordRun(stored.capture(), anyString(), anyString());
        return stored.getValue();
    }

    private static List<String> outcomes(SwitchReadRepository.Run run) {
        return run.rows().stream().map(r -> r.rowId() + ":" + r.outcome() + r.reason().map(x -> ":" + x).orElse("")).toList();
    }

    @Test
    void theConfirmOfADraftRouterSendsTheNineLiteralsOnceEnrolsItAndStoresTheFacts() {
        ios(DeviceEnrollmentState.DRAFT);
        confirm();

        assertEquals(IOS, shell.commands);
        assertEquals(1, shell.connects);
        assertEquals(1, shell.disconnects);
        ArgumentCaptor<DeviceConfirmFacts> facts = ArgumentCaptor.forClass(DeviceConfirmFacts.class);
        verify(devices).recordConfirmSuccess(anyString(), facts.capture(), anyString(), anyString());
        assertEquals(Optional.of("SYNTHSER0001"), facts.getValue().recordedIdentityPrimary());
        assertEquals(Optional.of("ASR1001-X"), facts.getValue().observedModel());
        assertEquals(Optional.of("17.03.04a"), facts.getValue().observedSoftwareVersion());
        assertEquals(Optional.empty(), facts.getValue().observedHostname(), "the host name is not stored");
        assertEquals("COMPLETED", finalState);
        assertEquals("CISCO_ROUTER_READ_COMPLETE", finalReason);

        SwitchReadRepository.Run run = saved();
        assertEquals(List.of("N1:OK", "N2:OK", "N4:OK", "N5:OK", "N6:OK", "N7:OK", "N8:OK"), outcomes(run));
        assertEquals("COMPLETE", run.state());
        assertEquals(List.of("default", "CUST-ROMEO-01"), run.vrfs().stream().map(SwitchReadRepository.Vrf::name).toList());
        assertEquals(1, run.hsrpGroups().size());
        assertEquals("hsrp", run.hsrpGroups().get(0).protocol());
        assertEquals("active", run.hsrpGroups().get(0).state());
        assertEquals(Optional.of("192.0.2.3"), run.hsrpGroups().get(0).virtualAddress());

        InventoryRun stored = storedInventory();
        assertEquals(run.inventoryRunId(), Optional.of(stored.runId()));
        var main = stored.contexts().stream().filter(c -> c.context().equals("default")).findFirst().orElseThrow();
        assertEquals("192.0.2.1/30", main.interfaces().get(0).addresses().get(0).address());
        assertEquals("up", main.interfaces().get(0).state());
        assertEquals(3, main.routes().size());
        var other = stored.contexts().stream().filter(c -> c.context().equals("CUST-ROMEO-01")).findFirst().orElseThrow();
        assertEquals("subinterface", other.interfaces().get(0).kind());
        assertEquals("down", other.interfaces().get(0).state());
        assertEquals(2, other.routes().size());
        assertEquals(5, run.routeDetails().size());

        // No host name, serial or standby peer address is stored.
        String all = run.toString() + stored;
        for (String absent : List.of("FW-TANGO-04", "SYNTHSER0001", "SYNTHSER0002")) {
            assertFalse(all.contains(absent), absent);
        }
    }

    @Test
    void anIosXrRouterSendsTheElevenLiteralsInOrderAndKeepsTheOtherTableApart() {
        device("cisco_iosxr", DeviceEnrollmentState.ENROLLED, "SYNTHSER0009");
        shell.answer = XR_ROUTER::get;
        read();

        assertEquals(XR, shell.commands);
        SwitchReadRepository.Run run = saved();
        assertEquals("COMPLETE", run.state(), outcomes(run).toString());
        assertTrue(run.hsrpGroups().isEmpty());
        InventoryRun stored = storedInventory();
        assertEquals(List.of("default", "CUST-ROMEO-01"), stored.contexts().stream().map(c -> c.context()).toList());
        assertEquals(1, stored.contexts().get(0).interfaces().size(), "the two interface answers are stored once");
        verify(devices, never()).recordIdentityMismatch(anyString(), any(), any(), anyString(), anyString());
    }

    @Test
    void withoutOneChassisSerialTheRouterStaysDraftAndNothingElseIsAsked() {
        ios(DeviceEnrollmentState.DRAFT);
        shell.answer = command -> command.equals("show inventory")
                ? "NAME: \"Slot 1\", DESCR: \"x\"\nPID: SYNTH-RP, VID: V01, SN: SYNTHSER0002\n" : IOS_ROUTER.get(command);
        confirm();

        assertEquals(IOS.subList(0, 2), shell.commands);
        verify(devices, never()).recordConfirmSuccess(anyString(), any(), anyString(), anyString());
        verify(reads, never()).save(any(), anyString(), anyString());
        assertEquals("FAILED", finalState);
        assertEquals("CHASSIS_SERIAL_NOT_READ", finalReason);
    }

    @Test
    void aChangedSerialWarnsAndTheReadContinues() {
        device("cisco_ios", DeviceEnrollmentState.ENROLLED, "SYNTHSER0000");
        read();

        verify(devices).recordIdentityMismatch("rt-1", Optional.of("SYNTHSER0001"), Optional.empty(), "system:worker",
                "cisco_router_identity_mismatch");
        verify(devices, never()).recordConfirmSuccess(anyString(), any(), anyString(), anyString());
        assertEquals(IOS, shell.commands);
        assertEquals("COMPLETED", finalState);
    }

    @Test
    void aRefusedLoginSendsNothingAndIsNotTriedAgain() {
        ios(DeviceEnrollmentState.ENROLLED);
        shell.refusal = new ConnectResult.AuthenticationFailed("AUTH_FAILED");
        read();

        assertTrue(shell.commands.isEmpty());
        assertEquals(1, shell.connects);
        SwitchReadRepository.Run run = saved();
        assertEquals("FAILED", run.state());
        assertTrue(outcomes(run).stream().allMatch(o -> o.endsWith(":NOT_SENT:AUTH_FAILED")), outcomes(run).toString());
        assertEquals("FAILED", finalState);
        assertEquals("AUTH_FAILED", finalReason);
        verify(attempts).writeOutcome(anyString(), anyLong(), anyString(), org.mockito.ArgumentMatchers.eq("AUTH_FAILED"),
                anyBoolean(), any(), any(), any());
    }

    @Test
    void aClosedConnectionIsNotALoginRefusal() {
        ios(DeviceEnrollmentState.ENROLLED);
        shell.refusal = new ConnectResult.ConnectionClosed("CONNECTION_CLOSED_BEFORE_PASSWORD");
        read();

        assertTrue(shell.commands.isEmpty());
        assertEquals("FAILED", finalState);
        assertEquals("CONNECTION_CLOSED_BEFORE_PASSWORD", finalReason);
    }

    @Test
    void aChangedHostKeyStopsBeforeAnyCommand() {
        ios(DeviceEnrollmentState.DRAFT);
        shell.refusal = new ConnectResult.HostKeyRejected("HOST_KEY_MISMATCH");
        confirm();

        assertTrue(shell.commands.isEmpty());
        verify(devices, never()).recordConfirmSuccess(anyString(), any(), anyString(), anyString());
        assertEquals("FAILED", finalState);
        assertEquals("HOST_KEY_MISMATCH", finalReason);
    }

    @Test
    void aJobQueuedBeforeAnotherRouterWasRefusedDoesNotLogIn() {
        ios(DeviceEnrollmentState.ENROLLED);
        when(hold.refusedSinceSubmitted("job-1")).thenReturn(true);
        read();

        assertEquals(0, shell.connects);
        assertEquals("REJECTED", finalState);
        assertEquals("ROUTER_LOGIN_HOLD", finalReason);
    }

    @Test
    void oneRefusedCommandLeavesOnlyItsClassNotRead() {
        ios(DeviceEnrollmentState.ENROLLED);
        shell.kind = command -> command.equals("show standby brief") ? Kind.CLI_ERROR : Kind.COMPLETED;
        read();

        assertEquals(IOS, shell.commands);
        SwitchReadRepository.Run run = saved();
        assertEquals("PARTIAL", run.state());
        assertTrue(outcomes(run).contains("N7:NOT_READ:IO8_COMMAND_REFUSED"), outcomes(run).toString());
        assertTrue(run.hsrpGroups().isEmpty());
        assertEquals("COMPLETED", finalState);
        assertEquals("CISCO_ROUTER_READ_PARTIAL", finalReason);
    }

    @Test
    void aTableAboveTheLimitIsNotAsked() {
        ios(DeviceEnrollmentState.ENROLLED);
        shell.answer = command -> command.equals("show ip route summary")
                ? IOS_ROUTER.get(command).replace("Total           2 ", "Total           60000 ") : IOS_ROUTER.get(command);
        read();

        assertFalse(shell.commands.contains("show ip route"));
        assertTrue(shell.commands.contains("show ip route vrf *"));
        SwitchReadRepository.Run run = saved();
        assertTrue(outcomes(run).contains("N6:NOT_READ:IO6_TABLE_TOO_LARGE"), outcomes(run).toString());
        assertTrue(outcomes(run).contains("N8:OK"), outcomes(run).toString());
        assertEquals("CISCO_ROUTER_READ_PARTIAL", finalReason);
    }

    @Test
    void aRouteCountThatDiffersFromTheSummaryIsStoredInNoPart() {
        ios(DeviceEnrollmentState.ENROLLED);
        shell.answer = command -> command.equals("show ip route summary")
                ? IOS_ROUTER.get(command).replace("Total           2 ", "Total           40 ") : IOS_ROUTER.get(command);
        read();

        SwitchReadRepository.Run run = saved();
        assertTrue(outcomes(run).contains("N6:NOT_READ:IO6_COUNT_MISMATCH"), outcomes(run).toString());
        assertTrue(outcomes(run).contains("N4:NOT_READ:IO6_COUNT_MISMATCH"), outcomes(run).toString());
        assertTrue(storedInventory().contexts().stream().filter(c -> c.context().equals("default"))
                .allMatch(c -> c.routes().isEmpty()));
    }

    @Test
    void aDraftRouterIsNotReadAndAnEnrolledOneIsNotConfirmed() {
        ios(DeviceEnrollmentState.DRAFT);
        read();
        assertEquals("REJECTED", finalState);
        ios(DeviceEnrollmentState.ENROLLED);
        confirm();
        assertEquals("REJECTED", finalState);
        assertEquals(0, shell.connects);
    }

    @Test
    void aDraftRouterThatAnswersAsTheOtherKindIsCorrectedAndNothingMoreIsSent() {
        device("cisco_iosxr", DeviceEnrollmentState.DRAFT, null);
        when(devices.correctDraftRouterKind(anyString(), anyString(), anyString(), anyString(), anyString())).thenReturn(true);
        confirm();

        assertEquals(List.of("show version"), shell.commands);
        verify(devices).correctDraftRouterKind("rt-1", "cisco_iosxr", "cisco_ios", "system:worker",
                "cisco_router_kind_corrected");
        verify(devices, never()).recordConfirmSuccess(anyString(), any(), anyString(), anyString());
        verify(reads, never()).save(any(), anyString(), anyString());
        assertEquals("FAILED", finalState);
        assertEquals("ROUTER_KIND_CORRECTED", finalReason);
    }

    @Test
    void theCorrectionWorksFromIosToIosXrToo() {
        ios(DeviceEnrollmentState.DRAFT);
        shell.answer = XR_ROUTER::get;
        when(devices.correctDraftRouterKind(anyString(), anyString(), anyString(), anyString(), anyString())).thenReturn(true);
        confirm();

        assertEquals(List.of("show version"), shell.commands);
        verify(devices).correctDraftRouterKind("rt-1", "cisco_ios", "cisco_iosxr", "system:worker",
                "cisco_router_kind_corrected");
        assertEquals("ROUTER_KIND_CORRECTED", finalReason);
    }

    @Test
    void anEnrolledRouterNeverChangesKind() {
        device("cisco_iosxr", DeviceEnrollmentState.ENROLLED, "SYNTHSER0009");
        read();

        assertEquals(List.of("show version"), shell.commands);
        verify(devices, never()).correctDraftRouterKind(anyString(), anyString(), anyString(), anyString(), anyString());
        assertEquals("FAILED", finalState);
        assertEquals("ROUTER_KIND_DIFFERS", finalReason);
    }

    @Test
    void anAnswerThatNamesNeitherKindOrBothChangesNothing() {
        for (String version : List.of("Cisco Synthetic Software\n",
                "Cisco IOS XE Software, Version 17.03.04a\nCisco IOS XR Software, Version 7.3.2\n")) {
            ios(DeviceEnrollmentState.DRAFT);
            shell.commands.clear();
            shell.answer = command -> command.equals("show version") ? version : IOS_ROUTER.get(command);
            confirm();

            assertEquals(IOS, shell.commands, "the read goes on");
            verify(devices, never()).correctDraftRouterKind(anyString(), anyString(), anyString(), anyString(), anyString());
        }
    }

    @Test
    void aConnectionClosedBeforeThePasswordIsOpenedOnceMoreAsItsOwnAttempt() {
        for (String code : List.of("CONNECTION_CLOSED_BEFORE_LOGIN", "CONNECTION_CLOSED_BEFORE_PASSWORD")) {
            ios(DeviceEnrollmentState.ENROLLED);
            shell.commands.clear();
            shell.connects = 0;
            pauses.clear();
            shell.firstConnects.add(new ConnectResult.ConnectionClosed(code));
            read();

            assertEquals(2, shell.connects, code);
            assertEquals(List.of(Duration.ofSeconds(10)), pauses, code);
            assertEquals(IOS, shell.commands, code);
            assertEquals("CISCO_ROUTER_READ_COMPLETE", finalReason, code);
        }
        verify(attempts, org.mockito.Mockito.times(2)).insertPreContact(anyString(), anyLong(),
                org.mockito.ArgumentMatchers.eq(0), anyString(), anyString(), org.mockito.ArgumentMatchers.eq(2));
    }

    @Test
    void thereIsNeverAThirdConnection() {
        ios(DeviceEnrollmentState.ENROLLED);
        shell.refusal = new ConnectResult.ConnectionClosed("CONNECTION_CLOSED_BEFORE_PASSWORD");
        read();

        assertEquals(2, shell.connects);
        assertEquals("CONNECTION_CLOSED_BEFORE_PASSWORD", finalReason);
    }

    @Test
    void noOtherLoginFailureConnectsAgain() {
        for (ConnectResult failure : List.of(new ConnectResult.AuthenticationFailed("AUTH_FAILED"),
                new ConnectResult.ConnectionClosed("CONNECTION_CLOSED_AFTER_PASSWORD"),
                new ConnectResult.HostKeyRejected("HOST_KEY_MISMATCH"),
                new ConnectResult.AuthenticationFailed("NEGOTIATION_NO_COMMON_ALGORITHM"),
                new ConnectResult.TimedOut("TCP_CONNECT_FAILED"))) {
            ios(DeviceEnrollmentState.ENROLLED);
            shell.connects = 0;
            shell.firstConnects.add(failure);
            read();

            assertEquals(1, shell.connects, failure.toString());
            assertEquals("FAILED", finalState, failure.toString());
        }
        assertTrue(pauses.isEmpty());
    }

    @Test
    void aReclaimedJobDoesNotLogInAgain() {
        ios(DeviceEnrollmentState.ENROLLED);
        when(attempts.findByJobAndStep("job-1", 0)).thenReturn(List.of(
                mock(com.securityexpert.nexus.ui2.jobs.stepattempt.StepAttempt.class)));
        read();

        assertEquals(0, shell.connects);
        assertEquals("OUTCOME_UNKNOWN", finalState);
        assertEquals("PRIOR_ATTEMPT_NOT_REPLAYED", finalReason);
    }
}
