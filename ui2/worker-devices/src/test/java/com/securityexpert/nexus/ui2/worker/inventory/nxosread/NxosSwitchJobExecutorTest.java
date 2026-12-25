package com.securityexpert.nexus.ui2.worker.inventory.nxosread;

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
import com.securityexpert.nexus.ui2.persistence.device.switchread.SwitchReadRepository;
import com.securityexpert.nexus.ui2.platform.DeviceEnrollmentState;

/**
 * The switch confirm and read against a scripted NX-OS shell: no socket or device contact; synthetic names, serials and
 * addresses only (SW-TANGO-04, SYN0..., 192.0.2.x). Proves the literals, their order, one session, what a refused command, a
 * lost session and a failed connection leave, the chassis-serial enrolment rules and that no raw answer is stored.
 */
class NxosSwitchJobExecutorTest {

    /** Contract section 3.1, copied by hand. */
    private static final List<String> LITERALS = List.of("show version | json", "show inventory | json", "show feature | json",
            "show vdc | json", "show vrf | json", "show ip interface vrf all | json", "show ip route vrf all | json",
            "show hsrp brief");

    private static final Map<String, String> SWITCH = Map.of(
            "show version | json", """
                    {"header_str":"synthetic","host_name":"SW-TANGO-04","proc_board_id":"SYN0BOARD1",
                     "nxos_ver_str":"9.3(1)","kickstart_ver_str":"9.3(1)"}""",
            "show inventory | json", """
                    {"TABLE_inv":{"ROW_inv":[
                      {"name":"Chassis","productid":"N9K-SYNTH","serialnum":"SYN0CHASSIS1"},
                      {"name":"Slot 1","productid":"N9K-LC","serialnum":"SYN0MODULE1"}]}}""",
            "show feature | json", """
                    {"TABLE_cfcFeatureCtrlTable":{"ROW_cfcFeatureCtrlTable":[
                      {"cfcFeatureCtrlName2":"hsrp_engine","cfcFeatureCtrlOpStatus2":"enabled"}]}}""",
            "show vdc | json", """
                    {"TABLE_vdc":{"ROW_vdc":{"vdc_id":"1","vdc_name":"SW-TANGO-04","state":"active"}}}""",
            "show vrf | json", """
                    {"TABLE_vrf":{"ROW_vrf":[{"vrf_name":"default","vrf_id":1,"vrf_state":"Up"},
                      {"vrf_name":"VRF-TANGO","vrf_id":"3","vrf_state":"Up"}]}}""",
            "show ip interface vrf all | json", """
                    {"TABLE_intf":{"ROW_intf":[
                      {"intf-name":"Vlan10","vrf-name-out":"default","prefix":"192.0.2.2","masklen":24,
                       "admin-state":"up","link-state":"up","proto-state":"up"},
                      {"intf-name":"Ethernet1/1.20","vrf-name-out":"VRF-TANGO","admin-state":"down"}]}}""",
            "show ip route vrf all | json", """
                    {"TABLE_vrf":{"ROW_vrf":[
                      {"vrf-name-out":"default","TABLE_addrf":{"ROW_addrf":{"addrf":"ipv4","TABLE_prefix":{"ROW_prefix":[
                         {"ipprefix":"198.51.100.0/24","attached":"FALSE","TABLE_path":{"ROW_path":[
                            {"ipnexthop":"192.0.2.1","ifname":"Vlan10","clientname":"ospf-1","pref":"110","metric":20,"ubest":"TRUE"},
                            {"ipnexthop":"192.0.2.3","ifname":"Vlan10","clientname":"ospf-1","pref":"110","metric":20,"ubest":"TRUE"}]}},
                         {"ipprefix":"203.0.113.0/24","attached":"FALSE","TABLE_path":{"ROW_path":
                            {"ifname":"Null0","clientname":"static","ubest":"TRUE"}}}]}}}},
                      {"vrf-name-out":"VRF-TANGO","TABLE_addrf":{"ROW_addrf":{"addrf":"ipv4","TABLE_prefix":{"ROW_prefix":
                         {"ipprefix":"192.0.2.64/26","attached":"TRUE","TABLE_path":{"ROW_path":
                            {"ifname":"Ethernet1/1.20","clientname":"direct","ubest":"TRUE"}}}}}}}]}}""",
            "show hsrp brief", """
                    *:IPv6 group   #:group belongs to a bundle
                                         P indicates configured to preempt.
                                         |
                     Interface   Grp  Prio P State    Active addr      Standby addr     Group addr
                      Vlan10      10   150  P Active   local            192.0.2.250      192.0.2.129     (conf)
                    """);

    private static final class Shell implements DeviceTransport {
        final List<String> commands = new ArrayList<>();
        final List<String> markers = new ArrayList<>();
        final List<Integer> timeouts = new ArrayList<>();
        Function<String, Kind> kind = command -> Kind.COMPLETED;
        Function<String, String> answer = SWITCH::get;
        ConnectResult refusal;
        int connects;
        int disconnects;

        @Override public ConnectResult connect(ConnectionTarget target, ConnectSpec spec, Duration timeout) {
            connects++;
            return refusal != null ? refusal : new ConnectResult.Authenticated(() -> "s1");
        }

        @Override public StreamedInteractiveResult execInteractiveStreaming(TransportSession session, ExecSpec spec,
                Duration timeout, String pagerMarker, LineSink sink) {
            commands.add(spec.command());
            markers.add(pagerMarker);
            timeouts.add((int) timeout.toSeconds());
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
    private final Shell shell = new Shell();
    private String finalState;
    private String finalReason;

    private static final List<GateRow> FIXTURE = GateRegistryFixtureLoader.loadFromStream(NxosSwitchJobExecutorTest.class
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
        when(devices.findEndpointByDeviceId("sw-1")).thenReturn(Optional.of(
                new EndpointRecord("endpoint-1", "sw-1", "ssh_exec", "192.0.2.10", Instant.EPOCH)));
        when(devices.recordConfirmSuccess(anyString(), any(), anyString(), anyString())).thenReturn(true);
    }

    private void device(DeviceEnrollmentState state, String recordedSerial) {
        when(devices.find("sw-1")).thenReturn(Optional.of(new DeviceRecord("sw-1", "gateway", "cisco_nxos", "manual_registration",
                Instant.EPOCH, false, state, false, "credential-ref")));
        when(devices.findConfirmFacts("sw-1")).thenReturn(recordedSerial == null ? Optional.empty()
                : Optional.of(new DeviceConfirmFacts(Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty(),
                        Optional.of(recordedSerial), Optional.of("SYN0BOARD1"), DeviceConfirmFacts.IDENTITY_MISMATCH_NONE,
                        Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty(),
                        DeviceConfirmFacts.PEER_FOLLOW_NONE, Optional.empty())));
    }

    private NxosSwitchJobExecutor executor(boolean strict) {
        GateRegistryPort gates = key -> FIXTURE.stream().filter(r -> r.key().equals(key)).toList();
        return new NxosSwitchJobExecutor(leases, attempts, devices, shell, gates, inventory, reads, strict,
                Clock.fixed(Instant.parse("2026-12-24T10:00:00Z"), ZoneOffset.UTC));
    }

    private void read() {
        executor(false).read("job-1", 1, "sw-1", "192.0.2.10", 22, "credential-ref");
    }

    private void confirm() {
        executor(false).confirm("job-1", 1, "sw-1", "192.0.2.10", 22, "credential-ref");
    }

    private SwitchReadRepository.Run saved() {
        ArgumentCaptor<SwitchReadRepository.Run> run = ArgumentCaptor.forClass(SwitchReadRepository.Run.class);
        verify(reads).save(run.capture(), anyString(), anyString());
        return run.getValue();
    }

    private static List<String> outcomes(SwitchReadRepository.Run run) {
        return run.rows().stream().map(r -> r.rowId() + ":" + r.outcome() + r.reason().map(x -> ":" + x).orElse("")).toList();
    }

    @Test
    void theRouteRowSaysWhatWasSkippedAndHowManyPathsHaveNoKnownSource() {
        device(DeviceEnrollmentState.ENROLLED, "SYN0CHASSIS1");
        String routes = """
                {"TABLE_vrf":{"ROW_vrf":[
                  {"vrf-name-out":"default","TABLE_addrf":{"ROW_addrf":{"addrf":"ipv4","TABLE_prefix":{"ROW_prefix":[
                     {"ipprefix":"198.51.100.0/24","TABLE_path":{"ROW_path":[
                        {"ipnexthop":"192.0.2.1","clientname":"eigrp-19","pref":"90"},
                        {"ipnexthop":"192.0.2.3","clientname":"mystery-TANGO","pref":"170"}]}},
                     {"ipprefix":"not-a-prefix","TABLE_path":{"ROW_path":{"clientname":"static"}}}]}}}},
                  {"vrf-name-out":"VRF-TANGO"}]}}""";
        shell.answer = command -> command.startsWith("show ip route") ? routes : SWITCH.get(command);
        read();

        SwitchReadRepository.Run run = saved();
        var row = run.rows().stream().filter(r -> r.rowId().equals("N6")).findFirst().orElseThrow();
        assertEquals("OK", row.outcome());
        assertEquals(2, row.skippedCount());
        assertEquals(Optional.of("VRF_UNREAD_1_PREFIX_1_SOURCE_1"), row.reason(), "counts only, never the word or its tag");
        assertEquals(List.of(Optional.of("eigrp"), Optional.empty()),
                run.routeDetails().stream().map(SwitchReadRepository.RouteDetail::source).toList());
        ArgumentCaptor<InventoryRun> stored = ArgumentCaptor.forClass(InventoryRun.class);
        verify(inventory).recordRun(stored.capture(), anyString(), anyString());
        assertEquals(List.of("eigrp", "unknown"), stored.getValue().contexts().stream()
                .filter(c -> c.context().equals("default")).findFirst().orElseThrow()
                .routes().stream().map(r -> r.protocol()).toList());
    }

    @Test
    void theEightLiteralsAreSentInOrderOnceOnOneSessionAndTheFactsAreStored() {
        device(DeviceEnrollmentState.ENROLLED, "SYN0CHASSIS1");
        read();

        assertEquals(LITERALS, shell.commands);
        assertEquals(List.of(30, 30, 30, 30, 30, 60, 120, 30), shell.timeouts);
        assertTrue(shell.markers.stream().allMatch("--More--"::equals));
        assertEquals(1, shell.connects);
        assertEquals(1, shell.disconnects);
        assertEquals("COMPLETED", finalState);
        assertEquals("NXOS_READ_COMPLETE", finalReason);

        SwitchReadRepository.Run run = saved();
        assertEquals("COMPLETE", run.state());
        assertEquals(List.of("default", "VRF-TANGO"), run.vrfs().stream().map(SwitchReadRepository.Vrf::name).toList());
        assertEquals("active", run.hsrpGroups().get(0).state());
        assertEquals(Optional.of("192.0.2.129"), run.hsrpGroups().get(0).virtualAddress());
        assertEquals(3, run.rows().stream().filter(r -> r.rowId().equals("N6")).findFirst().orElseThrow().itemCount().orElseThrow(),
                "route prefixes, not paths");

        ArgumentCaptor<InventoryRun> stored = ArgumentCaptor.forClass(InventoryRun.class);
        verify(inventory).recordRun(stored.capture(), anyString(), anyString());
        InventoryRun inventoryRun = stored.getValue();
        assertEquals(run.inventoryRunId(), Optional.of(inventoryRun.runId()));
        var main = inventoryRun.contexts().stream().filter(c -> c.context().equals("default")).findFirst().orElseThrow();
        assertEquals("192.0.2.2/24", main.interfaces().get(0).addresses().get(0).address());
        assertEquals("up", main.interfaces().get(0).state());
        assertEquals("vlan", main.interfaces().get(0).kind());
        assertEquals(3, main.routes().size(), "one row per path");
        assertEquals(Optional.of("DISCARD"), main.routes().get(2).nextHopKind());
        var other = inventoryRun.contexts().stream().filter(c -> c.context().equals("VRF-TANGO")).findFirst().orElseThrow();
        assertEquals("subinterface", other.interfaces().get(0).kind());
        assertEquals("down", other.interfaces().get(0).state());
        assertEquals("connected", other.routes().get(0).protocol());
        assertEquals(4, run.routeDetails().size());

        // No host name, module serial or HSRP peer address is stored.
        String all = run.toString() + inventoryRun;
        for (String absent : List.of("SW-TANGO-04", "SYN0MODULE1", "SYN0CHASSIS1", "192.0.2.250")) {
            assertFalse(all.contains(absent), absent);
        }
        verify(devices, never()).recordIdentityMismatch(anyString(), any(), any(), anyString(), anyString());
    }

    @Test
    void aRefusedCommandLeavesThatClassNotReadAndTheNextRowIsSent() {
        device(DeviceEnrollmentState.ENROLLED, "SYN0CHASSIS1");
        shell.kind = command -> command.equals("show vdc | json") ? Kind.CLI_ERROR : Kind.COMPLETED;
        read();

        assertEquals(LITERALS, shell.commands);
        SwitchReadRepository.Run run = saved();
        assertEquals("PARTIAL", run.state());
        assertTrue(outcomes(run).contains("N3:NOT_READ:COMMAND_REFUSED"), outcomes(run).toString());
        assertTrue(run.vdcs().isEmpty());
        assertEquals("COMPLETED", finalState);
        assertEquals("NXOS_READ_PARTIAL", finalReason);
    }

    private static String features(String hsrpStatus) {
        return SWITCH.get("show feature | json").replace("\"enabled\"", "\"" + hsrpStatus + "\"");
    }

    @Test
    void aSwitchWithHsrpDisabledIsNotSentTheHsrpCommandAndTheReadIsComplete() {
        device(DeviceEnrollmentState.ENROLLED, "SYN0CHASSIS1");
        shell.answer = command -> command.equals("show feature | json") ? features("disabled") : SWITCH.get(command);
        read();

        assertEquals(LITERALS.subList(0, 7), shell.commands, "one command fewer, the same order");
        SwitchReadRepository.Run run = saved();
        assertEquals("COMPLETE", run.state());
        assertTrue(outcomes(run).contains("N7:NOT_APPLICABLE:FEATURE_DISABLED"), outcomes(run).toString());
        assertTrue(run.hsrpGroups().isEmpty());
        assertEquals("COMPLETED", finalState);
        assertEquals("NXOS_READ_COMPLETE", finalReason);
    }

    @Test
    void anotherRowThatFailsStillMakesASwitchWithoutHsrpPartial() {
        device(DeviceEnrollmentState.ENROLLED, "SYN0CHASSIS1");
        shell.answer = command -> command.equals("show feature | json") ? features("disabled") : SWITCH.get(command);
        shell.kind = command -> command.equals("show vdc | json") ? Kind.CLI_ERROR : Kind.COMPLETED;
        read();

        assertEquals("PARTIAL", saved().state());
        assertEquals("NXOS_READ_PARTIAL", finalReason);
    }

    @Test
    void aRefusedHsrpCommandStaysNotReadWhenHsrpIsEnabledOrUnknown() {
        for (Kind featureRead : List.of(Kind.COMPLETED, Kind.CLI_ERROR)) {
            org.mockito.Mockito.clearInvocations(reads);
            shell.commands.clear();
            device(DeviceEnrollmentState.ENROLLED, "SYN0CHASSIS1");
            shell.kind = command -> command.equals("show hsrp brief") ? Kind.CLI_ERROR
                    : command.equals("show feature | json") ? featureRead : Kind.COMPLETED;
            read();

            assertEquals(LITERALS, shell.commands);
            SwitchReadRepository.Run run = saved();
            assertEquals("PARTIAL", run.state());
            assertTrue(outcomes(run).contains("N7:NOT_READ:COMMAND_REFUSED"), outcomes(run).toString());
        }
    }

    @Test
    void aLostSessionSendsNothingMoreAndTheRestAreNotSent() {
        device(DeviceEnrollmentState.ENROLLED, "SYN0CHASSIS1");
        shell.kind = command -> command.equals("show vrf | json") ? Kind.SESSION_LOST : Kind.COMPLETED;
        read();

        assertEquals(LITERALS.subList(0, 5), shell.commands);
        SwitchReadRepository.Run run = saved();
        assertEquals(List.of("N1:OK", "N2:OK", "N10:OK", "N3:OK", "N4:NOT_READ:SESSION_LOST", "N5:NOT_SENT:SESSION_LOST",
                "N6:NOT_SENT:SESSION_LOST", "N7:NOT_SENT:SESSION_LOST"), outcomes(run));
        assertEquals("PARTIAL", run.state());
        assertEquals(Optional.empty(), run.inventoryRunId(), "no interface or route was read");
        verify(inventory, never()).recordRun(any(), anyString(), anyString());
        assertEquals("FAILED", finalState);
        assertEquals("SESSION_LOST", finalReason);
    }

    @Test
    void aFailedLoginSendsNothingAndRecordsEveryRowAsNotSent() {
        device(DeviceEnrollmentState.ENROLLED, "SYN0CHASSIS1");
        shell.refusal = new ConnectResult.AuthenticationFailed("AUTH_FAILED");
        read();

        assertTrue(shell.commands.isEmpty());
        assertEquals(1, shell.connects, "no retry");
        SwitchReadRepository.Run run = saved();
        assertEquals("FAILED", run.state());
        assertTrue(outcomes(run).stream().allMatch(o -> o.endsWith(":NOT_SENT:AUTH_FAILED")), outcomes(run).toString());
        assertEquals("FAILED", finalState);
        assertEquals("AUTH_FAILED", finalReason);
    }

    @Test
    void theConfirmReadsTheTwoIdentityRowsAndTheChassisSerialBecomesTheBaseline() {
        device(DeviceEnrollmentState.DRAFT, null);
        confirm();

        assertEquals(LITERALS.subList(0, 2), shell.commands);
        assertEquals(1, shell.connects);
        ArgumentCaptor<DeviceConfirmFacts> facts = ArgumentCaptor.forClass(DeviceConfirmFacts.class);
        verify(devices).recordConfirmSuccess(anyString(), facts.capture(), anyString(), anyString());
        assertEquals(Optional.of("SYN0CHASSIS1"), facts.getValue().recordedIdentityPrimary());
        assertEquals(Optional.of("SYN0BOARD1"), facts.getValue().recordedIdentitySecondary());
        assertEquals(Optional.of("N9K-SYNTH"), facts.getValue().observedModel());
        assertEquals(Optional.of("9.3(1)"), facts.getValue().observedSoftwareVersion());
        assertEquals(Optional.empty(), facts.getValue().observedHostname(), "the host name is not stored");
        assertEquals("COMPLETED", finalState);
    }

    @Test
    void withoutAReadableChassisSerialTheSwitchStaysDraft() {
        device(DeviceEnrollmentState.DRAFT, null);
        shell.answer = command -> command.equals("show inventory | json")
                ? "{\"TABLE_inv\":{\"ROW_inv\":{\"name\":\"Slot 1\",\"serialnum\":\"SYN0MODULE1\"}}}" : SWITCH.get(command);
        confirm();

        verify(devices, never()).recordConfirmSuccess(anyString(), any(), anyString(), anyString());
        assertEquals("FAILED", finalState);
        assertEquals("CHASSIS_SERIAL_NOT_READ", finalReason);
    }

    @Test
    void aChangedSerialWarnsAndTheReadContinuesWithoutReplacingTheBaseline() {
        device(DeviceEnrollmentState.ENROLLED, "SYN0CHASSIS0");
        read();

        verify(devices).recordIdentityMismatch("sw-1", Optional.of("SYN0CHASSIS1"), Optional.of("SYN0BOARD1"), "system:worker",
                "nxos_switch_identity_mismatch");
        verify(devices, never()).recordConfirmSuccess(anyString(), any(), anyString(), anyString());
        assertEquals(LITERALS, shell.commands);
        assertEquals("COMPLETED", finalState);
    }

    @Test
    void underTheStrictPostureAChangedSerialStopsAfterTheIdentityRows() {
        device(DeviceEnrollmentState.ENROLLED, "SYN0CHASSIS0");
        executor(true).read("job-1", 1, "sw-1", "192.0.2.10", 22, "credential-ref");

        assertEquals(LITERALS.subList(0, 2), shell.commands);
        assertEquals("FAILED", finalState);
        assertEquals("IDENTITY_MISMATCH", finalReason);
        assertEquals("FAILED", saved().state(), "nothing read from another unit is kept");
        verify(inventory, never()).recordRun(any(), anyString(), anyString());
    }

    @Test
    void aDraftSwitchIsNotReadAndAnEnrolledOneIsNotConfirmed() {
        device(DeviceEnrollmentState.DRAFT, null);
        read();
        assertEquals("REJECTED", finalState);
        device(DeviceEnrollmentState.ENROLLED, "SYN0CHASSIS1");
        confirm();
        assertEquals("REJECTED", finalState);
        assertEquals(0, shell.connects);
    }
}
