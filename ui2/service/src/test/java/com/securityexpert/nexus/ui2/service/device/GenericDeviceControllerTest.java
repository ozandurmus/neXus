package com.securityexpert.nexus.ui2.service.device;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;

import com.securityexpert.nexus.ui2.persistence.device.DeviceConfirmFacts;
import com.securityexpert.nexus.ui2.persistence.device.DeviceDeclaredNameRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRecord;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceSummaryRecord;
import com.securityexpert.nexus.ui2.persistence.device.switchread.SwitchReadRepository;
import com.securityexpert.nexus.ui2.persistence.diagnostic.GenericDeviceConnectionRepository;
import com.securityexpert.nexus.ui2.persistence.jobrecords.JobRecordDao;
import com.securityexpert.nexus.ui2.persistence.jobrecords.JobRow;
import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository;
import com.securityexpert.nexus.ui2.platform.DeviceEnrollmentState;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;

/** The Generic Devices list: stored state, masked for the replay viewer, no address. */
class GenericDeviceControllerTest {

    private static final String HOST = "sw-raw-host-01";
    private static final String ADDRESS = "192.0.2.44";

    private final DeviceRepository devices = mock(DeviceRepository.class);
    private final GenericDeviceConnectionRepository connections = mock(GenericDeviceConnectionRepository.class);
    private final SwitchReadRepository switchReads = mock(SwitchReadRepository.class);
    private final JobRecordDao jobs = mock(JobRecordDao.class);
    private final TopologySourceRepository sources = mock(TopologySourceRepository.class);
    private final GenericDeviceController controller = new GenericDeviceController(devices,
            DeviceDeclaredNameRepository.NONE, connections, new TopologyNamePseudonymizer(new byte[32]), switchReads, jobs, sources);

    private static DeviceSummaryRecord summary(String id, Optional<String> hostname) {
        return new DeviceSummaryRecord(id, "gateway", "cisco_nxos", DeviceEnrollmentState.DRAFT, hostname, Optional.empty(),
                Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty(),
                Optional.empty(), Optional.of(ADDRESS), Optional.of(ADDRESS));
    }

    private static DeviceRecord record(String id, String vendor, boolean disabled) {
        return new DeviceRecord(id, "gateway", vendor, "manual_registration", Instant.EPOCH, false,
                DeviceEnrollmentState.DRAFT, disabled, "cred-1");
    }

    private static MockHttpServletRequest request(boolean replayViewer) {
        var request = new MockHttpServletRequest();
        request.setAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE, "synthetic-actor");
        if (replayViewer) request.setAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE, Boolean.TRUE);
        return request;
    }

    @BeforeEach
    void seed() {
        when(devices.listGeneric()).thenReturn(List.of(summary("dev-1", Optional.of(HOST)), summary("dev-2", Optional.empty())));
        var at = Instant.parse("2026-12-24T06:00:00Z");
        when(connections.connections()).thenReturn(Map.of("dev-1", new GenericDeviceConnectionRepository.Connection("dev-1",
                at, GenericDeviceConnectionRepository.Result.TIMEOUT, 2,
                GenericDeviceConnectionRepository.State.NOT_REACHABLE, at)));
        when(connections.pendingRequests()).thenReturn(Set.of("dev-2"));
        when(devices.find("dev-2")).thenReturn(Optional.of(record("dev-2", "cisco_nxos", true)));
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> rows(GenericDeviceResponse response) {
        return (List<Map<String, Object>>) response.body().get("devices");
    }

    @Test
    void theListShowsTheStateAndNeverShowsAnUncheckedDeviceAsReachable() {
        var response = controller.list(request(false)).getBody();
        var rows = rows(response);
        assertFalse(response.masked());
        assertEquals(HOST, rows.get(0).get("name"));
        assertEquals("NOT_REACHABLE", rows.get(0).get("connection_state"));
        assertEquals("TIMEOUT", rows.get(0).get("last_check_result"));
        assertNull(rows.get(0).get("last_successful_read_at"));
        assertEquals("UNKNOWN", rows.get(1).get("connection_state"));
        assertNull(rows.get(1).get("last_checked_at"));
        assertEquals(true, rows.get(1).get("check_requested"));
        assertEquals(2, response.body().get("total"));
        assertEquals(false, rows.get(0).get("disabled"));
        assertEquals(true, rows.get(1).get("disabled"));
    }

    @Test
    @SuppressWarnings("unchecked")
    void theMaskedViewOfAReadSwitchCarriesCountsAndClosedCodesOnly() {
        var at = Instant.parse("2026-12-24T07:00:00Z");
        var ok = new SwitchReadRepository.RowOutcome("N6", "OK", Optional.empty(), Optional.of(3), 1, at);
        var refused = new SwitchReadRepository.RowOutcome("N3", "NOT_READ", Optional.of("COMMAND_REFUSED"), Optional.empty(), 0, at);
        when(switchReads.summaries(List.of("dev-1", "dev-2"))).thenReturn(Map.of("dev-1", new SwitchReadRepository.Summary(
                Optional.of(new SwitchReadRepository.LastRun(at, "PARTIAL", List.of(refused, ok))), Optional.of(at), List.of(ok))));
        when(devices.findConfirmFacts("dev-1")).thenReturn(Optional.of(new DeviceConfirmFacts(Optional.empty(), Optional.empty(),
                Optional.empty(), Optional.empty(), Optional.of("SYNTH-SN-1"), Optional.of("SYNTH-BOARD-1"),
                DeviceConfirmFacts.IDENTITY_MISMATCH_OPEN, Optional.of("SYNTH-SN-2"), Optional.empty(), Optional.empty(),
                Optional.empty(), DeviceConfirmFacts.PEER_FOLLOW_NONE, Optional.empty())));
        when(jobs.findMostRecentByTargetDeviceId("dev-1")).thenReturn(Optional.of(new JobRow("job-1", "nxos_inventory_read",
                "dev-1", "read", "COMPLETED", null, 1, null, "NXOS_READ_PARTIAL", "device", "dev-1")));

        var response = controller.list(request(true)).getBody();
        var row = rows(response).get(0);
        assertEquals(true, row.get("identity_warning"));
        assertEquals(at.toString(), row.get("last_successful_read_at"));
        assertEquals("PARTIAL", ((Map<String, Object>) row.get("read")).get("state"));
        assertEquals("NXOS_READ_PARTIAL", ((Map<String, Object>) row.get("last_job")).get("reason"));
        String all = response.body().toString();
        assertTrue(all.contains("COMMAND_REFUSED"), "a row not read says why");
        assertFalse(all.contains("SYNTH-"), "no serial or board id");
        assertFalse(all.contains(HOST));
        // A switch never read stays null, never zero.
        assertNull(rows(response).get(1).get("read"));
        assertNull(rows(response).get(1).get("last_successful_read_at"));
    }

    @Test
    @SuppressWarnings("unchecked")
    void aFailedApicReadIsNeverShownAsASuccessfulOneAndKeepsTheEarlierCountsWithTheirAge() {
        var apic = new DeviceSummaryRecord("dev-3", "management_server", "cisco_apic", DeviceEnrollmentState.ENROLLED,
                Optional.of(HOST), Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty(),
                Optional.empty(), Optional.empty(), Optional.empty(), Optional.of(ADDRESS), Optional.of(ADDRESS));
        when(devices.listGeneric()).thenReturn(List.of(apic));
        var failedAt = Instant.parse("2026-12-24T07:00:00Z");
        var completeAt = Instant.parse("2026-12-23T07:00:00Z");
        var kind = TopologySourceRepository.SourceKind.ACI_APIC;
        when(sources.latestRun("dev-3")).thenReturn(Optional.of(new TopologySourceRepository.Run("run-2", kind,
                TopologySourceRepository.RunState.FAILED, "CERTIFICATE_CHANGED", failedAt, failedAt)));
        when(sources.latestCompleteRun("dev-3")).thenReturn(Optional.of(new TopologySourceRepository.Run("run-1", kind,
                TopologySourceRepository.RunState.COMPLETE, null, completeAt, completeAt)));
        when(sources.outcomes("run-2")).thenReturn(Map.of(
                TopologySourceRepository.Request.A0a, TopologySourceRepository.Outcome.HTTP_ERROR,
                TopologySourceRepository.Request.A1, TopologySourceRepository.Outcome.NOT_SENT));
        when(sources.classCounts("dev-3")).thenReturn(List.of(new TopologySourceRepository.ClassCount(
                TopologySourceRepository.Request.A1, 4, completeAt)));
        when(jobs.findMostRecentByTargetDeviceId("dev-3")).thenReturn(Optional.of(new JobRow("job-3", "apic_topology_read",
                "dev-3", "read", "FAILED", null, 1, null, "CERTIFICATE_CHANGED", "device", "dev-3")));

        for (boolean replayViewer : new boolean[] {false, true}) {
            var response = controller.list(request(replayViewer)).getBody();
            var row = rows(response).get(0);
            assertEquals(true, row.get("read_supported"));
            assertEquals(completeAt.toString(), row.get("last_successful_read_at"));
            assertEquals("CERTIFICATE_CHANGED", ((Map<String, Object>) row.get("last_job")).get("reason"));
            var read = (Map<String, Object>) row.get("read");
            assertEquals("FAILED", read.get("state"));
            var requests = (List<Map<String, Object>>) read.get("rows");
            assertEquals(1, requests.size(), "a session request is no class");
            assertEquals("NOT_SENT", requests.get(0).get("outcome"));
            var held = ((List<Map<String, Object>>) read.get("classes")).get(0);
            assertEquals(4, held.get("items"));
            assertEquals(completeAt.toString(), held.get("read_at"));
            if (replayViewer) {
                assertFalse(response.body().toString().contains(HOST));
                assertFalse(response.body().toString().contains(ADDRESS));
            }
        }
    }

    @Test
    @SuppressWarnings("unchecked")
    void theMaskedViewOfAReadNetscalerCarriesCountsAndClosedCodesAndNoNameOrAddress() {
        var unit = new DeviceSummaryRecord("dev-4", "gateway", "citrix_adc", DeviceEnrollmentState.ENROLLED,
                Optional.of(HOST), Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty(),
                Optional.empty(), Optional.empty(), Optional.empty(), Optional.of(ADDRESS), Optional.of(ADDRESS));
        when(devices.listGeneric()).thenReturn(List.of(unit));
        var at = Instant.parse("2026-12-25T07:00:00Z");
        var run = new TopologySourceRepository.Run("run-1", TopologySourceRepository.SourceKind.CITRIX_ADC,
                TopologySourceRepository.RunState.COMPLETE, null, at, at);
        when(sources.latestRun("dev-4")).thenReturn(Optional.of(run));
        when(sources.latestCompleteRun("dev-4")).thenReturn(Optional.of(run));
        when(sources.outcomes("run-1")).thenReturn(Map.of(TopologySourceRepository.Request.N9,
                TopologySourceRepository.Outcome.NO_OBJECTS_RETURNED));
        when(sources.classCounts("dev-4")).thenReturn(List.of(new TopologySourceRepository.ClassCount(
                TopologySourceRepository.Request.N7, 5, at)));
        when(jobs.findMostRecentByTargetDeviceId("dev-4")).thenReturn(Optional.of(new JobRow("job-4",
                "netscaler_topology_read", "dev-4", "read", "COMPLETED", null, 1, null, "NETSCALER_READ_COMPLETE", "device",
                "dev-4")));

        var response = controller.list(request(true)).getBody();
        var row = rows(response).get(0);

        assertEquals(true, row.get("read_supported"));
        assertEquals(at.toString(), row.get("last_successful_read_at"));
        assertEquals("NETSCALER_READ_COMPLETE", ((Map<String, Object>) row.get("last_job")).get("reason"));
        var read = (Map<String, Object>) row.get("read");
        var request = ((List<Map<String, Object>>) read.get("rows")).get(0);
        assertEquals("NOT_READ", request.get("outcome"), "no objects returned is not an empty class");
        assertEquals("NO_OBJECTS_RETURNED", request.get("reason"));
        assertEquals(5, ((List<Map<String, Object>>) read.get("classes")).get(0).get("items"));
        assertFalse(response.body().toString().contains(HOST));
        assertFalse(response.body().toString().contains(ADDRESS));
    }

    @Test
    void aConfirmedSwitchShowsItsNextReadAndTheAgeAndStalenessOfTheCompleteOne() {
        var enrolled = new DeviceSummaryRecord("dev-5", "gateway", "cisco_nxos", DeviceEnrollmentState.ENROLLED,
                Optional.of(HOST), Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty(),
                Optional.empty(), Optional.empty(), Optional.empty(), Optional.of(ADDRESS), Optional.of(ADDRESS));
        when(devices.listGeneric()).thenReturn(List.of(enrolled, summary("dev-2", Optional.empty())));
        var complete = Instant.parse("2026-12-23T03:01:00Z"); // 06:01 Istanbul
        when(switchReads.latestCompleteReadAt("dev-5")).thenReturn(Optional.of(complete));
        var now = java.time.Clock.fixed(Instant.parse("2026-12-25T09:00:00Z"), java.time.ZoneOffset.UTC);

        for (boolean on : new boolean[] {true, false}) {
            var rows = rows(new GenericDeviceController(devices, DeviceDeclaredNameRepository.NONE, connections,
                    new TopologyNamePseudonymizer(new byte[32]), switchReads, jobs, sources, family -> on, now)
                    .list(request(false)).getBody());
            var row = rows.get(0);
            assertEquals(complete.toString(), row.get("last_complete_read_at"));
            assertEquals(true, row.get("read_stale"), "the read of 24 December was missed more than 24 hours ago");
            assertEquals(on ? "2026-12-26T03:00:00Z" : null, row.get("next_scheduled_read_at"));
            assertEquals(!on, row.get("scheduled_reads_off"));
            // A draft, disabled switch has no planned read and no age.
            assertNull(rows.get(1).get("next_scheduled_read_at"));
            assertNull(rows.get(1).get("last_complete_read_at"));
            assertNull(rows.get(1).get("read_stale"));
        }
    }

    @Test
    @SuppressWarnings("unchecked")
    void theMaskedViewOfAnF5CarriesItsStateAndAClosedCodeOnlyAndOffersTheConfirmWhileDraft() {
        var draft = new DeviceSummaryRecord("lb-1", "gateway", "f5_bigip", DeviceEnrollmentState.DRAFT, Optional.of(HOST),
                Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty(),
                Optional.empty(), Optional.empty(), Optional.of(ADDRESS), Optional.of(ADDRESS));
        var enrolled = new DeviceSummaryRecord("lb-2", "gateway", "f5_bigip", DeviceEnrollmentState.ENROLLED, Optional.empty(),
                Optional.empty(), Optional.of("21.1"), Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty(),
                Optional.empty(), Optional.empty(), Optional.of(ADDRESS), Optional.of(ADDRESS));
        when(devices.listGeneric()).thenReturn(List.of(draft, enrolled));
        when(jobs.findMostRecentByTargetDeviceId("lb-1")).thenReturn(Optional.of(new JobRow("job-1", "device_confirm_f5_bigip",
                "lb-1", "read", "FAILED", null, 1, null, "HOST_KEY_MISMATCH", "device", "lb-1")));
        when(jobs.findMostRecentByTargetDeviceId("lb-2")).thenReturn(Optional.of(new JobRow("job-2", "device_confirm_f5_bigip",
                "lb-2", "read", "COMPLETED", null, 1, null, "F5_CONFIRMED_IDENTITY_UNKNOWN", "device", "lb-2")));

        var response = controller.list(request(true)).getBody();
        var rows = rows(response);
        assertEquals(true, rows.get(0).get("read_supported"), "a DRAFT unit can be confirmed");
        assertEquals("confirm", ((Map<String, Object>) rows.get(0).get("last_job")).get("kind"));
        assertEquals("HOST_KEY_MISMATCH", ((Map<String, Object>) rows.get(0).get("last_job")).get("reason"));
        assertEquals(true, rows.get(1).get("read_supported"), "an enrolled unit is read by hand");
        assertEquals("COMPLETED", ((Map<String, Object>) rows.get(1).get("last_job")).get("state"));
        for (var row : rows) {
            assertNull(row.get("read"));
            assertNull(row.get("last_successful_read_at"), "a confirm is not a read");
            assertNull(row.get("next_scheduled_read_at"), "no schedule");
            assertNull(row.get("read_stale"), "without a schedule nothing turns stale");
        }
        String all = response.body().toString();
        assertFalse(all.contains(HOST), "no hostname");
        assertFalse(all.contains(ADDRESS), "no address");
        assertNull(((Map<String, Object>) rows.get(0).get("last_job")).get("reason_words"));

        // A login that sent no password is a failed job with its own words, for the screen and the CLI.
        when(jobs.findMostRecentByTargetDeviceId("lb-1")).thenReturn(Optional.of(new JobRow("job-3", "device_confirm_f5_bigip",
                "lb-1", "read", "FAILED", null, 1, null, "LOGIN_QUESTION_NOT_ANSWERED_ECHO", "device", "lb-1")));
        var asked = (Map<String, Object>) rows(controller.list(request(true)).getBody()).get(0).get("last_job");
        assertEquals("FAILED", asked.get("state"));
        assertEquals("LOGIN_QUESTION_NOT_ANSWERED_ECHO", asked.get("reason"));
        assertEquals("the unit asked a question that is not answered; no password was sent (visible answer)",
                asked.get("reason_words"));
    }

    @Test
    void theReplayViewerGetsPseudonymsAndNoAddress() {
        var response = controller.list(request(true)).getBody();
        String all = response.body().toString();
        assertTrue(response.masked());
        assertFalse(all.contains(HOST), "no hostname");
        assertFalse(all.contains(ADDRESS), "no address");
        var names = new TopologyNamePseudonymizer(new byte[32]);
        assertEquals(names.maskDeviceName(HOST, null, "dev-1"), rows(response).get(0).get("name"));
        assertEquals(names.maskManagedDeviceName("dev-2"), rows(response).get(1).get("name"));
    }
}
