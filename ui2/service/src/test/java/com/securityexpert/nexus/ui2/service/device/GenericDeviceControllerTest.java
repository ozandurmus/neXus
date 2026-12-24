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

import com.securityexpert.nexus.ui2.persistence.device.DeviceDeclaredNameRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRecord;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceSummaryRecord;
import com.securityexpert.nexus.ui2.persistence.diagnostic.GenericDeviceConnectionRepository;
import com.securityexpert.nexus.ui2.platform.DeviceEnrollmentState;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;

/** The Generic Devices list: stored state, masked for the replay viewer, no address. */
class GenericDeviceControllerTest {

    private static final String HOST = "sw-raw-host-01";
    private static final String ADDRESS = "192.0.2.44";

    private final DeviceRepository devices = mock(DeviceRepository.class);
    private final GenericDeviceConnectionRepository connections = mock(GenericDeviceConnectionRepository.class);
    private final GenericDeviceController controller = new GenericDeviceController(devices,
            DeviceDeclaredNameRepository.NONE, connections, new TopologyNamePseudonymizer(new byte[32]));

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
