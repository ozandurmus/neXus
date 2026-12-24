package com.securityexpert.nexus.ui2.service.device.diagnostic;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.time.Instant;
import java.util.Optional;

import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;

import com.securityexpert.nexus.ui2.persistence.device.DeviceRecord;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.diagnostic.GenericDeviceConnectionRepository;
import com.securityexpert.nexus.ui2.platform.DeviceEnrollmentState;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;

/** The manual connection check is queued once, for an enabled Generic Device only. */
class GenericDeviceCheckControllerTest {

    private final DeviceRepository devices = mock(DeviceRepository.class);
    private final GenericDeviceConnectionRepository connections = mock(GenericDeviceConnectionRepository.class);
    private final GenericDeviceCheckController controller = new GenericDeviceCheckController(devices, connections);

    private static DeviceRecord record(String id, String vendor, boolean disabled) {
        return new DeviceRecord(id, "gateway", vendor, "manual_registration", Instant.EPOCH, false,
                DeviceEnrollmentState.DRAFT, disabled, "cred-1");
    }

    private static MockHttpServletRequest request() {
        var request = new MockHttpServletRequest();
        request.setAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE, "synthetic-actor");
        return request;
    }

    @Test
    void aManualCheckIsQueuedOnceForAGenericDeviceOnly() {
        when(devices.find("dev-1")).thenReturn(Optional.of(record("dev-1", "f5_bigip", false)));
        when(devices.find("dev-fw")).thenReturn(Optional.of(record("dev-fw", "check_point", false)));
        when(devices.find("dev-off")).thenReturn(Optional.of(record("dev-off", "cisco_apic", true)));
        when(devices.find("dev-none")).thenReturn(Optional.empty());
        when(connections.requestCheck("dev-1", "synthetic-actor", "generic_device_check")).thenReturn(true, false);

        var first = controller.check("dev-1", request());
        assertEquals(202, first.getStatusCode().value());
        assertEquals("REQUESTED", first.getBody().get("outcome"));
        assertEquals("ALREADY_REQUESTED", controller.check("dev-1", request()).getBody().get("outcome"));
        assertEquals(404, controller.check("dev-fw", request()).getStatusCode().value());
        assertEquals(404, controller.check("dev-none", request()).getStatusCode().value());
        assertEquals(409, controller.check("dev-off", request()).getStatusCode().value());
        verify(connections, never()).requestCheck(eq("dev-fw"), any(), any());
        verify(connections, never()).requestCheck(eq("dev-off"), any(), any());
    }
}
