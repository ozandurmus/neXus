package com.securityexpert.nexus.ui2.service.device.diagnostic;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.startsWith;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import java.time.Instant;
import java.util.Map;
import java.util.Optional;

import jakarta.servlet.http.HttpServletRequest;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.jobs.admission.AdmissionResult;
import com.securityexpert.nexus.ui2.jobs.admission.JobAdmissionService;
import com.securityexpert.nexus.ui2.jobs.diagnostic.NexusCommandMeasurement;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRecord;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.device.EndpointRecord;
import com.securityexpert.nexus.ui2.platform.AuthzOutcome;
import com.securityexpert.nexus.ui2.platform.DeviceEnrollmentState;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;
import com.securityexpert.nexus.ui2.service.security.RbacEvaluator;

/** Admission of the Nexus command measurement: typed intent only, security_admin only, nothing when the setting is off. */
class NexusMeasurementServiceTest {
    private static final String REQUEST = "00000000-0000-4000-8000-000000000001";

    private static DeviceRepository devices(String vendor) {
        DeviceRepository devices = mock(DeviceRepository.class);
        when(devices.find("device-1")).thenReturn(Optional.of(new DeviceRecord("device-1", "gateway", vendor, "manual",
                Instant.now(), false, DeviceEnrollmentState.ENROLLED, false, "credential-ref")));
        when(devices.findEndpointByDeviceId("device-1")).thenReturn(Optional.of(
                new EndpointRecord("endpoint-1", "device-1", "ssh_exec", "192.0.2.1", Instant.now())));
        return devices;
    }

    @Test
    void theSettingOffRefusesWithoutAdmittingAnything() {
        JobAdmissionService admission = mock(JobAdmissionService.class);
        for (String off : new String[] {null, "", "N99"}) {
            var service = new NexusMeasurementService(devices("cisco_nxos"), admission,
                    new NexusCommandMeasurement.Settings(off, null));
            var refused = assertInstanceOf(AdmissionResult.Refused.class, service.submit("device-1", REQUEST, "synthetic-actor"));
            assertEquals("N99".equals(off) ? "NEXUS_MEASUREMENT_SETTING_INVALID" : "NEXUS_MEASUREMENT_NOT_ALLOWED", refused.code());
        }
        verifyNoInteractions(admission);
    }

    @Test
    void onlyACiscoNxosSwitchIsATarget() {
        JobAdmissionService admission = mock(JobAdmissionService.class);
        var service = new NexusMeasurementService(devices("cisco_asa"), admission, new NexusCommandMeasurement.Settings("N10", null));
        assertEquals("NEXUS_MEASUREMENT_TARGET_INVALID",
                assertInstanceOf(AdmissionResult.Refused.class, service.submit("device-1", REQUEST, "a")).code());
        assertEquals("NEXUS_MEASUREMENT_TARGET_INVALID",
                assertInstanceOf(AdmissionResult.Refused.class, service.submit("device-unknown", REQUEST, "a")).code());
        assertEquals("INVALID_REQUEST_ID",
                assertInstanceOf(AdmissionResult.Refused.class, service.submit("device-1", "not-a-uuid", "a")).code());
        verifyNoInteractions(admission);
    }

    @Test
    void anEnabledRowAdmitsTheTypedJobForTheDevice() {
        JobAdmissionService admission = mock(JobAdmissionService.class);
        when(admission.submitTopologyMeasurement(anyString(), anyString(), anyString(), anyString(), anyString()))
                .thenReturn(new AdmissionResult.Admitted("job-1"));
        var service = new NexusMeasurementService(devices("cisco_nxos"), admission, new NexusCommandMeasurement.Settings("N10", null));
        assertEquals(new AdmissionResult.Admitted("job-1"), service.submit("device-1", REQUEST, "synthetic-actor"));
        verify(admission).submitTopologyMeasurement(eq(NexusCommandMeasurement.CAPABILITY), eq("device-1"), startsWith("nexus-measure:device-1:"),
                eq("synthetic-actor"), eq(ActionRegistry.FMG_DIAGNOSTIC_RUN));
    }

    // ------------------------------------------------------------------ the controller's typed intent

    private static RbacEvaluator.Decision decision(AuthzOutcome outcome) {
        return new RbacEvaluator.Decision(outcome, Optional.empty(), Optional.empty(), Optional.empty());
    }

    private static HttpServletRequest request(boolean replayViewer) {
        var request = mock(HttpServletRequest.class);
        when(request.getAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE)).thenReturn("synthetic-actor");
        when(request.getAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE)).thenReturn(replayViewer ? true : null);
        return request;
    }

    @Test
    void theControllerAdmitsTheTypedIntentForASecurityAdminOnly() {
        var rbac = mock(RbacEvaluator.class);
        var nexus = mock(NexusMeasurementService.class);
        when(nexus.submit(any(), any(), any())).thenReturn(new AdmissionResult.Admitted("job-1"));
        var controller = new DiagnosticController(mock(DiagnosticService.class), rbac);
        controller.setNexusMeasurement(nexus);
        Map<String, Object> body = Map.of("job_type", NexusCommandMeasurement.CAPABILITY, "device_id", "device-1", "request_id", REQUEST);

        // aiview: refused, even though the route admits it for the class 0 diagnostic reads
        when(rbac.evaluate(eq("synthetic-actor"), any(), any())).thenReturn(decision(AuthzOutcome.PERMITTED));
        assertEquals(403, controller.run(body, request(true)).getStatusCode().value());
        // not a security_admin
        when(rbac.evaluate(eq("synthetic-actor"), any(), any())).thenReturn(decision(AuthzOutcome.DENIED));
        assertEquals(403, controller.run(body, request(false)).getStatusCode().value());
        verifyNoInteractions(nexus);
        // no command, row or literal is accepted from the client
        when(rbac.evaluate(eq("synthetic-actor"), any(), any())).thenReturn(decision(AuthzOutcome.PERMITTED));
        for (Map<String, Object> bad : java.util.List.<Map<String, Object>>of(
                Map.of("job_type", NexusCommandMeasurement.CAPABILITY, "device_id", "device-1", "command", "show version | json"),
                Map.of("job_type", NexusCommandMeasurement.CAPABILITY, "device_id", "device-1", "rows", "N1"),
                Map.of("job_type", "diagnostic_read", "device_id", "device-1"),
                Map.of("job_type", NexusCommandMeasurement.CAPABILITY))) {
            assertEquals(400, controller.run(bad, request(false)).getStatusCode().value(), bad.toString());
        }
        verifyNoInteractions(nexus);
        // a security_admin
        var response = controller.run(body, request(false));
        assertEquals(202, response.getStatusCode().value());
        verify(nexus).submit("device-1", REQUEST, "synthetic-actor");
    }
}
