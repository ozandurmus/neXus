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
import com.securityexpert.nexus.ui2.jobs.diagnostic.ApicCommandMeasurement;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRecord;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.device.EndpointRecord;
import com.securityexpert.nexus.ui2.platform.AuthzOutcome;
import com.securityexpert.nexus.ui2.platform.DeviceEnrollmentState;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;
import com.securityexpert.nexus.ui2.service.security.RbacEvaluator;

/** Admission of the APIC measurement: typed intent only, security_admin only, nothing when the setting is off. */
class ApicMeasurementServiceTest {
    private static final String REQUEST = "00000000-0000-4000-8000-000000000003";

    private static DeviceRepository devices(String vendor, String role, String transport) {
        DeviceRepository devices = mock(DeviceRepository.class);
        when(devices.find("device-1")).thenReturn(Optional.of(new DeviceRecord("device-1", role, vendor, "manual",
                Instant.now(), false, DeviceEnrollmentState.ENROLLED, false, "credential-ref")));
        when(devices.findEndpointByDeviceId("device-1")).thenReturn(Optional.of(
                new EndpointRecord("endpoint-1", "device-1", transport, "198.51.100.40", Instant.now())));
        return devices;
    }

    private static DeviceRepository apic() {
        return devices("cisco_apic", "management_server", "https");
    }

    @Test
    void theSettingOffRefusesWithoutAdmittingAnything() {
        JobAdmissionService admission = mock(JobAdmissionService.class);
        for (String off : new String[] {null, "", "A1", "A0b", "A16"}) {
            var service = new ApicMeasurementService(apic(), admission, new ApicCommandMeasurement.Settings(off));
            var refused = assertInstanceOf(AdmissionResult.Refused.class, service.submit("device-1", REQUEST, "synthetic-actor"));
            boolean invalid = off != null && !off.isEmpty();
            assertEquals(invalid ? "APIC_MEASUREMENT_SETTING_INVALID" : "APIC_MEASUREMENT_NOT_ALLOWED", refused.code(),
                    String.valueOf(off));
        }
        verifyNoInteractions(admission);
    }

    @Test
    void onlyAnApicManagementServerOverHttpsIsATarget() {
        JobAdmissionService admission = mock(JobAdmissionService.class);
        var settings = new ApicCommandMeasurement.Settings("A0a");
        for (var devices : new DeviceRepository[] {devices("cisco_nxos", "management_server", "https"),
                devices("cisco_apic", "gateway", "https"), devices("cisco_apic", "management_server", "ssh_exec")}) {
            var service = new ApicMeasurementService(devices, admission, settings);
            assertEquals("APIC_MEASUREMENT_TARGET_INVALID",
                    assertInstanceOf(AdmissionResult.Refused.class, service.submit("device-1", REQUEST, "a")).code());
            assertEquals("APIC_MEASUREMENT_TARGET_INVALID",
                    assertInstanceOf(AdmissionResult.Refused.class, service.submit("device-unknown", REQUEST, "a")).code());
        }
        var service = new ApicMeasurementService(apic(), admission, settings);
        assertEquals("INVALID_REQUEST_ID",
                assertInstanceOf(AdmissionResult.Refused.class, service.submit("device-1", "not-a-uuid", "a")).code());
        assertEquals("DEVICE_ID_INVALID",
                assertInstanceOf(AdmissionResult.Refused.class, service.submit(" ", REQUEST, "a")).code());
        verifyNoInteractions(admission);
    }

    @Test
    void anEnabledSettingAdmitsTheTypedJobForTheDevice() {
        JobAdmissionService admission = mock(JobAdmissionService.class);
        when(admission.submitTopologyMeasurement(anyString(), anyString(), anyString(), anyString(), anyString()))
                .thenReturn(new AdmissionResult.Admitted("job-1"));
        var service = new ApicMeasurementService(apic(), admission, new ApicCommandMeasurement.Settings("A0a,A15,A0b"));
        assertEquals(new AdmissionResult.Admitted("job-1"), service.submit("device-1", REQUEST, "synthetic-actor"));
        verify(admission).submitTopologyMeasurement(eq(ApicCommandMeasurement.CAPABILITY), eq("device-1"), startsWith("apic-measure:device-1:"),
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
        var apic = mock(ApicMeasurementService.class);
        var nexus = mock(NexusMeasurementService.class);
        when(apic.submit(any(), any(), any())).thenReturn(new AdmissionResult.Admitted("job-1"));
        var controller = new DiagnosticController(mock(DiagnosticService.class), rbac);
        controller.setApicMeasurement(apic);
        controller.setNexusMeasurement(nexus);
        Map<String, Object> body = Map.of("job_type", ApicCommandMeasurement.CAPABILITY, "device_id", "device-1",
                "request_id", REQUEST);

        // aiview: refused, even though the route admits it for the class 0 diagnostic reads
        when(rbac.evaluate(eq("synthetic-actor"), any(), any())).thenReturn(decision(AuthzOutcome.PERMITTED));
        assertEquals(403, controller.run(body, request(true)).getStatusCode().value());
        // not a security_admin
        when(rbac.evaluate(eq("synthetic-actor"), any(), any())).thenReturn(decision(AuthzOutcome.DENIED));
        assertEquals(403, controller.run(body, request(false)).getStatusCode().value());
        verifyNoInteractions(apic);
        // no request, row, class, path or literal is accepted from the client
        when(rbac.evaluate(eq("synthetic-actor"), any(), any())).thenReturn(decision(AuthzOutcome.PERMITTED));
        for (Map<String, Object> bad : java.util.List.<Map<String, Object>>of(
                Map.of("job_type", ApicCommandMeasurement.CAPABILITY, "device_id", "device-1", "path", "/api/class/fvCtx.json"),
                Map.of("job_type", ApicCommandMeasurement.CAPABILITY, "device_id", "device-1", "rows", "A0a"),
                Map.of("job_type", ApicCommandMeasurement.CAPABILITY))) {
            assertEquals(400, controller.run(bad, request(false)).getStatusCode().value(), bad.toString());
        }
        verifyNoInteractions(apic);
        // a security_admin
        var response = controller.run(body, request(false));
        assertEquals(202, response.getStatusCode().value());
        verify(apic).submit("device-1", REQUEST, "synthetic-actor");
        verifyNoInteractions(nexus);
    }

    @Test
    void withoutTheServiceTheTypedIntentIsRefused() {
        var rbac = mock(RbacEvaluator.class);
        when(rbac.evaluate(eq("synthetic-actor"), any(), any())).thenReturn(decision(AuthzOutcome.PERMITTED));
        var controller = new DiagnosticController(mock(DiagnosticService.class), rbac);
        var response = controller.run(Map.of("job_type", ApicCommandMeasurement.CAPABILITY, "device_id", "device-1"),
                request(false));
        assertEquals(409, response.getStatusCode().value());
        assertEquals(Map.of("code", "APIC_MEASUREMENT_UNAVAILABLE"), response.getBody());
    }
}
