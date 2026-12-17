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
import com.securityexpert.nexus.ui2.jobs.diagnostic.CpHitCountRetentionMeasurement;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRecord;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.device.EndpointRecord;
import com.securityexpert.nexus.ui2.platform.AuthzOutcome;
import com.securityexpert.nexus.ui2.platform.DeviceEnrollmentState;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;
import com.securityexpert.nexus.ui2.service.security.RbacEvaluator;

/** Admission of the one Check Point retention measurement: typed intent only, security_admin only, a management server only. */
class CpHitCountRetentionMeasurementServiceTest {
    private static final String REQUEST = "00000000-0000-4000-8000-000000000001";

    private static DeviceRepository devices(String vendor, String role) {
        DeviceRepository devices = mock(DeviceRepository.class);
        when(devices.find("device-1")).thenReturn(Optional.of(new DeviceRecord("device-1", role, vendor, "manual",
                Instant.now(), false, DeviceEnrollmentState.ENROLLED, false, "credential-ref")));
        when(devices.findEndpointByDeviceId("device-1")).thenReturn(Optional.of(
                new EndpointRecord("endpoint-1", "device-1", "ssh_exec", "192.0.2.1", Instant.now())));
        return devices;
    }

    @Test
    void onlyACheckPointManagementServerIsATarget() {
        JobAdmissionService admission = mock(JobAdmissionService.class);
        for (var service : new CpHitCountRetentionMeasurementService[] {
                new CpHitCountRetentionMeasurementService(devices("check_point", "gateway"), admission),
                new CpHitCountRetentionMeasurementService(devices("palo_alto", "management_server"), admission)}) {
            assertEquals("CP_RETENTION_MEASUREMENT_TARGET_INVALID",
                    assertInstanceOf(AdmissionResult.Refused.class, service.submit("device-1", REQUEST, "a")).code());
            assertEquals("CP_RETENTION_MEASUREMENT_TARGET_INVALID",
                    assertInstanceOf(AdmissionResult.Refused.class, service.submit("device-unknown", REQUEST, "a")).code());
            assertEquals("INVALID_REQUEST_ID",
                    assertInstanceOf(AdmissionResult.Refused.class, service.submit("device-1", "not-a-uuid", "a")).code());
        }
        verifyNoInteractions(admission);
    }

    @Test
    void aManagementServerAdmitsTheTypedJobForTheDevice() {
        JobAdmissionService admission = mock(JobAdmissionService.class);
        when(admission.submit(anyString(), anyString(), anyString(), anyString(), anyString()))
                .thenReturn(new AdmissionResult.Admitted("job-1"));
        var service = new CpHitCountRetentionMeasurementService(devices("check_point", "management_server"), admission);
        assertEquals(new AdmissionResult.Admitted("job-1"), service.submit("device-1", REQUEST, "synthetic-actor"));
        verify(admission).submit(eq(CpHitCountRetentionMeasurement.CAPABILITY), eq("device-1"), startsWith("cp-retention-measure:device-1:"),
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
        var service = mock(CpHitCountRetentionMeasurementService.class);
        when(service.submit(any(), any(), any())).thenReturn(new AdmissionResult.Admitted("job-1"));
        var controller = new DiagnosticController(mock(DiagnosticService.class), rbac);
        controller.setCpRetentionMeasurement(service);
        Map<String, Object> body = Map.of("job_type", CpHitCountRetentionMeasurement.CAPABILITY, "device_id", "device-1",
                "request_id", REQUEST);

        when(rbac.evaluate(eq("synthetic-actor"), any(), any())).thenReturn(decision(AuthzOutcome.PERMITTED));
        assertEquals(403, controller.run(body, request(true)).getStatusCode().value(), "aiview is refused");
        when(rbac.evaluate(eq("synthetic-actor"), any(), any())).thenReturn(decision(AuthzOutcome.DENIED));
        assertEquals(403, controller.run(body, request(false)).getStatusCode().value(), "not a security_admin");
        verifyNoInteractions(service);
        // no command, domain or literal is accepted from the client
        when(rbac.evaluate(eq("synthetic-actor"), any(), any())).thenReturn(decision(AuthzOutcome.PERMITTED));
        for (Map<String, Object> bad : java.util.List.<Map<String, Object>>of(
                Map.of("job_type", CpHitCountRetentionMeasurement.CAPABILITY, "device_id", "device-1", "command", "show-global-properties"),
                Map.of("job_type", CpHitCountRetentionMeasurement.CAPABILITY, "device_id", "device-1", "domain", "other"),
                Map.of("job_type", CpHitCountRetentionMeasurement.CAPABILITY))) {
            assertEquals(400, controller.run(bad, request(false)).getStatusCode().value(), bad.toString());
        }
        verifyNoInteractions(service);
        var response = controller.run(body, request(false));
        assertEquals(202, response.getStatusCode().value());
        verify(service).submit("device-1", REQUEST, "synthetic-actor");
    }
}
