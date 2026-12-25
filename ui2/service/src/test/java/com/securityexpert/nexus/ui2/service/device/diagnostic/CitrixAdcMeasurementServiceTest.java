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
import java.util.List;
import java.util.Map;
import java.util.Optional;

import jakarta.servlet.http.HttpServletRequest;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.jobs.admission.AdmissionResult;
import com.securityexpert.nexus.ui2.jobs.admission.JobAdmissionService;
import com.securityexpert.nexus.ui2.jobs.diagnostic.CitrixAdcCommandMeasurement;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRecord;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.device.EndpointRecord;
import com.securityexpert.nexus.ui2.platform.AuthzOutcome;
import com.securityexpert.nexus.ui2.platform.DeviceEnrollmentState;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;
import com.securityexpert.nexus.ui2.service.security.RbacEvaluator;

/** Admission of the Citrix ADC measurement: typed intent only, security_admin only, nothing when the setting is off. */
class CitrixAdcMeasurementServiceTest {
    private static final String REQUEST = "00000000-0000-4000-8000-000000000003";

    private static DeviceRepository devices(String vendor, String transport) {
        DeviceRepository devices = mock(DeviceRepository.class);
        when(devices.find("device-1")).thenReturn(Optional.of(new DeviceRecord("device-1", "gateway", vendor, "manual",
                Instant.now(), false, DeviceEnrollmentState.DRAFT, false, "credential-ref")));
        when(devices.findEndpointByDeviceId("device-1")).thenReturn(Optional.of(
                new EndpointRecord("endpoint-1", "device-1", transport, "198.51.100.25", Instant.now())));
        return devices;
    }

    @Test
    void theSettingOffRefusesWithoutAdmittingAnything() {
        JobAdmissionService admission = mock(JobAdmissionService.class);
        for (String off : new String[] {null, "", "N5", "N0a"}) {
            var service = new CitrixAdcMeasurementService(devices("citrix_adc", "https"), admission,
                    new CitrixAdcCommandMeasurement.Settings(off));
            var refused = assertInstanceOf(AdmissionResult.Refused.class, service.submit("device-1", REQUEST, "synthetic-actor"));
            boolean invalid = off != null && !off.isEmpty();
            assertEquals(invalid ? "CITRIX_MEASUREMENT_SETTING_INVALID" : "CITRIX_MEASUREMENT_NOT_ALLOWED", refused.code(),
                    String.valueOf(off));
        }
        verifyNoInteractions(admission);
    }

    @Test
    void onlyACitrixUnitOverHttpsIsATarget() {
        JobAdmissionService admission = mock(JobAdmissionService.class);
        var settings = new CitrixAdcCommandMeasurement.Settings("N0a,N0b");
        for (var devices : new DeviceRepository[] {devices("f5_bigip", "https"), devices("citrix_adc", "ssh_exec")}) {
            var service = new CitrixAdcMeasurementService(devices, admission, settings);
            for (String id : List.of("device-1", "device-unknown")) {
                assertEquals("CITRIX_MEASUREMENT_TARGET_INVALID",
                        assertInstanceOf(AdmissionResult.Refused.class, service.submit(id, REQUEST, "a")).code());
            }
        }
        var service = new CitrixAdcMeasurementService(devices("citrix_adc", "https"), admission, settings);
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
        var service = new CitrixAdcMeasurementService(devices("citrix_adc", "https"), admission,
                new CitrixAdcCommandMeasurement.Settings("N0a,N9,N0b"));
        assertEquals(new AdmissionResult.Admitted("job-1"), service.submit("device-1", REQUEST, "synthetic-actor"));
        verify(admission).submitTopologyMeasurement(eq(CitrixAdcCommandMeasurement.CAPABILITY), eq("device-1"),
                startsWith("citrix-measure:device-1:"), eq("synthetic-actor"), eq(ActionRegistry.FMG_DIAGNOSTIC_RUN));
    }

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
    void theControllerAdmitsTheTypedIntentForASecurityAdminOrAiview() {
        var rbac = mock(RbacEvaluator.class);
        var citrix = mock(CitrixAdcMeasurementService.class);
        var nexus = mock(NexusMeasurementService.class);
        when(citrix.submit(any(), any(), any())).thenReturn(new AdmissionResult.Admitted("job-1"));
        var controller = new DiagnosticController(mock(DiagnosticService.class), rbac);
        controller.setCitrixAdcMeasurement(citrix);
        controller.setNexusMeasurement(nexus);
        Map<String, Object> body = Map.of("job_type", CitrixAdcCommandMeasurement.CAPABILITY, "device_id", "device-1",
                "request_id", REQUEST);

        when(rbac.evaluate(eq("synthetic-actor"), any(), any())).thenReturn(decision(AuthzOutcome.PERMITTED));
        when(rbac.evaluate(eq("synthetic-actor"), any(), any())).thenReturn(decision(AuthzOutcome.DENIED));
        assertEquals(403, controller.run(body, request(false)).getStatusCode().value(), "not a security_admin");
        when(rbac.evaluate(eq("synthetic-actor"), any(), any())).thenReturn(decision(AuthzOutcome.PERMITTED));
        for (Map<String, Object> bad : List.<Map<String, Object>>of(
                Map.of("job_type", CitrixAdcCommandMeasurement.CAPABILITY, "device_id", "device-1", "path", "/nitro/v1/config/nsip"),
                Map.of("job_type", CitrixAdcCommandMeasurement.CAPABILITY, "device_id", "device-1", "rows", "N5"),
                Map.of("job_type", CitrixAdcCommandMeasurement.CAPABILITY))) {
            assertEquals(400, controller.run(bad, request(false)).getStatusCode().value(), bad.toString());
        }
        verifyNoInteractions(citrix);
        assertEquals(202, controller.run(body, request(false)).getStatusCode().value());
        verify(citrix).submit("device-1", REQUEST, "synthetic-actor");
        // aiview starts it too, without being a security_admin (PO 2026-12-25)
        when(rbac.evaluate(eq("synthetic-actor"), any(), any())).thenReturn(decision(AuthzOutcome.DENIED));
        assertEquals(202, controller.run(body, request(true)).getStatusCode().value());
        verifyNoInteractions(nexus);
    }

    @Test
    void withoutTheServiceTheTypedIntentIsRefused() {
        var rbac = mock(RbacEvaluator.class);
        when(rbac.evaluate(eq("synthetic-actor"), any(), any())).thenReturn(decision(AuthzOutcome.PERMITTED));
        var controller = new DiagnosticController(mock(DiagnosticService.class), rbac);
        var response = controller.run(Map.of("job_type", CitrixAdcCommandMeasurement.CAPABILITY, "device_id", "device-1"),
                request(false));
        assertEquals(409, response.getStatusCode().value());
        assertEquals(Map.of("code", "CITRIX_MEASUREMENT_UNAVAILABLE"), response.getBody());
    }
}
