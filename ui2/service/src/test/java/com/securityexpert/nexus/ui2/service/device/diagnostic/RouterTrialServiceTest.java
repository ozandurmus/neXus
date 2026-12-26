package com.securityexpert.nexus.ui2.service.device.diagnostic;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.startsWith;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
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
import com.securityexpert.nexus.ui2.jobs.diagnostic.RouterCommandTrial;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRecord;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.device.EndpointRecord;
import com.securityexpert.nexus.ui2.platform.AuthzOutcome;
import com.securityexpert.nexus.ui2.platform.DeviceEnrollmentState;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;
import com.securityexpert.nexus.ui2.service.security.RbacEvaluator;

/** Admission of the router command trial: typed intent only, one at a time, the refused-login hold, both allowed starters. */
class RouterTrialServiceTest {
    private static final String REQUEST = "00000000-0000-4000-8000-000000000003";

    private final JobAdmissionService admission = mock(JobAdmissionService.class);
    private final RouterTrialJobs jobs = mock(RouterTrialJobs.class);

    private static DeviceRepository devices(String vendor, String role, String transport, DeviceEnrollmentState state) {
        DeviceRepository devices = mock(DeviceRepository.class);
        when(devices.find("device-1")).thenReturn(Optional.of(new DeviceRecord("device-1", role, vendor, "manual",
                Instant.now(), false, state, false, "credential-ref")));
        when(devices.findEndpointByDeviceId("device-1")).thenReturn(Optional.of(
                new EndpointRecord("endpoint-1", "device-1", transport, "198.51.100.25", Instant.now())));
        return devices;
    }

    private RouterTrialService service(String vendor) {
        return new RouterTrialService(devices(vendor, "gateway", "ssh_exec", DeviceEnrollmentState.DRAFT), admission, jobs);
    }

    private static String code(AdmissionResult result) {
        return assertInstanceOf(AdmissionResult.Refused.class, result).code();
    }

    private void admits() {
        when(admission.submitTopologyMeasurement(anyString(), anyString(), anyString(), anyString(), anyString()))
                .thenReturn(new AdmissionResult.Admitted("job-1"));
    }

    @Test
    void aRouterOfEitherKindIsAdmittedThroughTheMeasurementRoute() {
        admits();
        for (String vendor : List.of("cisco_iosxr", "cisco_ios")) {
            assertEquals(new AdmissionResult.Admitted("job-1"), service(vendor).submit("device-1", REQUEST, "actor", false));
        }
        verify(admission, times(2)).submitTopologyMeasurement(eq(RouterCommandTrial.CAPABILITY), eq("device-1"),
                startsWith("router-trial:device-1:"), eq("actor"), eq(ActionRegistry.FMG_DIAGNOSTIC_RUN));
    }

    @Test
    void anythingButARegisteredRouterOverSshIsRefused() {
        for (var devices : List.of(
                devices("cisco_nxos", "gateway", "ssh_exec", DeviceEnrollmentState.DRAFT),
                devices("cisco_ios", "switch", "ssh_exec", DeviceEnrollmentState.DRAFT),
                devices("cisco_ios", "gateway", "https", DeviceEnrollmentState.DRAFT))) {
            var service = new RouterTrialService(devices, admission, jobs);
            assertEquals("ROUTER_TRIAL_TARGET_INVALID", code(service.submit("device-1", REQUEST, "a", true)));
            assertEquals("ROUTER_TRIAL_TARGET_INVALID", code(service.submit("device-unknown", REQUEST, "a", true)));
        }
        assertEquals("DEVICE_ID_INVALID", code(service("cisco_ios").submit(" ", REQUEST, "a", true)));
        assertEquals("INVALID_REQUEST_ID", code(service("cisco_ios").submit("device-1", "not-a-uuid", "a", true)));
        verifyNoInteractions(admission);
    }

    @Test
    void onlyOneTrialRunsAtATimeAlsoWhenTwoStartsMeetInTheDatabase() {
        when(jobs.running()).thenReturn(true);
        assertEquals("ROUTER_TRIAL_ALREADY_RUNNING", code(service("cisco_ios").submit("device-1", REQUEST, "a", true)));
        verifyNoInteractions(admission);

        when(jobs.running()).thenReturn(false, true);
        when(admission.submitTopologyMeasurement(anyString(), anyString(), anyString(), anyString(), anyString()))
                .thenThrow(new IllegalStateException("duplicate key"));
        assertEquals("ROUTER_TRIAL_ALREADY_RUNNING", code(service("cisco_ios").submit("device-1", REQUEST, "a", true)));
    }

    @Test
    void aRefusedLoginHoldsItsKindUntilASecurityAdminStarts() {
        admits();
        when(jobs.newestReason("cisco_iosxr")).thenReturn(Optional.of("AUTH_FAILED"));
        when(jobs.newestReason("cisco_ios")).thenReturn(Optional.of("ROUTER_TRIAL_RECORDED"));

        assertEquals("AUTH_FAILED", code(service("cisco_iosxr").submit("device-1", REQUEST, "a", false)));
        verifyNoInteractions(admission);
        assertInstanceOf(AdmissionResult.Admitted.class, service("cisco_ios").submit("device-1", REQUEST, "a", false));
        assertInstanceOf(AdmissionResult.Admitted.class, service("cisco_iosxr").submit("device-1", REQUEST, "a", true));
    }

    // ------------------------------------------------------------------ the controller's typed intent

    private static HttpServletRequest request(boolean replayViewer) {
        var request = mock(HttpServletRequest.class);
        when(request.getAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE)).thenReturn("synthetic-actor");
        when(request.getAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE)).thenReturn(replayViewer ? true : null);
        return request;
    }

    private static RbacEvaluator rbac(AuthzOutcome outcome) {
        var rbac = mock(RbacEvaluator.class);
        when(rbac.evaluate(eq("synthetic-actor"), any(), any())).thenReturn(
                new RbacEvaluator.Decision(outcome, Optional.empty(), Optional.empty(), Optional.empty()));
        return rbac;
    }

    @Test
    void theControllerAdmitsTheTypedIntentForASecurityAdminAndTheMaskedPersonaOnly() {
        var trial = mock(RouterTrialService.class);
        when(trial.submit(anyString(), any(), anyString(), org.mockito.ArgumentMatchers.anyBoolean()))
                .thenReturn(new AdmissionResult.Admitted("job-1"));
        Map<String, Object> body = Map.of("job_type", RouterCommandTrial.CAPABILITY, "device_id", "device-1",
                "request_id", REQUEST);

        var denied = new DiagnosticController(mock(DiagnosticService.class), rbac(AuthzOutcome.DENIED));
        denied.setRouterTrial(trial);
        assertEquals(403, denied.run(body, request(false)).getStatusCode().value());
        verifyNoInteractions(trial);

        assertEquals(202, denied.run(body, request(true)).getStatusCode().value());
        verify(trial).submit("device-1", REQUEST, "synthetic-actor", false);

        var admin = new DiagnosticController(mock(DiagnosticService.class), rbac(AuthzOutcome.PERMITTED));
        admin.setRouterTrial(trial);
        assertEquals(202, admin.run(body, request(false)).getStatusCode().value());
        verify(trial).submit("device-1", REQUEST, "synthetic-actor", true);

        // no command, row or literal is accepted from the client
        for (Map<String, Object> bad : List.<Map<String, Object>>of(
                Map.of("job_type", RouterCommandTrial.CAPABILITY, "device_id", "device-1", "command", "show version"),
                Map.of("job_type", RouterCommandTrial.CAPABILITY, "device_id", "device-1", "rows", "XR1"),
                Map.of("job_type", RouterCommandTrial.CAPABILITY))) {
            assertEquals(400, admin.run(bad, request(false)).getStatusCode().value(), bad.toString());
        }

        var without = new DiagnosticController(mock(DiagnosticService.class), rbac(AuthzOutcome.PERMITTED));
        var response = without.run(body, request(false));
        assertEquals(409, response.getStatusCode().value());
        assertEquals(Map.of("code", "ROUTER_TRIAL_UNAVAILABLE"), response.getBody());
    }
}
