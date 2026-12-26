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
import com.securityexpert.nexus.ui2.jobs.diagnostic.F5BigIpCommandMeasurement;
import com.securityexpert.nexus.ui2.jobs.diagnostic.F5BigIpSshMeasurement;
import com.securityexpert.nexus.ui2.persistence.artefact.CredentialFailureAlertRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRecord;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.device.EndpointRecord;
import com.securityexpert.nexus.ui2.platform.AuthzOutcome;
import com.securityexpert.nexus.ui2.platform.DeviceEnrollmentState;
import com.securityexpert.nexus.ui2.service.device.ApicSourceJobs;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;
import com.securityexpert.nexus.ui2.service.security.RbacEvaluator;

/** Admission of the F5 BIG-IP measurement: typed intent only, security_admin only, nothing when the setting is off. */
class F5MeasurementServiceTest {
    private static final String REQUEST = "00000000-0000-4000-8000-000000000002";

    private static DeviceRepository devices(String vendor, String transport) {
        DeviceRepository devices = mock(DeviceRepository.class);
        when(devices.find("device-1")).thenReturn(Optional.of(new DeviceRecord("device-1", "gateway", vendor, "manual",
                Instant.now(), false, DeviceEnrollmentState.ENROLLED, false, "credential-ref")));
        when(devices.findEndpointByDeviceId("device-1")).thenReturn(Optional.of(
                new EndpointRecord("endpoint-1", "device-1", transport, "198.51.100.25", Instant.now())));
        return devices;
    }

    @Test
    void theSettingOffRefusesWithoutAdmittingAnything() {
        JobAdmissionService admission = mock(JobAdmissionService.class);
        for (String off : new String[] {null, "", "F9", "F0b"}) {
            var service = new F5MeasurementService(devices("f5_bigip", "https"), admission, new F5BigIpCommandMeasurement.Settings(off));
            var refused = assertInstanceOf(AdmissionResult.Refused.class, service.submit("device-1", REQUEST, "synthetic-actor"));
            boolean invalid = off != null && !off.isEmpty();
            assertEquals(invalid ? "F5_MEASUREMENT_SETTING_INVALID" : "F5_MEASUREMENT_NOT_ALLOWED", refused.code(), String.valueOf(off));
        }
        verifyNoInteractions(admission);
    }

    @Test
    void onlyAnF5UnitOverHttpsIsATarget() {
        JobAdmissionService admission = mock(JobAdmissionService.class);
        var settings = new F5BigIpCommandMeasurement.Settings("F0a");
        for (var devices : new DeviceRepository[] {devices("cisco_nxos", "https"), devices("f5_bigip", "ssh_exec")}) {
            var service = new F5MeasurementService(devices, admission, settings);
            assertEquals("F5_MEASUREMENT_TARGET_INVALID",
                    assertInstanceOf(AdmissionResult.Refused.class, service.submit("device-1", REQUEST, "a")).code());
            assertEquals("F5_MEASUREMENT_TARGET_INVALID",
                    assertInstanceOf(AdmissionResult.Refused.class, service.submit("device-unknown", REQUEST, "a")).code());
        }
        var service = new F5MeasurementService(devices("f5_bigip", "https"), admission, settings);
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
        var service = new F5MeasurementService(devices("f5_bigip", "https"), admission,
                new F5BigIpCommandMeasurement.Settings("F0a,F3"));
        assertEquals(new AdmissionResult.Admitted("job-1"), service.submit("device-1", REQUEST, "synthetic-actor"));
        verify(admission).submitTopologyMeasurement(eq(F5BigIpCommandMeasurement.CAPABILITY), eq("device-1"), startsWith("f5-measure:device-1:"),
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
    void theControllerAdmitsTheTypedIntentForASecurityAdminOrAiview() {
        var rbac = mock(RbacEvaluator.class);
        var f5 = mock(F5MeasurementService.class);
        var nexus = mock(NexusMeasurementService.class);
        when(f5.submit(any(), any(), any())).thenReturn(new AdmissionResult.Admitted("job-1"));
        var controller = new DiagnosticController(mock(DiagnosticService.class), rbac);
        controller.setF5Measurement(f5);
        controller.setNexusMeasurement(nexus);
        Map<String, Object> body = Map.of("job_type", F5BigIpCommandMeasurement.CAPABILITY, "device_id", "device-1",
                "request_id", REQUEST);

        // not a security_admin
        when(rbac.evaluate(eq("synthetic-actor"), any(), any())).thenReturn(decision(AuthzOutcome.DENIED));
        assertEquals(403, controller.run(body, request(false)).getStatusCode().value());
        verifyNoInteractions(f5);
        // no request, row, path or literal is accepted from the client
        when(rbac.evaluate(eq("synthetic-actor"), any(), any())).thenReturn(decision(AuthzOutcome.PERMITTED));
        for (Map<String, Object> bad : java.util.List.<Map<String, Object>>of(
                Map.of("job_type", F5BigIpCommandMeasurement.CAPABILITY, "device_id", "device-1", "path", "/mgmt/tm/net/self"),
                Map.of("job_type", F5BigIpCommandMeasurement.CAPABILITY, "device_id", "device-1", "rows", "F0a"),
                Map.of("job_type", F5BigIpCommandMeasurement.CAPABILITY))) {
            assertEquals(400, controller.run(bad, request(false)).getStatusCode().value(), bad.toString());
        }
        verifyNoInteractions(f5);
        // a security_admin
        var response = controller.run(body, request(false));
        assertEquals(202, response.getStatusCode().value());
        verify(f5).submit("device-1", REQUEST, "synthetic-actor");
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
        var response = controller.run(Map.of("job_type", F5BigIpCommandMeasurement.CAPABILITY, "device_id", "device-1"),
                request(false));
        assertEquals(409, response.getStatusCode().value());
        assertEquals(Map.of("code", "F5_MEASUREMENT_UNAVAILABLE"), response.getBody());
    }

    // ------------------------------------------------------------------ the SSH form (PO 2026-12-24)

    private static F5MeasurementService sshService(DeviceRepository devices, JobAdmissionService admission, String sshRows) {
        return new F5MeasurementService(devices, admission, new F5BigIpCommandMeasurement.Settings(null),
                new F5BigIpSshMeasurement.Settings(sshRows, "device-1"));
    }

    @Test
    void theSshFormHasItsOwnSettingAndAcceptsOnlyAnF5Unit() {
        JobAdmissionService admission = mock(JobAdmissionService.class);
        for (String off : new String[] {null, "", "S11", "F0a"}) {
            var refused = assertInstanceOf(AdmissionResult.Refused.class,
                    sshService(devices("f5_bigip", "https"), admission, off).submitSsh("device-1", REQUEST, "a", false));
            boolean invalid = off != null && !off.isEmpty();
            assertEquals(invalid ? "F5_SSH_MEASUREMENT_SETTING_INVALID" : "F5_SSH_MEASUREMENT_NOT_ALLOWED", refused.code(),
                    String.valueOf(off));
        }
        for (var devices : new DeviceRepository[] {devices("cisco_nxos", "https"), devices("f5_bigip", "ssh_exec")}) {
            var service = sshService(devices, admission, "S1");
            assertEquals("F5_MEASUREMENT_TARGET_INVALID",
                    assertInstanceOf(AdmissionResult.Refused.class, service.submitSsh("device-1", REQUEST, "a", false)).code());
        }
        verifyNoInteractions(admission);
        // the REST setting does not enable the SSH form
        var restOnly = new F5MeasurementService(devices("f5_bigip", "https"), admission,
                new F5BigIpCommandMeasurement.Settings("F0a"));
        assertEquals("F5_SSH_MEASUREMENT_NOT_ALLOWED",
                assertInstanceOf(AdmissionResult.Refused.class, restOnly.submitSsh("device-1", REQUEST, "a", false)).code());
    }

    @Test
    void anUnsetOrOtherDeviceSettingAdmitsNothing() {
        JobAdmissionService admission = mock(JobAdmissionService.class);
        for (String named : new String[] {null, "", "device-2"}) {
            var service = new F5MeasurementService(devices("f5_bigip", "https"), admission,
                    new F5BigIpCommandMeasurement.Settings(null), new F5BigIpSshMeasurement.Settings("S1", named));
            assertEquals("F5_SSH_MEASUREMENT_DEVICE_NOT_NAMED",
                    assertInstanceOf(AdmissionResult.Refused.class, service.submitSsh("device-1", REQUEST, "a", false)).code(),
                    String.valueOf(named));
        }
        verifyNoInteractions(admission);
    }

    @Test
    void anEnabledSshSettingAdmitsTheSshJob() {
        JobAdmissionService admission = mock(JobAdmissionService.class);
        when(admission.submitTopologyMeasurement(anyString(), anyString(), anyString(), anyString(), anyString()))
                .thenReturn(new AdmissionResult.Admitted("job-1"));
        assertEquals(new AdmissionResult.Admitted("job-1"),
                sshService(devices("f5_bigip", "https"), admission, "S1,S2").submitSsh("device-1", REQUEST, "synthetic-actor", false));
        verify(admission).submitTopologyMeasurement(eq(F5BigIpSshMeasurement.CAPABILITY), eq("device-1"),
                startsWith("f5-ssh-measure:device-1:"), eq("synthetic-actor"), eq(ActionRegistry.FMG_DIAGNOSTIC_RUN));
    }

    private static F5MeasurementService sshService(ApicSourceJobs jobs, CredentialFailureAlertRepository alerts,
            JobAdmissionService admission) {
        // the unit of devices() is ENROLLED
        return new F5MeasurementService(devices("f5_bigip", "https"), admission, new F5BigIpCommandMeasurement.Settings(null),
                new F5BigIpSshMeasurement.Settings("S8,S9,S10", "device-1"), jobs, alerts);
    }

    private static String refusal(AdmissionResult result) {
        return assertInstanceOf(AdmissionResult.Refused.class, result).code();
    }

    @Test
    void aSecondStartWhileOneRunsIsRefused() {
        JobAdmissionService admission = mock(JobAdmissionService.class);
        var alerts = mock(CredentialFailureAlertRepository.class);
        var jobs = mock(ApicSourceJobs.class);
        when(jobs.running("device-1")).thenReturn(true);
        assertEquals("RUN_ALREADY_ACTIVE",
                refusal(sshService(jobs, alerts, admission).submitSsh("device-1", REQUEST, "a", false)));
        when(jobs.running("device-1")).thenReturn(false);
        when(jobs.f5LoginRunning("credential-ref")).thenReturn(true);
        assertEquals("F5_CREDENTIAL_IN_USE",
                refusal(sshService(jobs, alerts, admission).submitSsh("device-1", REQUEST, "a", false)));
        verifyNoInteractions(admission);
    }

    @Test
    void aHeldAccountIsTriedByAPersonOnOneUnitAlone() {
        JobAdmissionService admission = mock(JobAdmissionService.class);
        when(admission.submitTopologyMeasurement(anyString(), anyString(), anyString(), anyString(), anyString()))
                .thenReturn(new AdmissionResult.Admitted("job-1"));
        var alerts = mock(CredentialFailureAlertRepository.class);
        var jobs = mock(ApicSourceJobs.class);
        when(alerts.hasOpenAlert("credential-ref")).thenReturn(true);

        assertEquals("F5_CREDENTIAL_HOLD",
                refusal(sshService(jobs, alerts, admission).submitSsh("device-1", REQUEST, "a", true)));
        when(jobs.activeF5Logins()).thenReturn(1);
        assertEquals("SOURCE_RUN_LIMIT_REACHED",
                refusal(sshService(jobs, alerts, admission).submitSsh("device-1", REQUEST, "a", false)));
        verifyNoInteractions(admission);

        when(jobs.activeF5Logins()).thenReturn(0);
        assertEquals(new AdmissionResult.Admitted("job-1"),
                sshService(jobs, alerts, admission).submitSsh("device-1", REQUEST, "a", false));
    }

    @Test
    void theSshIntentHasTheSamePermissionAndMaskedViewAsTheRestForm() {
        var rbac = mock(RbacEvaluator.class);
        var f5 = mock(F5MeasurementService.class);
        when(f5.submitSsh(any(), any(), any(), org.mockito.ArgumentMatchers.anyBoolean())).thenReturn(new AdmissionResult.Admitted("job-1"));
        var controller = new DiagnosticController(mock(DiagnosticService.class), rbac);
        controller.setF5Measurement(f5);
        Map<String, Object> body = Map.of("job_type", F5BigIpSshMeasurement.CAPABILITY, "device_id", "device-1",
                "request_id", REQUEST);

        when(rbac.evaluate(eq("synthetic-actor"), any(), any())).thenReturn(decision(AuthzOutcome.DENIED));
        assertEquals(403, controller.run(body, request(false)).getStatusCode().value());
        when(rbac.evaluate(eq("synthetic-actor"), any(), any())).thenReturn(decision(AuthzOutcome.PERMITTED));
        assertEquals(400, controller.run(Map.of("job_type", F5BigIpSshMeasurement.CAPABILITY, "device_id", "device-1",
                "command", "list sys"), request(false)).getStatusCode().value());
        verifyNoInteractions(f5);

        assertEquals(202, controller.run(body, request(false)).getStatusCode().value());
        verify(f5).submitSsh("device-1", REQUEST, "synthetic-actor", false);
        when(rbac.evaluate(eq("synthetic-actor"), any(), any())).thenReturn(decision(AuthzOutcome.DENIED));
        assertEquals(202, controller.run(body, request(true)).getStatusCode().value());
        verify(f5).submitSsh("device-1", REQUEST, "synthetic-actor", true);
        verify(f5, org.mockito.Mockito.never()).submit(any(), any(), any());
    }
}
