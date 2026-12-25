package com.securityexpert.nexus.ui2.service.device.diagnostic;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.verifyNoMoreInteractions;
import static org.mockito.Mockito.when;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import jakarta.servlet.http.HttpServletRequest;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.capability.Capability;
import com.securityexpert.nexus.ui2.capability.CapabilityRegistry;
import com.securityexpert.nexus.ui2.capability.CapabilityRegistryLoader;
import com.securityexpert.nexus.ui2.capability.CapabilitySpec;
import com.securityexpert.nexus.ui2.capability.CapabilityStep;
import com.securityexpert.nexus.ui2.capability.MaturityState;
import com.securityexpert.nexus.ui2.capability.StepKind;
import com.securityexpert.nexus.ui2.capability.TransportKind;
import com.securityexpert.nexus.ui2.jobs.admission.JobAdmissionRepository;
import com.securityexpert.nexus.ui2.jobs.admission.JobAdmissionService;
import com.securityexpert.nexus.ui2.jobs.device.PersistenceDeviceEnrollmentReadPort;
import com.securityexpert.nexus.ui2.jobs.diagnostic.ApicCommandMeasurement;
import com.securityexpert.nexus.ui2.jobs.diagnostic.CitrixAdcCommandMeasurement;
import com.securityexpert.nexus.ui2.jobs.diagnostic.F5BigIpCommandMeasurement;
import com.securityexpert.nexus.ui2.jobs.diagnostic.F5BigIpSshMeasurement;
import com.securityexpert.nexus.ui2.jobs.diagnostic.NexusCommandMeasurement;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRecord;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.device.EndpointRecord;
import com.securityexpert.nexus.ui2.platform.AuthzOutcome;
import com.securityexpert.nexus.ui2.platform.DeviceEnrollmentState;
import com.securityexpert.nexus.ui2.platform.RoleToken;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;
import com.securityexpert.nexus.ui2.service.security.RbacEvaluator;

/**
 * PO 2026-12-23: the typed intent of the topology measurements against a DRAFT device, through the controller, the real
 * measurement service, the real admission service and the persisted enrollment port. A security_admin's request creates one job;
 * any other role's creates none. Synthetic ids and documentation addresses only.
 */
class TopologyMeasurementDraftPathTest {

    private record Source(String capability, String vendor, String role, String transport) {}

    private static final List<Source> SOURCES = List.of(
            new Source(NexusCommandMeasurement.CAPABILITY, "cisco_nxos", "gateway", "ssh_exec"),
            new Source(F5BigIpCommandMeasurement.CAPABILITY, "f5_bigip", "gateway", "https"),
            new Source(F5BigIpSshMeasurement.CAPABILITY, "f5_bigip", "gateway", "https"),
            new Source(ApicCommandMeasurement.CAPABILITY, "cisco_apic", "management_server", "https"),
            new Source(CitrixAdcCommandMeasurement.CAPABILITY, "citrix_adc", "gateway", "https"));

    private static Capability placeholder(String capabilityId) {
        CapabilityStep connect = new CapabilityStep(StepKind.CONNECT, "not_applicable", null, false,
                Optional.empty(), Optional.empty(), Optional.empty());
        CapabilityStep disconnect = new CapabilityStep(StepKind.DISCONNECT, "not_applicable", null, false,
                Optional.empty(), Optional.empty(), Optional.empty());
        return new CapabilityRegistryLoader(key -> List.of()).load(new CapabilitySpec(capabilityId, "diagnostic", "reviewed_read",
                TransportKind.SSH_EXEC, MaturityState.CAP_OFFLINE, List.of(connect), List.of(disconnect), "UNKNOWN", List.of(),
                false));
    }

    private static HttpServletRequest request() {
        var request = mock(HttpServletRequest.class);
        when(request.getAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE)).thenReturn("synthetic-actor");
        return request;
    }

    private static DiagnosticController controller(DeviceRepository devices, JobAdmissionRepository jobs, RbacEvaluator rbac) {
        var admission = new JobAdmissionService(
                CapabilityRegistry.of(SOURCES.stream().map(s -> placeholder(s.capability())).toList()),
                new PersistenceDeviceEnrollmentReadPort(devices), jobs);
        var controller = new DiagnosticController(mock(DiagnosticService.class), rbac);
        controller.setNexusMeasurement(new NexusMeasurementService(devices, admission,
                new NexusCommandMeasurement.Settings("N10", null)));
        controller.setF5Measurement(new F5MeasurementService(devices, admission, new F5BigIpCommandMeasurement.Settings("F0a"),
                new F5BigIpSshMeasurement.Settings("S1", "device-1")));
        controller.setApicMeasurement(new ApicMeasurementService(devices, admission,
                new ApicCommandMeasurement.Settings("A0a")));
        controller.setCitrixAdcMeasurement(new CitrixAdcMeasurementService(devices, admission,
                new CitrixAdcCommandMeasurement.Settings("N0a,N0b")));
        return controller;
    }

    private static DeviceRepository draft(Source source) {
        DeviceRepository devices = mock(DeviceRepository.class);
        when(devices.find("device-1")).thenReturn(Optional.of(new DeviceRecord("device-1", source.role(), source.vendor(),
                "manual", Instant.now(), false, DeviceEnrollmentState.DRAFT, false, "credential-ref")));
        when(devices.findEndpointByDeviceId("device-1")).thenReturn(Optional.of(
                new EndpointRecord("endpoint-1", "device-1", source.transport(), "192.0.2.10", Instant.now())));
        return devices;
    }

    private static RbacEvaluator securityAdmin(AuthzOutcome outcome) {
        var rbac = mock(RbacEvaluator.class);
        when(rbac.evaluate(eq("synthetic-actor"), eq(Optional.of(RoleToken.SECURITY_ADMIN)), any()))
                .thenReturn(new RbacEvaluator.Decision(outcome, Optional.empty(), Optional.empty(), Optional.empty()));
        return rbac;
    }

    @Test
    void aSecurityAdminStartsEachMeasurementAgainstItsDraftSourceAndTheDeviceIsOnlyRead() {
        for (Source source : SOURCES) {
            var devices = draft(source);
            var jobs = mock(JobAdmissionRepository.class);
            when(jobs.createRequestedIfAbsent(anyString(), anyString(), anyString(), anyString(), anyString(), anyString(),
                    anyString())).thenReturn(Optional.of("job-1"));
            var response = controller(devices, jobs, securityAdmin(AuthzOutcome.PERMITTED))
                    .run(Map.of("job_type", source.capability(), "device_id", "device-1"), request());
            assertEquals(202, response.getStatusCode().value(), source.capability());
            verify(jobs).createRequestedIfAbsent(anyString(), anyString(), eq(source.capability()), eq("device-1"), anyString(),
                    eq("synthetic-actor"), anyString());
            verify(devices, atLeastOnce()).find("device-1");
            verify(devices, atLeastOnce()).findEndpointByDeviceId("device-1");
            verifyNoMoreInteractions(devices); // never enrolled, no identity written
        }
    }

    @Test
    void anyOtherRoleStartsNothing() {
        for (Source source : SOURCES) {
            var jobs = mock(JobAdmissionRepository.class);
            var response = controller(draft(source), jobs, securityAdmin(AuthzOutcome.DENIED))
                    .run(Map.of("job_type", source.capability(), "device_id", "device-1"), request());
            assertEquals(403, response.getStatusCode().value(), source.capability());
            verifyNoInteractions(jobs);
        }
    }
}
