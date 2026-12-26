package com.securityexpert.nexus.ui2.jobs.admission;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.capability.Capability;
import com.securityexpert.nexus.ui2.capability.CapabilityRegistry;
import com.securityexpert.nexus.ui2.capability.CapabilityRegistryLoader;
import com.securityexpert.nexus.ui2.capability.CapabilitySpec;
import com.securityexpert.nexus.ui2.capability.CapabilityStep;
import com.securityexpert.nexus.ui2.capability.MaturityState;
import com.securityexpert.nexus.ui2.capability.StepKind;
import com.securityexpert.nexus.ui2.capability.TransportKind;
import com.securityexpert.nexus.ui2.jobs.device.DeviceEnrollmentSnapshot;
import com.securityexpert.nexus.ui2.platform.DeviceEnrollmentState;

/**
 * PO 2026-12-23, the successor of EC-J1: exactly the topology measurements (the F5 one in its REST and its SSH form) are admissible against a not disabled DRAFT
 * device of their own vendor, and only through {@link JobAdmissionService#submitTopologyMeasurement}. Synthetic ids only.
 */
class TopologyMeasurementDraftAdmissionTest {

    private static final Map<String, String> MEASUREMENTS = Map.of(
            "nexus_command_measurement", "cisco_nxos",
            "f5_bigip_command_measurement", "f5_bigip",
            "f5_bigip_ssh_measurement", "f5_bigip",
            "apic_command_measurement", "cisco_apic",
            "citrix_adc_command_measurement", "citrix_adc");

    /** The other capabilities of the diagnostics module (V410, ui2_job_module). */
    private static final List<String> OTHER_DIAGNOSTICS = List.of("diagnostic_read", "fmg_interface_detail",
            "pan_syslog_measure", "cp_system_log_collect", "pan_system_log_collect", "cp_spike_layout_review",
            "path_validation", "static_route_preview", "cp_support_bundle", "pan_support_bundle", "asa_support_bundle",
            "fgt_support_bundle", "cp_hitcount_retention_measurement");

    private static final List<String> VENDORS = List.of("cisco_nxos", "f5_bigip", "cisco_apic", "citrix_adc");

    /** The placeholder shape the composition root registers these jobs with. */
    private static Capability placeholder(String capabilityId) {
        CapabilityStep connect = new CapabilityStep(StepKind.CONNECT, "not_applicable", null, false,
                Optional.empty(), Optional.empty(), Optional.empty());
        CapabilityStep disconnect = new CapabilityStep(StepKind.DISCONNECT, "not_applicable", null, false,
                Optional.empty(), Optional.empty(), Optional.empty());
        return new CapabilityRegistryLoader(key -> List.of()).load(new CapabilitySpec(capabilityId, "diagnostic", "reviewed_read",
                TransportKind.SSH_EXEC, MaturityState.CAP_OFFLINE, List.of(connect), List.of(disconnect), "UNKNOWN", List.of(),
                false));
    }

    private static final class Repository implements JobAdmissionRepository {
        final List<String> created = new ArrayList<>();

        @Override
        public Optional<String> createRequestedIfAbsent(String jobId, String idempotencyKey, String capabilityId,
                String targetDeviceId, String actionClassId, String actorFingerprint, String actionId) {
            created.add(capabilityId);
            return Optional.of(jobId);
        }

        @Override
        public Optional<String> createRequestedIfAbsentForRun(String jobId, String idempotencyKey, String capabilityId,
                String targetRunId, String actionClassId, String actorFingerprint, String actionId) {
            throw new UnsupportedOperationException("not exercised by this test");
        }

        @Override
        public Optional<String> findByIdempotencyKey(String idempotencyKey) {
            return Optional.empty();
        }
    }

    private final Repository repository = new Repository();

    private JobAdmissionService admission(String vendor, DeviceEnrollmentState state, boolean disabled) {
        List<Capability> capabilities = new ArrayList<>();
        MEASUREMENTS.keySet().forEach(id -> capabilities.add(placeholder(id)));
        OTHER_DIAGNOSTICS.forEach(id -> capabilities.add(placeholder(id)));
        return new JobAdmissionService(CapabilityRegistry.of(capabilities),
                deviceId -> Optional.of(new DeviceEnrollmentSnapshot(deviceId, state, disabled, vendor)), repository);
    }

    private static String code(AdmissionResult result) {
        return assertInstanceOf(AdmissionResult.Refused.class, result).code();
    }

    @Test
    void eachMeasurementIsAdmittedAgainstADraftDeviceOfItsOwnVendor() {
        MEASUREMENTS.forEach((capability, vendor) -> assertInstanceOf(AdmissionResult.Admitted.class,
                admission(vendor, DeviceEnrollmentState.DRAFT, false)
                        .submitTopologyMeasurement(capability, "device-1", null, "actor", "action"), capability));
        assertEquals(5, repository.created.size());
    }

    @Test
    void aDraftDeviceOfAnotherOrUnknownVendorIsRefused() {
        List<String> vendors = new ArrayList<>(VENDORS);
        vendors.add("check_point");
        vendors.add(null);
        MEASUREMENTS.forEach((capability, own) -> vendors.stream().filter(v -> !own.equals(v)).forEach(vendor -> assertEquals(
                "DEVICE_NOT_ELIGIBLE", code(admission(vendor, DeviceEnrollmentState.DRAFT, false)
                        .submitTopologyMeasurement(capability, "device-1", null, "actor", "action")), capability + " " + vendor)));
        assertEquals(List.of(), repository.created);
    }

    @Test
    void aDisabledDeviceAndAnUnreachableOneAreRefused() {
        MEASUREMENTS.forEach((capability, vendor) -> {
            assertEquals("DEVICE_DISABLED", code(admission(vendor, DeviceEnrollmentState.DRAFT, true)
                    .submitTopologyMeasurement(capability, "device-1", null, "actor", "action")), capability);
            assertEquals("DEVICE_NOT_ELIGIBLE", code(admission(vendor, DeviceEnrollmentState.UNREACHABLE, false)
                    .submitTopologyMeasurement(capability, "device-1", null, "actor", "action")), capability);
        });
        assertEquals(List.of(), repository.created);
    }

    @Test
    void theGeneralSubmitKeepsRefusingDraftForTheMeasurements() {
        MEASUREMENTS.forEach((capability, vendor) -> assertEquals("DEVICE_NOT_ELIGIBLE",
                code(admission(vendor, DeviceEnrollmentState.DRAFT, false)
                        .submit(capability, "device-1", null, "actor", "action")), capability));
        assertEquals(List.of(), repository.created);
    }

    /** PO 2026-12-26: the router command trial is one capability for the two router kinds, DRAFT or ENROLLED. */
    @Test
    void theRouterTrialIsAdmittedForARouterOfEitherKindDraftOrEnrolledAndForNothingElse() {
        String capability = "router_command_trial";
        for (String vendor : List.of("cisco_iosxr", "cisco_ios")) {
            for (DeviceEnrollmentState state : List.of(DeviceEnrollmentState.DRAFT, DeviceEnrollmentState.ENROLLED)) {
                var service = new JobAdmissionService(CapabilityRegistry.of(List.of(placeholder(capability))),
                        deviceId -> Optional.of(new DeviceEnrollmentSnapshot(deviceId, state, false, vendor)), repository);
                assertInstanceOf(AdmissionResult.Admitted.class,
                        service.submitTopologyMeasurement(capability, "device-1", null, "actor", "action"), vendor + " " + state);
            }
        }
        for (String vendor : VENDORS) {
            var service = new JobAdmissionService(CapabilityRegistry.of(List.of(placeholder(capability))),
                    deviceId -> Optional.of(new DeviceEnrollmentSnapshot(deviceId, DeviceEnrollmentState.DRAFT, false, vendor)),
                    repository);
            assertEquals("DEVICE_NOT_ELIGIBLE",
                    code(service.submitTopologyMeasurement(capability, "device-1", null, "actor", "action")), vendor);
        }
        assertEquals(4, repository.created.size());
    }

    @Test
    void everyOtherDiagnosticCapabilityIsStillRefusedOnDraft() {
        for (String vendor : VENDORS) {
            JobAdmissionService admission = admission(vendor, DeviceEnrollmentState.DRAFT, false);
            for (String capability : OTHER_DIAGNOSTICS) {
                assertEquals("DEVICE_NOT_ELIGIBLE", code(admission.submit(capability, "device-1", null, "actor", "action")),
                        capability + " " + vendor);
                assertEquals("DEVICE_NOT_ELIGIBLE",
                        code(admission.submitTopologyMeasurement(capability, "device-1", null, "actor", "action")),
                        capability + " " + vendor);
            }
            assertEquals("DEVICE_NOT_ELIGIBLE",
                    code(admission.submitFmgInterfaceDetail("device-1", "port1", "key", "actor", "action")), vendor);
        }
        assertEquals(List.of(), repository.created);
    }
}
