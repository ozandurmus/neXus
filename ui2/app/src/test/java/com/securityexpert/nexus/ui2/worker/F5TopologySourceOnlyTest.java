package com.securityexpert.nexus.ui2.worker;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.capability.Capability;
import com.securityexpert.nexus.ui2.capability.CapabilityRegistry;
import com.securityexpert.nexus.ui2.capability.CapabilityRegistryLoader;
import com.securityexpert.nexus.ui2.capability.CapabilitySpec;
import com.securityexpert.nexus.ui2.capability.CapabilityStep;
import com.securityexpert.nexus.ui2.capability.MaturityState;
import com.securityexpert.nexus.ui2.capability.StepKind;
import com.securityexpert.nexus.ui2.capability.TransportKind;
import com.securityexpert.nexus.ui2.jobs.admission.AdmissionResult;
import com.securityexpert.nexus.ui2.jobs.admission.ConfirmCapabilityIds;
import com.securityexpert.nexus.ui2.jobs.admission.JobAdmissionRepository;
import com.securityexpert.nexus.ui2.jobs.admission.JobAdmissionService;
import com.securityexpert.nexus.ui2.jobs.device.DeviceEnrollmentSnapshot;
import com.securityexpert.nexus.ui2.jobs.diagnostic.F5BigIpCommandMeasurement;
import com.securityexpert.nexus.ui2.jobs.diagnostic.F5BigIpRead;
import com.securityexpert.nexus.ui2.jobs.diagnostic.F5BigIpSshMeasurement;
import com.securityexpert.nexus.ui2.platform.DeviceEnrollmentState;
import com.securityexpert.nexus.ui2.worker.confirm.WorkerClaimLoop;

/**
 * An F5 is a topology source only (F5_REGULAR_READ_CONTRACT_2026_12_25.md sections 3 and 8): of every job type a worker
 * claims, only its confirm, its read and the two approved measurements can be admitted against it. Inventory, backup, configuration,
 * compliance, failover and every other scheduler are refused before a job row exists.
 */
class F5TopologySourceOnlyTest {

    private static final Set<String> F5_JOBS = Set.of(ConfirmCapabilityIds.DEVICE_CONFIRM_F5_BIGIP, F5BigIpRead.CAPABILITY,
            F5BigIpSshMeasurement.CAPABILITY, F5BigIpCommandMeasurement.CAPABILITY);

    private final List<String> created = new ArrayList<>();

    private final JobAdmissionRepository repository = new JobAdmissionRepository() {
        @Override public Optional<String> createRequestedIfAbsent(String jobId, String key, String capabilityId,
                String deviceId, String actionClass, String actor, String action) {
            created.add(capabilityId);
            return Optional.of(jobId);
        }

        @Override public Optional<String> createRequestedIfAbsentForRun(String jobId, String key, String capabilityId,
                String runId, String actionClass, String actor, String action) {
            throw new UnsupportedOperationException("a run is no device");
        }

        @Override public Optional<String> findByIdempotencyKey(String key) {
            return Optional.empty();
        }
    };

    private static Capability eligible(String capabilityId) {
        var connect = new CapabilityStep(StepKind.CONNECT, "not_applicable", null, false, Optional.empty(), Optional.empty(),
                Optional.empty());
        var disconnect = new CapabilityStep(StepKind.DISCONNECT, "not_applicable", null, false, Optional.empty(),
                Optional.empty(), Optional.empty());
        return new CapabilityRegistryLoader(key -> List.of()).load(new CapabilitySpec(capabilityId, "synthetic",
                "synthetic_scope", TransportKind.SSH_EXEC, MaturityState.CAP_OFFLINE, List.of(connect), List.of(disconnect),
                "UNKNOWN", List.of(), false));
    }

    private static Set<String> allJobTypes() {
        Set<String> types = new LinkedHashSet<>(WorkerClaimLoop.allCapabilityIds());
        types.addAll(ConfirmCapabilityIds.ALL);
        return types;
    }

    private JobAdmissionService admission(String vendor, DeviceEnrollmentState state) {
        CapabilityRegistry registry = CapabilityRegistry.of(allJobTypes().stream().map(F5TopologySourceOnlyTest::eligible).toList());
        return new JobAdmissionService(registry, id -> Optional.of(new DeviceEnrollmentSnapshot(id, state, false, vendor)),
                repository);
    }

    @Test
    void noOtherJobTypeIsAdmittedAgainstAnF5InAnyState() {
        for (DeviceEnrollmentState state : DeviceEnrollmentState.values()) {
            var admission = admission("f5_bigip", state);
            for (String type : allJobTypes()) {
                if (F5_JOBS.contains(type)) continue;
                AdmissionResult result = admission.submit(type, "unit-1", null, "synthetic-actor", "synthetic-action");
                // A unit that is not enrolled keeps the refusal every kind has; past it, the F5 rule refuses.
                String expected = state.permitsReadCollection() || ConfirmCapabilityIds.isConfirmCapability(type)
                        && state == DeviceEnrollmentState.DRAFT ? "F5_TOPOLOGY_SOURCE_ONLY" : "DEVICE_NOT_ELIGIBLE";
                assertTrue(result instanceof AdmissionResult.Refused refused && expected.equals(refused.code()),
                        type + " " + state + " -> " + result);
            }
        }
        assertEquals(List.of(), created);
    }

    @Test
    void theConfirmIsAdmittedAgainstADraftF5AndAgainstNoOtherKind() {
        var confirm = ConfirmCapabilityIds.DEVICE_CONFIRM_F5_BIGIP;
        assertTrue(admission("f5_bigip", DeviceEnrollmentState.DRAFT)
                .submit(confirm, "unit-1", null, "synthetic-actor", "synthetic-action") instanceof AdmissionResult.Admitted);
        for (String other : new String[] {"check_point", "cisco_nxos", null}) {
            var result = admission(other, DeviceEnrollmentState.DRAFT)
                    .submit(confirm, "unit-2", null, "synthetic-actor", "synthetic-action");
            assertTrue(result instanceof AdmissionResult.Refused, other + " -> " + result);
        }
        assertEquals(List.of(confirm), created);
        assertTrue(WorkerClaimLoop.allCapabilityIds().contains(confirm), "a worker claims it");
    }

    @Test
    void theReadIsAdmittedAgainstAnEnrolledF5AndAgainstNoOtherKind() {
        var read = F5BigIpRead.CAPABILITY;
        assertTrue(admission("f5_bigip", DeviceEnrollmentState.ENROLLED)
                .submit(read, "unit-1", null, "synthetic-actor", "synthetic-action") instanceof AdmissionResult.Admitted);
        assertTrue(admission("f5_bigip", DeviceEnrollmentState.DRAFT)
                .submit(read, "unit-1", null, "synthetic-actor", "synthetic-action") instanceof AdmissionResult.Refused);
        for (String other : new String[] {"check_point", "citrix_adc", null}) {
            var result = admission(other, DeviceEnrollmentState.ENROLLED)
                    .submit(read, "unit-2", null, "synthetic-actor", "synthetic-action");
            assertTrue(result instanceof AdmissionResult.Refused, other + " -> " + result);
        }
        assertEquals(List.of(read), created);
        assertTrue(WorkerClaimLoop.allCapabilityIds().contains(read), "a worker claims it");
    }
}
