package com.securityexpert.nexus.ui2.jobs.admission;

import java.util.Objects;
import java.util.Optional;
import java.util.UUID;

import com.securityexpert.nexus.ui2.capability.Capability;
import com.securityexpert.nexus.ui2.capability.CapabilityRegistry;
import com.securityexpert.nexus.ui2.jobs.device.DeviceEnrollmentReadPort;
import com.securityexpert.nexus.ui2.jobs.device.DeviceEnrollmentSnapshot;
import com.securityexpert.nexus.ui2.jobs.diagnostic.F5BigIpRead;
import com.securityexpert.nexus.ui2.jobs.discovery.DiscoveryRunReadPort;
import com.securityexpert.nexus.ui2.jobs.discovery.DiscoveryRunSnapshot;
import com.securityexpert.nexus.ui2.persistence.jobrecords.BackupJobAuthorization;
import com.securityexpert.nexus.ui2.platform.ManagerReadsPaused;

/**
 * Job admission (adjudication F4, F6): "a submission against a capability
 * whose gate is unresolved, or against a DRAFT or disabled device, is
 * refused BEFORE a job row ever reaches REQUESTED." Every check below is
 * evaluated in the fixed order listed, and the first failure refuses the
 * submission -- no job row is ever created for a refused submission
 * (contrast {@code C2} §6's claim-time battery, whose first failure still
 * transitions an already-{@code CLAIMED} row to {@code REJECTED}; here,
 * refusal means "never admitted" in the first place).
 *
 * <p><b>Evaluation order</b> (contract §3, adjudication F4):</p>
 * <ol>
 *   <li><b>Capability exists and is execution-eligible</b> ({@code
 *       CapabilityRegistry#isExecutionEligible}, C4 §3.5) -- refuses
 *       {@code CAPABILITY_UNKNOWN} or {@code CAPABILITY_NOT_EXECUTION_
 *       ELIGIBLE} (the latter covers both "capability not registered at
 *       all" and "registered but one step's gate is {@code UNKNOWN}"; C4
 *       §3.5 states these are refused identically at admission).</li>
 *   <li><b>Target device is enrolled and not disabled</b> ({@link
 *       DeviceEnrollmentReadPort}, F6) -- refuses {@code DEVICE_NOT_FOUND},
 *       {@code DEVICE_DRAFT}, or {@code DEVICE_DISABLED}. The two {@code DRAFT} exceptions are the enrollment confirm
 *       (EC-J1) and, through {@link #submitTopologyMeasurement} only, the four topology measurements. Re-checked again
 *       at claim time (F6's second enforcement point) because a device can
 *       be disabled, or degrade, between admission and claim.</li>
 *   <li><b>The manager's reads are not paused</b> (V458) -- the database guard on {@code jobs} refuses the row when the
 *       target device, or the manager a discovery run reads, is paused; answered {@code MANAGER_READS_PAUSED}. It covers
 *       every job type, this service's and any direct insert alike.</li>
 *   <li><b>Idempotency</b> (C2 §2.3) -- a client-supplied key that already
 *       names a job returns {@link AdmissionResult.Deduplicated} rather
 *       than creating a second row; no key is server-generated
 *       ({@link UUID#randomUUID()}) so this step never itself refuses.</li>
 * </ol>
 */
public final class JobAdmissionService {

    public static final String FMG_INTERFACE_DETAIL = "fmg_interface_detail";

    private final CapabilityRegistry capabilityRegistry;
    private final DeviceEnrollmentReadPort deviceEnrollmentReadPort;
    private final DiscoveryRunReadPort discoveryRunReadPort;
    private final JobAdmissionRepository repository;

    /**
     * The original three-arg constructor, unchanged so every existing call
     * site keeps compiling (device-target capabilities keep every existing
     * check, untouched). An instance built this way has no discovery run
     * port; calling {@link #submitForRun} on it always refuses {@code
     * DISCOVERY_RUN_NOT_FOUND} rather than throwing -- the composition root
     * that wires discovery admission uses the four-arg constructor instead.
     */
    public JobAdmissionService(CapabilityRegistry capabilityRegistry, DeviceEnrollmentReadPort deviceEnrollmentReadPort,
            JobAdmissionRepository repository) {
        this(capabilityRegistry, deviceEnrollmentReadPort, runId -> Optional.empty(), repository);
    }

    /** 14F DR-1: {@link #submitForRun} admits a discovery capability against a {@code discovery_run} row through {@code discoveryRunReadPort}. */
    public JobAdmissionService(CapabilityRegistry capabilityRegistry, DeviceEnrollmentReadPort deviceEnrollmentReadPort,
            DiscoveryRunReadPort discoveryRunReadPort, JobAdmissionRepository repository) {
        this.capabilityRegistry = Objects.requireNonNull(capabilityRegistry, "capabilityRegistry");
        this.deviceEnrollmentReadPort = Objects.requireNonNull(deviceEnrollmentReadPort, "deviceEnrollmentReadPort");
        this.discoveryRunReadPort = Objects.requireNonNull(discoveryRunReadPort, "discoveryRunReadPort");
        this.repository = Objects.requireNonNull(repository, "repository");
    }

    public AdmissionResult submit(String capabilityId, String targetDeviceId, String clientIdempotencyKey,
            String actorFingerprint, String actionId) {
        return submit(capabilityId, targetDeviceId, clientIdempotencyKey, actorFingerprint, actionId, null);
    }

    /**
     * As {@link #submit(String, String, String, String, String)}, with a per-request class floor: the job is admitted as the
     * more severe of the capability's own class and {@code classFloor}. A support bundle request whose items include a
     * recovery-write gate (BW-2 transient write: PAN tech support start, Check Point C8-C20) is class 1, as the MDS export is
     * (V61); a request of reads only stays class 0.
     */
    public AdmissionResult submit(String capabilityId, String targetDeviceId, String clientIdempotencyKey,
            String actorFingerprint, String actionId, com.securityexpert.nexus.ui2.platform.ActionClass classFloor) {
        return submitForDevice(capabilityId, targetDeviceId, clientIdempotencyKey, actorFingerprint, actionId, classFloor, false,
                null);
    }

    /**
     * {@link #submit} for a backup capability, keeping with the job what admitted it (BK-12 / BW-4) so the worker checks
     * it again at claim. The admission checks are the same; a de-duplicated request keeps the first job's facts.
     */
    public AdmissionResult submitBackup(String capabilityId, String targetDeviceId, String clientIdempotencyKey,
            String actorFingerprint, String actionId, BackupJobAuthorization authorization) {
        return submitForDevice(capabilityId, targetDeviceId, clientIdempotencyKey, actorFingerprint, actionId, null, false,
                Objects.requireNonNull(authorization, "authorization"));
    }

    /**
     * The admission of one of the four topology measurement jobs (PO 2026-12-23, successor of EC-J1): every check of
     * {@link #submit}, except that a not disabled {@code DRAFT} device of the capability's own vendor is a target ({@link
     * TopologyMeasurementTargets}). Only the four measurement services call it, and only for a security_admin's request;
     * {@link #submit} keeps refusing {@code DRAFT} for these capabilities too. Admission writes nothing on the device row.
     */
    public AdmissionResult submitTopologyMeasurement(String capabilityId, String targetDeviceId, String clientIdempotencyKey,
            String actorFingerprint, String actionId) {
        return submitForDevice(capabilityId, targetDeviceId, clientIdempotencyKey, actorFingerprint, actionId, null, true, null);
    }

    private AdmissionResult submitForDevice(String capabilityId, String targetDeviceId, String clientIdempotencyKey,
            String actorFingerprint, String actionId, com.securityexpert.nexus.ui2.platform.ActionClass classFloor,
            boolean topologyMeasurement, BackupJobAuthorization authorization) {
        // 1. Capability execution-eligibility (C4 §3.5).
        Optional<Capability> capability = capabilityRegistry.find(capabilityId);
        if (capability.isEmpty()) {
            return new AdmissionResult.Refused("CAPABILITY_UNKNOWN",
                    "no registered capability with capability_id=" + capabilityId);
        }
        if (!capability.get().executionEligible()) {
            return new AdmissionResult.Refused("CAPABILITY_NOT_EXECUTION_ELIGIBLE",
                    "capability " + capabilityId + " has at least one step whose gate resolution is UNKNOWN "
                            + "(C4 §3.5) -- never a member of the set admission is allowed to dispatch");
        }

        // 2. Device enrollment (F6, first enforcement point). PO_DECISION_RECORD_2026_09_14B
        // EC-J1/EC-J2: the enrollment confirm is the one capability kind admissible against a
        // DRAFT device (it is the transition out of DRAFT); every other capability keeps F4's
        // unconditional DRAFT refusal, unchanged. DeviceEnrollmentState.permitsReadCollection()
        // itself is never widened for DRAFT (EC-J2: "never by widening permitsReadCollection") --
        // the exception is applied only here, narrowly, by capability id.
        Optional<DeviceEnrollmentSnapshot> device = deviceEnrollmentReadPort.findEnrollment(targetDeviceId);
        if (device.isEmpty()) {
            return new AdmissionResult.Refused("DEVICE_NOT_FOUND", "no device row for device_id=" + targetDeviceId);
        }
        if (device.get().disabled()) {
            return new AdmissionResult.Refused("DEVICE_DISABLED", "device " + targetDeviceId + " is disabled");
        }
        boolean confirmAgainstDraft = ConfirmCapabilityIds.isConfirmCapability(capabilityId)
                && device.get().enrollmentState() == com.securityexpert.nexus.ui2.platform.DeviceEnrollmentState.DRAFT;
        boolean measurementAgainstDraft = topologyMeasurement && TopologyMeasurementTargets.isDraftTarget(capabilityId,
                device.get().vendorHint(), device.get().enrollmentState(), device.get().disabled());
        if (!device.get().permitsReadCollection() && !confirmAgainstDraft && !measurementAgainstDraft) {
            return new AdmissionResult.Refused("DEVICE_NOT_ELIGIBLE",
                    "device " + targetDeviceId + " enrollment_state=" + device.get().enrollmentState()
                            + " does not permit a job to be created against it (DRAFT is refused here, except the "
                            + "enrollment confirm itself, EC-J1)");
        }

        // F5 is a topology source only (F5_REGULAR_READ_CONTRACT_2026_12_25.md section 3): its own closed job list, in both
        // directions, so no other scheduler or manual path can pick a unit up.
        boolean f5Unit = F5BigIpRead.VENDOR.equals(device.get().vendorHint());
        boolean f5Job = F5BigIpRead.LOGIN_JOB_TYPES.contains(capabilityId);
        if ((f5Unit && !F5BigIpRead.DEVICE_CAPABILITIES.contains(capabilityId)) || (f5Job && !f5Unit)) {
            return new AdmissionResult.Refused("F5_TOPOLOGY_SOURCE_ONLY",
                    "capability " + capabilityId + " does not apply to device " + targetDeviceId);
        }

        // 3. Idempotency (C2 §2.3): server-generates a key when the caller
        // supplies none; a collision on an existing key de-duplicates
        // rather than creating a second row.
        String idempotencyKey = clientIdempotencyKey != null && !clientIdempotencyKey.isBlank()
                ? clientIdempotencyKey
                : UUID.randomUUID().toString();
        String jobId = UUID.randomUUID().toString();

        String actionClass = Capability.moreSevere(capability.get().resolvedActionClassOrDeclaredClass(), classFloor).id();
        Optional<String> created;
        try {
            created = authorization == null
                    ? repository.createRequestedIfAbsent(jobId, idempotencyKey, capabilityId, targetDeviceId, actionClass,
                            actorFingerprint, actionId)
                    : repository.createBackupRequestedIfAbsent(jobId, idempotencyKey, capabilityId, targetDeviceId, actionClass,
                            actorFingerprint, actionId, authorization);
        } catch (ManagerReadsPaused paused) {
            return managerReadsPaused();
        }
        if (created.isPresent()) {
            com.securityexpert.nexus.ui2.platform.metrics.NexusMetrics.recordJobState(capabilityId, "REQUESTED");
            return new AdmissionResult.Admitted(created.get());
        }
        // Lost the idempotency-key race (or a genuine client retry):
        // resolve to whichever job already holds that key rather than
        // ever creating a second row for the same key.
        return repository.findByIdempotencyKey(idempotencyKey)
                .<AdmissionResult>map(AdmissionResult.Deduplicated::new)
                .orElse(new AdmissionResult.Refused("IDEMPOTENCY_KEY_CONFLICT",
                        "a job already exists for idempotency_key=" + idempotencyKey
                                + " but it could not be re-read"));
    }

    /** Closed diagnostic admission: the port and one-minute target limit are persisted atomically with the job. */
    public AdmissionResult submitFmgInterfaceDetail(String targetDeviceId, String port, String idempotencyKey,
            String actorFingerprint, String actionId) {
        Optional<Capability> capability = capabilityRegistry.find(FMG_INTERFACE_DETAIL);
        if (capability.isEmpty() || !capability.get().executionEligible()) {
            return new AdmissionResult.Refused("CAPABILITY_NOT_EXECUTION_ELIGIBLE", "diagnostic gate is unavailable");
        }
        Optional<DeviceEnrollmentSnapshot> device = deviceEnrollmentReadPort.findEnrollment(targetDeviceId);
        if (device.isEmpty() || device.get().disabled() || !device.get().permitsReadCollection()
                || F5BigIpRead.VENDOR.equals(device.get().vendorHint())) {
            return new AdmissionResult.Refused("DEVICE_NOT_ELIGIBLE", "diagnostic target is not enrolled and enabled");
        }
        try {
            return repository.createDiagnosticIfAllowed(UUID.randomUUID().toString(), idempotencyKey, targetDeviceId,
                    port, actorFingerprint, actionId);
        } catch (ManagerReadsPaused paused) {
            return managerReadsPaused();
        }
    }

    /**
     * 14F DR-1: admits a discovery capability against a {@code
     * discovery_run} row -- the run's own target kind, alongside {@link
     * #submit}'s device target. Every device-target check in {@link
     * #submit} is untouched; this method never consults {@link
     * #deviceEnrollmentReadPort}.
     *
     * <p><b>Evaluation order</b>, mirroring {@link #submit}:</p>
     * <ol>
     *   <li>Capability execution-eligibility, identical check.</li>
     *   <li>The run exists and is still {@code REQUESTED} ({@link
     *       DiscoveryRunSnapshot#admissible()}) -- refuses {@code
     *       DISCOVERY_RUN_NOT_FOUND} or {@code DISCOVERY_RUN_NOT_ELIGIBLE}.</li>
     *   <li>Idempotency, identical pattern.</li>
     * </ol>
     */
    public AdmissionResult submitForRun(String capabilityId, String targetRunId, String clientIdempotencyKey,
            String actorFingerprint, String actionId) {
        Optional<Capability> capability = capabilityRegistry.find(capabilityId);
        if (capability.isEmpty()) {
            return new AdmissionResult.Refused("CAPABILITY_UNKNOWN",
                    "no registered capability with capability_id=" + capabilityId);
        }
        if (!capability.get().executionEligible()) {
            return new AdmissionResult.Refused("CAPABILITY_NOT_EXECUTION_ELIGIBLE",
                    "capability " + capabilityId + " has at least one step whose gate resolution is UNKNOWN "
                            + "(C4 §3.5) -- never a member of the set admission is allowed to dispatch");
        }

        Optional<DiscoveryRunSnapshot> run = discoveryRunReadPort.findRun(targetRunId);
        if (run.isEmpty()) {
            return new AdmissionResult.Refused("DISCOVERY_RUN_NOT_FOUND", "no discovery_run row for run_id="
                    + targetRunId);
        }
        if (!run.get().admissible()) {
            return new AdmissionResult.Refused("DISCOVERY_RUN_NOT_ELIGIBLE",
                    "discovery_run " + targetRunId + " state=" + run.get().state()
                            + " is not REQUESTED -- a job is already admitted or the run already finished");
        }

        String idempotencyKey = clientIdempotencyKey != null && !clientIdempotencyKey.isBlank()
                ? clientIdempotencyKey
                : UUID.randomUUID().toString();
        String jobId = UUID.randomUUID().toString();

        Optional<String> created;
        try {
            created = repository.createRequestedIfAbsentForRun(jobId, idempotencyKey, capabilityId,
                    targetRunId, capability.get().resolvedActionClassOrDeclaredClass().id(), actorFingerprint, actionId);
        } catch (ManagerReadsPaused paused) {
            return managerReadsPaused();
        }
        if (created.isPresent()) {
            com.securityexpert.nexus.ui2.platform.metrics.NexusMetrics.recordJobState(capabilityId, "REQUESTED");
            return new AdmissionResult.Admitted(created.get());
        }
        return repository.findByIdempotencyKey(idempotencyKey)
                .<AdmissionResult>map(AdmissionResult.Deduplicated::new)
                .orElse(new AdmissionResult.Refused("IDEMPOTENCY_KEY_CONFLICT",
                        "a job already exists for idempotency_key=" + idempotencyKey
                                + " but it could not be re-read"));
    }

    /** V458: the reads of the target's (or the run's) manager are paused; the database guard refused the job row. */
    private static AdmissionResult managerReadsPaused() {
        return new AdmissionResult.Refused(ManagerReadsPaused.CODE, ManagerReadsPaused.MESSAGE);
    }
}
