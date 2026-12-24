package com.securityexpert.nexus.ui2.worker.backup;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;

import com.securityexpert.nexus.ui2.jobs.JobState;
import com.securityexpert.nexus.ui2.jobs.device.DeviceEnrollmentReadPort;
import com.securityexpert.nexus.ui2.jobs.executor.JobOutcome;
import com.securityexpert.nexus.ui2.jobs.lease.JobLeaseRepository;
import com.securityexpert.nexus.ui2.jobs.stepattempt.JobStepAttemptRepository;
import com.securityexpert.nexus.ui2.persistence.artefact.ArtefactClass;
import com.securityexpert.nexus.ui2.persistence.artefact.ArtefactStore;
import com.securityexpert.nexus.ui2.persistence.artefact.ArtefactValidation;
import com.securityexpert.nexus.ui2.persistence.artefact.BackupArtefactManifestRecord;
import com.securityexpert.nexus.ui2.persistence.artefact.BackupArtefactManifestRepository;
import com.securityexpert.nexus.ui2.persistence.artefact.BackupEndpointEligibilityRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceConfirmFacts;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.jobrecords.JobRecordDao;
import com.securityexpert.nexus.ui2.persistence.runtime.EndpointAddress;
import com.securityexpert.nexus.ui2.platform.ActionClass;
import com.securityexpert.nexus.ui2.platform.HostnameFingerprint;
import com.securityexpert.nexus.ui2.platform.WorkerActor;
import com.securityexpert.nexus.ui2.worker.transcript.JobTranscript;
import com.securityexpert.nexus.ui2.worker.transcript.JobTranscriptScope;

/**
 * The {@code cp_gateway_backup} job's own C2-compliant executor -- copies
 * {@code worker.configuration.ConfigurationJobExecutor}'s discipline
 * exactly (lease-fenced state transitions, one pre-contact {@code
 * job_step_attempt} row, claim-time device re-check), but the submit-
 * then-poll-then-fetch-then-verify-then-delete state machine (14H BK-5)
 * has more terminal shapes than configuration's completed/failed split:
 * {@link BackupResult.OutcomeUnknown} maps to the job's own {@code
 * OUTCOME_UNKNOWN} state (never silently folded into {@code FAILED}), and
 * {@link BackupResult.CleanupFailed} still records the manifest (the
 * backup itself succeeded) while failing the job and marking the endpoint
 * ineligible (WORKER.md).
 *
 * <p>Deviation (14I DV-1) is computed here, immediately before recording:
 * the previous {@code backup} artefact's own plaintext digest for this
 * device is read first, compared, and the run's own manifest row carries
 * the result -- {@code unchanged}/{@code changed}/{@code first}, never a
 * structural summary for the opaque Gaia archive (DV-3).</p>
 */
public final class BackupJobExecutor {

    private com.securityexpert.nexus.ui2.persistence.device.DevicePlatformFactsRepository platformFacts =
            com.securityexpert.nexus.ui2.persistence.device.DevicePlatformFactsRepository.NONE;

    public BackupJobExecutor withPlatformFacts(
            com.securityexpert.nexus.ui2.persistence.device.DevicePlatformFactsRepository repository) {
        platformFacts = Objects.requireNonNull(repository);
        return this;
    }

    private static final java.util.logging.Logger LOG = java.util.logging.Logger.getLogger(BackupJobExecutor.class.getName());
    private static final String ACTOR = WorkerActor.RESERVED_ACTOR_FINGERPRINT;
    private static final String ACTION_CLAIM_TO_EXECUTING = "job_backup_claim_to_executing";
    private static final String ACTION_CLAIM_TIME_DEVICE_CHECK = "job_backup_claim_time_device_check";
    private static final String ACTION_COMPLETED = "job_backup_completed";
    private static final String ACTION_FAILED = "job_backup_failed";
    private static final String ACTION_OUTCOME_UNKNOWN = "job_backup_outcome_unknown";
    private static final String ACTION_MANIFEST_RECORDED = "job_backup_manifest_recorded";
    private static final String ACTION_INELIGIBILITY_MARKED = "job_backup_endpoint_marked_ineligible";
    private static final String ACTION_INELIGIBILITY_CLEARED = "job_backup_endpoint_cleared";

    /** section 3.4: the only validation level this movement honestly claims -- it writes and digests, nothing more. */
    private static final String BACKUP_VALIDATION_LEVEL = ArtefactValidation.V1;
    /** section 3.5's GFS defaults are out of this movement's scope -- one placeholder tier until a retention policy build assigns real ones. */
    private static final String BACKUP_RETENTION_TIER = "standard";
    private static final String VENDOR = "check_point";

    private final JobLeaseRepository leaseRepository;
    private final JobStepAttemptRepository attemptRepository;
    private final DeviceEnrollmentReadPort deviceEnrollmentReadPort;
    private final DeviceRepository deviceRepository;
    private final BackupCapabilityExecutor backupExecutor;
    private final com.securityexpert.nexus.ui2.worker.backup.cp.CheckPointSnapshotExecutor snapshotExecutor;
    private com.securityexpert.nexus.ui2.worker.backup.cp.MdsExportExecutor mdsExportExecutor;
    private com.securityexpert.nexus.ui2.worker.backup.https.HttpsVendorExecutor httpsVendorExecutor;
    private com.securityexpert.nexus.ui2.persistence.device.DeviceSecretReferenceRepository deviceSecrets =
            com.securityexpert.nexus.ui2.persistence.device.DeviceSecretReferenceRepository.NONE;

    /** V64: vendors backed up over HTTPS, and the store of their second secrets (Radware's export passphrase). */
    public BackupJobExecutor withHttpsVendorExecutor(com.securityexpert.nexus.ui2.worker.backup.https.HttpsVendorExecutor executor,
            com.securityexpert.nexus.ui2.persistence.device.DeviceSecretReferenceRepository secrets) {
        this.httpsVendorExecutor = executor;
        this.deviceSecrets = secrets;
        return this;
    }

    private com.securityexpert.nexus.ui2.worker.backup.radware.CyberControllerBackupExecutor cyberControllerBackupExecutor;
    private com.securityexpert.nexus.ui2.worker.backup.cp.QuantumSparkBackupExecutor quantumSparkBackupExecutor;

    public BackupJobExecutor withQuantumSparkBackupExecutor(
            com.securityexpert.nexus.ui2.worker.backup.cp.QuantumSparkBackupExecutor executor) {
        this.quantumSparkBackupExecutor = executor;
        return this;
    }

    /** V69: a Radware Cyber Controller's own configuration backup; unset, such a job fails closed. */
    public BackupJobExecutor withCyberControllerBackupExecutor(com.securityexpert.nexus.ui2.worker.backup.radware.CyberControllerBackupExecutor executor) {
        this.cyberControllerBackupExecutor = executor;
        return this;
    }

    /** V180 size anomaly check at ingest (PO decision 2026-10-30); unset (tests, the CLI), nothing is checked. */
    private com.securityexpert.nexus.ui2.persistence.artefact.JooqBackupSizeAnomalyRepository sizeAnomalies;

    public BackupJobExecutor withSizeAnomalyCheck(com.securityexpert.nexus.ui2.persistence.artefact.JooqBackupSizeAnomalyRepository repository) {
        this.sizeAnomalies = Objects.requireNonNull(repository, "repository");
        return this;
    }

    /** BK-12 / BW-4: unset (tests of other behaviour), only the enrollment check runs at claim. */
    private BackupClaimAuthorization claimAuthorization;

    public BackupJobExecutor withClaimAuthorization(BackupClaimAuthorization authorization) {
        this.claimAuthorization = Objects.requireNonNull(authorization, "authorization");
        return this;
    }

    /**
     * Called with (storage reference, manifest artefact id) once a backup's manifest row is on record, so a row derived
     * while the bundle was written (the ASA saved-state relation) can be re-keyed to the id the manifest uses. Best
     * effort; unset (tests, the CLI), nothing happens.
     */
    private java.util.function.BiConsumer<String, String> manifestRecordedHook = (storageRef, artefactId) -> { };

    public BackupJobExecutor withManifestRecordedHook(java.util.function.BiConsumer<String, String> hook) {
        this.manifestRecordedHook = Objects.requireNonNull(hook, "hook");
        return this;
    }

    /** V207: the credential failure alert; unset (tests, the CLI), nothing is recorded. */
    private CredentialFailureReporter credentialAlerts = CredentialFailureReporter.none();

    public BackupJobExecutor withCredentialAlerts(
            com.securityexpert.nexus.ui2.persistence.artefact.CredentialFailureAlertRepository repository) {
        this.credentialAlerts = new CredentialFailureReporter(Objects.requireNonNull(repository, "repository"));
        return this;
    }

    /** V61: the Check Point MDS export; unset, a cp_mds_export job fails closed (never falls back to the Gaia backup). */
    public BackupJobExecutor withMdsExportExecutor(com.securityexpert.nexus.ui2.worker.backup.cp.MdsExportExecutor executor) {
        this.mdsExportExecutor = executor;
        return this;
    }
    private final com.securityexpert.nexus.ui2.worker.backup.pan.PaloAltoBackupExecutor panBackupExecutor;
    private final com.securityexpert.nexus.ui2.worker.backup.diff.SemanticDeviationEngine deviationEngine;
    private final BackupArtefactManifestRepository manifestRepository;
    private final BackupEndpointEligibilityRepository eligibilityRepository;
    private final HostnameFingerprint hostnameFingerprint;
    private final String recoveryVolumePath;
    private ArtefactStore transcriptStore;
    private JobRecordDao transcriptJobs;

    public BackupJobExecutor withTranscript(ArtefactStore store, JobRecordDao jobs) {
        this.transcriptStore = Objects.requireNonNull(store);
        this.transcriptJobs = Objects.requireNonNull(jobs);
        return this;
    }
    /** V41 content listing; null in compositions that do not list (tests, the CLI). */
    private final com.securityexpert.nexus.ui2.persistence.artefact.content.ArchiveContentListingService contentListing;

    public BackupJobExecutor(JobLeaseRepository leaseRepository, JobStepAttemptRepository attemptRepository,
            DeviceEnrollmentReadPort deviceEnrollmentReadPort, DeviceRepository deviceRepository,
            BackupCapabilityExecutor backupExecutor, BackupArtefactManifestRepository manifestRepository,
            BackupEndpointEligibilityRepository eligibilityRepository, HostnameFingerprint hostnameFingerprint,
            String recoveryVolumePath) {
        this(leaseRepository, attemptRepository, deviceEnrollmentReadPort, deviceRepository,
                backupExecutor, null, null, null, manifestRepository, eligibilityRepository,
                hostnameFingerprint, recoveryVolumePath, null);
    }

    public BackupJobExecutor(JobLeaseRepository leaseRepository, JobStepAttemptRepository attemptRepository,
            DeviceEnrollmentReadPort deviceEnrollmentReadPort, DeviceRepository deviceRepository,
            BackupCapabilityExecutor backupExecutor,
            com.securityexpert.nexus.ui2.worker.backup.cp.CheckPointSnapshotExecutor snapshotExecutor,
            com.securityexpert.nexus.ui2.worker.backup.pan.PaloAltoBackupExecutor panBackupExecutor,
            com.securityexpert.nexus.ui2.worker.backup.diff.SemanticDeviationEngine deviationEngine,
            BackupArtefactManifestRepository manifestRepository,
            BackupEndpointEligibilityRepository eligibilityRepository, HostnameFingerprint hostnameFingerprint,
            String recoveryVolumePath) {
        this(leaseRepository, attemptRepository, deviceEnrollmentReadPort, deviceRepository, backupExecutor,
                snapshotExecutor, panBackupExecutor, deviationEngine, manifestRepository,
                eligibilityRepository, hostnameFingerprint, recoveryVolumePath, null);
    }

    public BackupJobExecutor(JobLeaseRepository leaseRepository, JobStepAttemptRepository attemptRepository,
            DeviceEnrollmentReadPort deviceEnrollmentReadPort, DeviceRepository deviceRepository,
            BackupCapabilityExecutor backupExecutor,
            com.securityexpert.nexus.ui2.worker.backup.cp.CheckPointSnapshotExecutor snapshotExecutor,
            com.securityexpert.nexus.ui2.worker.backup.pan.PaloAltoBackupExecutor panBackupExecutor,
            com.securityexpert.nexus.ui2.worker.backup.diff.SemanticDeviationEngine deviationEngine,
            BackupArtefactManifestRepository manifestRepository,
            BackupEndpointEligibilityRepository eligibilityRepository, HostnameFingerprint hostnameFingerprint,
            String recoveryVolumePath,
            com.securityexpert.nexus.ui2.persistence.artefact.content.ArchiveContentListingService contentListing) {
        this.contentListing = contentListing;
        this.leaseRepository = Objects.requireNonNull(leaseRepository, "leaseRepository");
        this.attemptRepository = Objects.requireNonNull(attemptRepository, "attemptRepository");
        this.deviceEnrollmentReadPort = Objects.requireNonNull(deviceEnrollmentReadPort, "deviceEnrollmentReadPort");
        this.deviceRepository = Objects.requireNonNull(deviceRepository, "deviceRepository");
        this.backupExecutor = Objects.requireNonNull(backupExecutor, "backupExecutor");
        this.snapshotExecutor = snapshotExecutor;
        this.panBackupExecutor = panBackupExecutor;
        this.deviationEngine = deviationEngine;
        this.manifestRepository = Objects.requireNonNull(manifestRepository, "manifestRepository");
        this.eligibilityRepository = Objects.requireNonNull(eligibilityRepository, "eligibilityRepository");
        this.hostnameFingerprint = Objects.requireNonNull(hostnameFingerprint, "hostnameFingerprint");
        this.recoveryVolumePath = Objects.requireNonNull(recoveryVolumePath, "recoveryVolumePath");
    }

    public JobOutcome execute(String jobId, long leaseEpoch, String targetDeviceId, BackupRequest request) {
        return execute(jobId, leaseEpoch, targetDeviceId, request, com.securityexpert.nexus.ui2.jobs.admission.BackupCapabilityIds.CP_GAIA_BACKUP_LOCAL);
    }

    public JobOutcome execute(String jobId, long leaseEpoch, String targetDeviceId, BackupRequest request, String capabilityId) {
        JobTranscript transcript = new JobTranscript();
        try (var jobLog = com.securityexpert.nexus.ui2.platform.logging.JobLogContext.open(jobId, capabilityId);
             JobTranscriptScope ignored = JobTranscriptScope.open(transcript)) {
            JobTranscriptScope.add("job", "note", "backup started: " + capabilityId);
            try {
                JobOutcome outcome = executeScoped(jobId, leaseEpoch, targetDeviceId, request, capabilityId);
                String verdict = switch (outcome) {
                    case JobOutcome.Completed ignoredOutcome -> "COMPLETED";
                    case JobOutcome.Cancelled cancelled -> "CANCELLED";
                    case JobOutcome.Failed failed -> "FAILED: " + failed.terminalReason();
                    case JobOutcome.Rejected rejected -> "REJECTED: " + rejected.reason();
                    case JobOutcome.OutcomeUnknown unknown -> "OUTCOME_UNKNOWN: " + unknown.reason();
                    case JobOutcome.ZombieStopped stopped -> "STOPPED: lease ownership lost";
                };
                JobTranscriptScope.add("job", "verdict", verdict);
                com.securityexpert.nexus.ui2.platform.metrics.NexusMetrics.backupAttempt(switch (outcome) {
                    case JobOutcome.Completed ignoredOutcome -> "completed";
                    case JobOutcome.Cancelled cancelled -> "cancelled";
                    case JobOutcome.Failed failed -> "failed";
                    case JobOutcome.Rejected rejected -> "rejected";
                    case JobOutcome.OutcomeUnknown unknown -> "outcome_unknown";
                    case JobOutcome.ZombieStopped stopped -> "stopped";
                });
                return outcome;
            } catch (RuntimeException e) {
            com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime.rethrow(e);
                JobTranscriptScope.add("job", "verdict", "FAILED: unexpected " + e.getClass().getSimpleName());
                com.securityexpert.nexus.ui2.platform.metrics.NexusMetrics.backupAttempt("exception");
                throw e;
            }
        } finally {
            if (transcriptStore != null && transcriptJobs != null) {
                ArtefactStore.ArtefactMetadata stored = null;
                try (ArtefactStore.ArtefactHandle handle = transcriptStore.open(targetDeviceId, jobId, "transcript", true)) {
                    transcript.writeTo(handle.sink());
                    stored = handle.finish();
                    if (!transcriptJobs.writeBackupTranscript(jobId, leaseEpoch, stored.ref().value(), stored.wrappedDataKey()))
                        throw new IllegalStateException("job transcript reference not recorded");
                } catch (Exception e) {
            com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime.rethrow(e);
                    if (stored != null) discardStoredArtefact(stored);
                    LOG.warning("[TRANSCRIPT] not stored: " + e.getClass().getSimpleName());
                }
            }
        }
    }

    private JobOutcome executeScoped(String jobId, long leaseEpoch, String targetDeviceId, BackupRequest request, String capabilityId) {
        BackupClaimAuthorization.Verdict claim = BackupClaimAuthorization.check(deviceEnrollmentReadPort, claimAuthorization,
                jobId, targetDeviceId);
        if (claim.refusal().isPresent()) {
            String reason = claim.refusal().get();
            leaseRepository.transitionState(jobId, leaseEpoch, JobState.CLAIMED, JobState.REJECTED, ACTOR,
                    BackupClaimAuthorization.DEVICE_NOT_ELIGIBLE.equals(reason)
                            ? ACTION_CLAIM_TIME_DEVICE_CHECK : BackupClaimAuthorization.ACTION_REFUSED, reason);
            return new JobOutcome.Rejected(reason);
        }

        if (!leaseRepository.transitionState(jobId, leaseEpoch, JobState.CLAIMED, JobState.EXECUTING, ACTOR,
                claim.authorizationUnknown() ? ACTION_CLAIM_TO_EXECUTING + BackupClaimAuthorization.UNKNOWN_SUFFIX
                        : ACTION_CLAIM_TO_EXECUTING)) {
            return new JobOutcome.ZombieStopped();
        }

        String attemptId = attemptRepository.insertPreContact(jobId, leaseEpoch, 0, "BACKUP_COLLECT",
                com.securityexpert.nexus.ui2.jobs.admission.BackupCapabilityIds.CP_SPARK_SFTP_BACKUP.equals(capabilityId)
                        ? ActionClass.CLASS_0_READ.id() : ActionClass.CLASS_1_RECOVERY_WRITE.id(), 1);
        if (attemptId == null) {
            return new JobOutcome.ZombieStopped();
        }

        Optional<DeviceConfirmFacts> confirmFacts = deviceRepository.findConfirmFacts(targetDeviceId);
        Optional<com.securityexpert.nexus.ui2.persistence.device.DeviceRecord> deviceRecord = deviceRepository.find(targetDeviceId);
        String vendor = deviceRecord.map(com.securityexpert.nexus.ui2.persistence.device.DeviceRecord::vendorHint).orElse(VENDOR);

        boolean cpGateway = "check_point".equals(vendor)
                && deviceRecord.map(r -> "gateway".equals(r.role())).orElse(false);
        Optional<String> model = cpGateway ? deviceRepository.findSummary(targetDeviceId).flatMap(
                com.securityexpert.nexus.ui2.persistence.device.DeviceSummaryRecord::observedModel)
                .or(() -> confirmFacts.flatMap(DeviceConfirmFacts::observedModel)) : Optional.empty();
        boolean spark = cpGateway && (platformFacts.find(targetDeviceId).flatMap(f -> f.platformFamily())
                .filter("gaia_embedded"::equals).isPresent()
                || com.securityexpert.nexus.ui2.jobs.admission.CheckPointSparkModelHint.isKnownSparkModel(model));
        BackupResult result;
        // The V30 backup_type the manifest records: only a Gaia snapshot run is a snapshot. The retention pruner keys on
        // it (newest N snapshots per device by the policy's depth, standard backups by age), so a snapshot recorded as
        // standard would escape the depth rule shown on the Backups screen.
        String backupType = BackupArtefactManifestRecord.BACKUP_TYPE_STANDARD;
        // The credential the credential failure alert is kept under: the one the run actually signed in with.
        Optional<String> signInCredentialRef = request.credentialRef();
        // A Panorama keeps a partial backup when its SSH sign-in is rejected; the alert still has to hear about it.
        boolean partialSignInRejected = false;
        Optional<BackupResult> viaCyberController = Optional.empty();
        if (com.securityexpert.nexus.ui2.jobs.admission.BackupCapabilityIds.HTTPS_VENDOR_BACKUP.equals(capabilityId)
                && "radware".equals(vendor) && httpsVendorExecutor != null) {
            // PO, 2026-09-24: a DefensePro is backed up through the Cyber Controller that manages it; the direct path
            // only when no enrolled Cyber Controller lists it.
            Optional<String> passphrase = deviceSecrets.find(targetDeviceId,
                    com.securityexpert.nexus.ui2.persistence.device.DeviceSecretReferenceRepository.EXPORT_PASSPHRASE);
            for (com.securityexpert.nexus.ui2.worker.backup.https.CyberControllers.Ref cc
                    : com.securityexpert.nexus.ui2.worker.backup.https.CyberControllers.enrolled(deviceRepository)) {
                viaCyberController = com.securityexpert.nexus.ui2.worker.backup.https.CyberControllers.oneAtATime(cc.target(),
                        () -> httpsVendorExecutor.backupViaCyberController(cc.target(), cc.credentialRef(),
                                request.connectionTarget().host(), passphrase, targetDeviceId, jobId));
                if (viaCyberController.isPresent()) {
                    break;
                }
            }
        }
        // A ProxySG (bluecoat gateway) is backed up through the enrolled Management Center that lists it (V82).
        if (com.securityexpert.nexus.ui2.jobs.admission.BackupCapabilityIds.HTTPS_VENDOR_BACKUP.equals(capabilityId)
                && "bluecoat".equals(vendor) && httpsVendorExecutor != null
                && deviceRecord.map(r -> "gateway".equals(r.role())).orElse(false)) {
            viaCyberController = Optional.of(new BackupResult.ConnectFailed("no enrolled Management Center lists this ProxySG"));
            for (com.securityexpert.nexus.ui2.worker.backup.https.CyberControllers.Ref mc
                    : com.securityexpert.nexus.ui2.worker.backup.https.CyberControllers.managers(deviceRepository, "bluecoat")) {
                Optional<BackupResult> viaMc = httpsVendorExecutor.backupProxySgViaManagementCenter(mc.target(), mc.credentialRef(),
                        request.connectionTarget().host(), targetDeviceId, jobId);
                if (viaMc.isPresent()) {
                    viaCyberController = viaMc;
                    break;
                }
            }
        }
        if (!spark && cpGateway && model.filter(value -> value.matches("[VH][0-9]+")).isPresent()
                && !com.securityexpert.nexus.ui2.jobs.admission.BackupCapabilityIds.CP_SPARK_SFTP_BACKUP.equals(capabilityId)) {
            result = new BackupResult.SubmitRefused("Spark model unresolved");
        } else if (com.securityexpert.nexus.ui2.jobs.admission.BackupCapabilityIds.CP_SPARK_SFTP_BACKUP.equals(capabilityId)
                || (spark && com.securityexpert.nexus.ui2.jobs.admission.BackupCapabilityIds.CP_GAIA_BACKUP_LOCAL.equals(capabilityId))) {
            result = sparkBackup(request, targetDeviceId, jobId);
        } else if (com.securityexpert.nexus.ui2.jobs.admission.BackupCapabilityIds.RDW_CC_CONFIG_BACKUP.equals(capabilityId)) {
            result = cyberControllerBackupExecutor == null
                    ? new BackupResult.ConnectFailed("cyber controller backup executor not configured in this worker")
                    : cyberControllerBackupExecutor.collect(request, deviceSecrets.find(targetDeviceId,
                            com.securityexpert.nexus.ui2.persistence.device.DeviceSecretReferenceRepository.BACKUP_RECEIVER), targetDeviceId, jobId);
        } else if (viaCyberController.isPresent()) {
            result = viaCyberController.get();
        } else if (com.securityexpert.nexus.ui2.jobs.admission.BackupCapabilityIds.HTTPS_VENDOR_BACKUP.equals(capabilityId)
                || com.securityexpert.nexus.ui2.jobs.admission.BackupCapabilityIds.ASA_CONFIG_BACKUP.equals(capabilityId)
                || com.securityexpert.nexus.ui2.jobs.admission.BackupCapabilityIds.FGT_CONFIG_BACKUP.equals(capabilityId)) {
            result = httpsVendorExecutor == null
                    ? new BackupResult.ConnectFailed("https vendor executor not configured in this worker")
                    : httpsVendorExecutor.backup(vendor,
                            new com.securityexpert.nexus.ui2.worker.transport.https.HttpsDeviceClient.Target(
                                    request.connectionTarget().host(), request.connectionTarget().port()),
                            request.credentialRef().orElse(""),
                            deviceSecrets.find(targetDeviceId, com.securityexpert.nexus.ui2.persistence.device.DeviceSecretReferenceRepository.EXPORT_PASSPHRASE),
                            targetDeviceId, jobId);
        } else if (com.securityexpert.nexus.ui2.jobs.admission.BackupCapabilityIds.CP_MDS_EXPORT.equals(capabilityId)) {
            result = mdsExportExecutor == null
                    ? new BackupResult.ConnectFailed("mds export executor not configured in this worker")
                    // B.6 (MDS fork storm fix contract): the point of no return is marked right before mds_backup
                    // starts, so a lost lease ends OUTCOME_UNKNOWN instead of a second run on the same server.
                    : mdsExportExecutor.collect(request, targetDeviceId, jobId,
                            () -> attemptRepository.markBoundaryCrossed(attemptId, leaseEpoch));
        } else if ((com.securityexpert.nexus.ui2.jobs.admission.BackupCapabilityIds.PAN_DEVICE_STATE_BACKUP.equals(capabilityId)
                || "palo_alto".equals(vendor)) && panBackupExecutor != null) {
            // The device's credential reference; PaloAltoBackupExecutor resolves it and generates the key.
            String credentialRef = deviceRecord.map(com.securityexpert.nexus.ui2.persistence.device.DeviceRecord::credentialReferenceId).orElse("");
            signInCredentialRef = Optional.of(credentialRef);
            com.securityexpert.nexus.ui2.jobs.transport.ApiTarget target = new com.securityexpert.nexus.ui2.jobs.transport.ApiTarget(
                    targetDeviceId, panApiAddress(request.connectionTarget().host(), targetDeviceId));
            boolean panorama = deviceRecord.map(r -> "management_server".equals(r.role())).orElse(false);
            var panResult = panorama ? panBackupExecutor.executePanoramaBackup(target, credentialRef, targetDeviceId, jobId, "")
                    : panBackupExecutor.executeBackup(target, credentialRef, targetDeviceId, jobId, "");
            if (panResult.success() && panResult.metadata() != null && panResult.missing() != null) {
                result = new BackupResult.Partial(panResult.metadata(), panResult.artefactId(), panResult.missing());
                partialSignInRejected = panResult.sshSignInRejected();
            } else if (panResult.success() && panResult.metadata() != null) {
                result = new BackupResult.Completed(panResult.metadata(), panResult.artefactId(), Optional.empty(), Optional.empty());
            } else {
                result = new BackupResult.ConnectFailed(panResult.errorMessage() != null ? panResult.errorMessage() : "PAN-OS XML API export failed",
                        panResult.sshSignInRejected());
            }
        } else if ((com.securityexpert.nexus.ui2.jobs.admission.BackupCapabilityIds.CP_GAIA_SNAPSHOT.equals(capabilityId)
                || request.connectionTarget().endpointId().contains("snapshot") || jobId.contains("snap")) && snapshotExecutor != null) {
            result = snapshotExecutor.collectSnapshot(request, targetDeviceId, jobId);
            backupType = BackupArtefactManifestRecord.BACKUP_TYPE_SNAPSHOT;
        } else {
            result = backupExecutor.collect(request, targetDeviceId, jobId);
            if (result instanceof BackupResult.SubmitRefused refused
                    && BackupCapabilityExecutor.SPARK_DETECTED.equals(refused.reason())) {
                result = sparkBackup(request, targetDeviceId, jobId);
            }
        }

        String outcomeToken = result instanceof BackupResult.Completed ? "MATCHED" : "EXPECTATION_UNMET";
        boolean outcomeWritten =
                attemptRepository.writeOutcome(attemptId, leaseEpoch, outcomeToken, null, 0L, 0L, fingerprintOf(result));
        if (!outcomeWritten) {
            return new JobOutcome.ZombieStopped();
        }

        if (result instanceof BackupResult.OutcomeUnknown outcomeUnknown) {
            // BK-5: a poll that never reaches a terminal state ends OUTCOME_UNKNOWN, never FAILED, and deletes nothing.
            leaseRepository.transitionState(jobId, leaseEpoch, JobState.EXECUTING, JobState.OUTCOME_UNKNOWN, ACTOR,
                    ACTION_OUTCOME_UNKNOWN, outcomeUnknown.reason());
            return new JobOutcome.OutcomeUnknown(outcomeUnknown.reason());
        }

        if (result instanceof BackupResult.Completed completed) {
            JobOutcome completedOutcome = handleCompleted(jobId, leaseEpoch, targetDeviceId, completed, confirmFacts, backupType);
            if (completedOutcome instanceof JobOutcome.Completed) {
                credentialAlerts.succeeded(signInCredentialRef);
            }
            return completedOutcome;
        }

        if (result instanceof BackupResult.CleanupFailed cleanupFailed) {
            return handleCleanupFailed(jobId, leaseEpoch, targetDeviceId, cleanupFailed, confirmFacts, backupType);
        }

        if (result instanceof BackupResult.Partial partial) {
            String deviationState = deviationStateAgainstPrevious(targetDeviceId, partial.artefact().plaintextSha256());
            Optional<String> recorded = recordManifest(partial.artefact(), targetDeviceId, confirmFacts, deviationState,
                    Optional.empty(), backupType);
            if (recorded.isPresent() && contentListing != null) {
                contentListing.list(recorded.get(), partial.artefact().ref(), partial.artefact().wrappedDataKey());
            }
            String reason = "partial: stored without " + partial.missing();
            leaseRepository.transitionState(jobId, leaseEpoch, JobState.EXECUTING, JobState.FAILED, ACTOR, ACTION_FAILED, reason);
            if (partialSignInRejected) {
                credentialAlerts.authenticationFailed(signInCredentialRef, vendor, jobId, targetDeviceId);
            }
            return new JobOutcome.Failed(reason);
        }

        leaseRepository.transitionState(jobId, leaseEpoch, JobState.EXECUTING, JobState.FAILED, ACTOR, ACTION_FAILED, describeFailure(result));
        if (result instanceof BackupResult.ConnectFailed connectFailed && connectFailed.authentication()) {
            // V207: the first authentication failure of a credential alerts; two devices in one scheduled run hold the rest.
            credentialAlerts.authenticationFailed(signInCredentialRef, vendor, jobId, targetDeviceId);
        }
        return new JobOutcome.Failed(describeFailure(result));
    }

    /**
     * The XML API address of a Palo Alto backup: the request's host plus the port the device's endpoint names. The
     * request's own port is the SSH one (22 when nothing is configured), so it cannot be used. 443 is the default.
     */
    private String panApiAddress(String host, String deviceId) {
        String bracketed = host.contains(":") && !host.startsWith("[") ? "[" + host + "]" : host;
        int port = deviceRepository.findEndpointByDeviceId(deviceId)
                .map(endpoint -> EndpointAddress.port(endpoint.addressRef(), 443)).orElse(443);
        return port == 443 ? bracketed : bracketed + ":" + port;
    }

    private BackupResult sparkBackup(BackupRequest request, String deviceId, String jobId) {
        return quantumSparkBackupExecutor == null
                ? new BackupResult.SubmitRefused("Spark backup executor is not configured")
                : quantumSparkBackupExecutor.collect(request, deviceSecrets.find(deviceId,
                        com.securityexpert.nexus.ui2.persistence.device.DeviceSecretReferenceRepository.BACKUP_RECEIVER),
                        deviceId, jobId);
    }

    private JobOutcome handleCompleted(String jobId, long leaseEpoch, String deviceId, BackupResult.Completed completed,
            Optional<DeviceConfirmFacts> confirmFacts, String backupType) {
        String deviationState = deviationStateAgainstPrevious(deviceId, completed.artefact().plaintextSha256());
        Optional<String> recorded = recordManifest(completed.artefact(), deviceId, confirmFacts, deviationState,
                completed.observedSoftwareVersion(), backupType);
        if (recorded.isEmpty()) {
            // AC-3 / C7 section 3.3: an unresolvable Check Point software version refuses the store with zero rows.
            // "Zero rows" must also mean zero bytes: the archive was already streamed onto the recovery
            // volume before the manifest was refused, and a file no manifest row names is unreachable by
            // every read path (retrieval, retention pruning), i.e. an orphan that only ever grows the volume.
            // Measured live (2026-09-22): one refused run left two ~150 MB orphans behind.
            discardStoredArtefact(completed.artefact());
            leaseRepository.transitionState(jobId, leaseEpoch, JobState.EXECUTING, JobState.FAILED, ACTOR,
                    ACTION_FAILED, "backup_artefact_version_unresolvable: an unresolvable Check Point "
                    + "software version refuses the store with zero rows (C7 section 3.3)");
            return new JobOutcome.Failed("backup_artefact_version_unresolvable: an unresolvable Check Point "
                    + "software version refuses the store with zero rows (C7 section 3.3)");
        }

        // V41: list the archive's entries after the manifest is on record. Best effort: a listing
        // failure is recorded as such and never turns a verified, stored backup into a failed job.
        if (contentListing != null) {
            contentListing.list(recorded.get(), completed.artefact().ref(), completed.artefact().wrappedDataKey());
        }

        eligibilityRepository.clear(deviceId, ACTOR, ACTION_INELIGIBILITY_CLEARED);

        leaseRepository.transitionState(jobId, leaseEpoch, JobState.EXECUTING, JobState.COMPLETED, ACTOR,
                ACTION_COMPLETED);
        return new JobOutcome.Completed();
    }

    private JobOutcome handleCleanupFailed(String jobId, long leaseEpoch, String deviceId,
            BackupResult.CleanupFailed cleanupFailed, Optional<DeviceConfirmFacts> confirmFacts, String backupType) {
        // The archive was fetched, verified and stored before the delete
        // failed -- the backup itself succeeded, so its manifest row is
        // still recorded (best-effort: an unresolvable software version
        // still refuses the store here exactly as it would on the happy
        // path, and the run still fails for cleanup_failed either way).
        String deviationState = deviationStateAgainstPrevious(deviceId, cleanupFailed.artefact().plaintextSha256());
        recordManifest(cleanupFailed.artefact(), deviceId, confirmFacts, deviationState, Optional.empty(), backupType);

        eligibilityRepository.markIneligible(deviceId, cleanupFailed.reason(), ACTOR, ACTION_INELIGIBILITY_MARKED);

        leaseRepository.transitionState(jobId, leaseEpoch, JobState.EXECUTING, JobState.FAILED, ACTOR, ACTION_FAILED, "cleanup_failed: " + cleanupFailed.reason());
        return new JobOutcome.Failed("cleanup_failed: " + cleanupFailed.reason());
    }

    /** 14I DV-1: compares against the previous {@code backup}-class artefact for this device, by plaintext digest only. */
    private String deviationStateAgainstPrevious(String deviceId, String newPlaintextSha256) {
        Optional<BackupArtefactManifestRepository.PlaintextDigestSummary> previous =
                manifestRepository.findLatestPlaintextDigest(deviceId, ArtefactClass.BACKUP);
        if (previous.isEmpty()) {
            return BackupArtefactManifestRecord.DEVIATION_FIRST;
        }
        return previous.get().plaintextSha256().equals(newPlaintextSha256) ? BackupArtefactManifestRecord.DEVIATION_UNCHANGED
                : BackupArtefactManifestRecord.DEVIATION_CHANGED;
    }

    /** @return the recorded manifest's opaque artefact id, empty when the store was refused (C7 section 3.3). */
    private Optional<String> recordManifest(ArtefactStore.ArtefactMetadata artefact, String deviceId,
            Optional<DeviceConfirmFacts> confirmFacts, String deviationState, Optional<String> resultSoftwareVersion,
            String backupType) {
        String vendor = deviceRepository.find(deviceId).map(com.securityexpert.nexus.ui2.persistence.device.DeviceRecord::vendorHint).orElse(VENDOR);
        Optional<String> virtualSystemRef = confirmFacts.flatMap(DeviceConfirmFacts::virtualSystemRef);
        // C7 section 3.3 refuses a manifest without a software version. Measured live (2026-09-22): two
        // discovery-imported Check Point gateways whose confirm read parsed no version had one on the
        // same coalesced view the inventory screen shows (discovery's own "software_version"), so
        // that view is the second source; the backup run's own observation (when the executor reads
        // one) is the third. Only when all three are empty is the store refused.
        Optional<String> softwareVersion = confirmFacts.flatMap(DeviceConfirmFacts::observedSoftwareVersion)
                .or(() -> deviceRepository.findSummary(deviceId).flatMap(
                        com.securityexpert.nexus.ui2.persistence.device.DeviceSummaryRecord::observedSoftwareVersion))
                .or(() -> resultSoftwareVersion);
        String hostnameSource = confirmFacts.flatMap(DeviceConfirmFacts::observedHostname).orElse(deviceId);
        String artefactId = UUID.randomUUID().toString();
        try {
            BackupArtefactManifestRecord manifest = new BackupArtefactManifestRecord(artefactId, deviceId,
                    virtualSystemRef, ArtefactClass.BACKUP, vendor, softwareVersion, hostnameFingerprint.of(hostnameSource),
                    artefact.plaintextSha256(), artefact.plaintextBytes(), artefact.ciphertextSha256(),
                    artefact.ciphertextBytes(), artefact.keyId(), artefact.wrappedDataKey(),
                    ArtefactValidation.reachedWithoutRestore(BACKUP_VALIDATION_LEVEL), BACKUP_RETENTION_TIER,
                    Optional.empty(), artefact.ref().value(), Optional.of(deviationState), backupType);
            manifestRepository.record(manifest, ACTOR, ACTION_MANIFEST_RECORDED);
            try {
                manifestRecordedHook.accept(artefact.ref().value(), artefactId);
            } catch (RuntimeException e) {
                com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime.rethrow(e);
                LOG.warning("[BACKUP] manifest hook failed: " + e.getClass().getSimpleName());
            }
            checkSizeAnomaly(artefactId);

            // Retention is not run here. The worker's hourly RetentionPruningService.prune reads the backup_policy row
            // (PO decision 2026-10-18; C7 contract Amendment A-2); a fixed in-line horizon here could ignore that row.
            return Optional.of(artefactId);
        } catch (IllegalStateException versionUnresolvable) {
            com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime.rethrow(versionUnresolvable);
            return Optional.empty();
        }
    }

    /**
     * V180: records a size anomaly against the device's normal backup size (PO decision 2026-10-30), and a
     * fleet-relative large backup (PO 2026-11-04). Best effort: the
     * backup is already verified and on record, so a failed check is logged and never fails the job.
     */
    private void checkSizeAnomaly(String artefactId) {
        if (sizeAnomalies == null) {
            return;
        }
        try {
            sizeAnomalies.inspect(artefactId, ACTOR).ifPresent(detected -> {
                LOG.warning("[BACKUP] size anomaly recorded (" + detected.verdict().direction().wire() + ", ratio "
                        + String.format(java.util.Locale.ROOT, "%.1f", detected.verdict().ratio())
                        + "); the last good backup is kept until a security_admin accepts the new size");
                JobTranscriptScope.add("job", "note", detected.verdict().summary());
            });
        } catch (RuntimeException e) {
            com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime.rethrow(e);
            LOG.warning("[BACKUP] size anomaly check failed: " + e.getClass().getSimpleName());
        }
        // PO 2026-11-04: a backup that is large against its vendor's fleet raises its own once-per-artefact alert, even
        // for a device that has always been large (own history cannot see it). Independent of the check above.
        try {
            sizeAnomalies.inspectFleet(artefactId, ACTOR).ifPresent(detected -> {
                LOG.warning("[BACKUP] large-for-fleet backup recorded (ratio "
                        + String.format(java.util.Locale.ROOT, "%.1f", detected.verdict().ratio()) + ")");
                JobTranscriptScope.add("job", "note", detected.verdict().summary());
            });
        } catch (RuntimeException e) {
            com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime.rethrow(e);
            LOG.warning("[BACKUP] fleet size check failed: " + e.getClass().getSimpleName());
        }
    }

    /** Best-effort: a store file that no manifest row will ever name is removed so a refused run leaves nothing behind. */
    private void discardStoredArtefact(ArtefactStore.ArtefactMetadata artefact) {
        java.nio.file.Path root = java.nio.file.Path.of(recoveryVolumePath).toAbsolutePath().normalize();
        java.nio.file.Path file = root.resolve(artefact.ref().value()).normalize();
        if (!file.startsWith(root)) {
            LOG.warning("[BACKUP] refusing to discard an artefact ref outside the store root");
            return;
        }
        try {
            boolean deleted = java.nio.file.Files.deleteIfExists(file);
            LOG.info("[BACKUP] discarded unmanifested artefact (" + artefact.ciphertextBytes() + " bytes): " + deleted);
        } catch (java.io.IOException e) {
            LOG.warning("[BACKUP] could not discard unmanifested artefact: " + e.getMessage());
        }
    }

    private static String describeFailure(BackupResult result) {
        return switch (result) {
            case BackupResult.CredentialUnresolvable r -> "credential_unresolvable: " + r.reason();
            case BackupResult.ConnectFailed r -> "connect_failed: " + r.reason();
            case BackupResult.InsufficientFreeSpace r -> "insufficient_free_space: " + r.reason();
            case BackupResult.SubmitOutputUnparseable r -> "submit_output_unparseable: " + r.reason();
            case BackupResult.SubmitRefused r -> "submit_refused: " + r.reason();
            // A quota refusal is its own named terminal reason (artefact_store_quota_exceeded: ...).
            case BackupResult.ArtefactStoreFailed r -> ArtefactStore.QuotaExceededException.reasonIn(r.reason())
                    .orElse("artefact_store_failed: " + r.reason());
            case BackupResult.DigestMismatch r ->
                    "digest_mismatch: device_digest=" + r.deviceDigest() + " received_digest=" + r.receivedDigest();
            case BackupResult.Completed ignored ->
                    throw new IllegalStateException("unreachable: Completed is handled by handleCompleted");
            case BackupResult.CleanupFailed ignored ->
                    throw new IllegalStateException("unreachable: CleanupFailed is handled by handleCleanupFailed");
            case BackupResult.Partial ignored ->
                    throw new IllegalStateException("unreachable: Partial is handled before this switch");
            case BackupResult.OutcomeUnknown ignored ->
                    throw new IllegalStateException("unreachable: OutcomeUnknown is handled before this switch");
        };
    }

    private static String fingerprintOf(Object value) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(String.valueOf(value).getBytes(java.nio.charset.StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder();
            for (byte b : hash) {
                sb.append(String.format("%02x", b));
            }
            return sb.toString();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
