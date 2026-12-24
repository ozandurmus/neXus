package com.securityexpert.nexus.ui2.service.device.backup;

import com.securityexpert.nexus.ui2.platform.OverwatchEnv;

import java.time.Clock;
import java.time.Instant;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

import com.securityexpert.nexus.ui2.jobs.admission.AdmissionResult;
import com.securityexpert.nexus.ui2.jobs.admission.BackupCapabilityIds;
import com.securityexpert.nexus.ui2.jobs.admission.JobAdmissionService;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRecord;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.jobrecords.BackupJobAuthorization;
import com.securityexpert.nexus.ui2.platform.ScheduledBackupWindowPolicy;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;

/**
 * {@code POST /devices/{id}/backup/collect} (WORKER.md "Service and
 * screen"): admits {@code cp_gateway_backup} through {@link
 * JobAdmissionService}, mirroring {@code
 * service.device.configuration.ConfigurationCollectService} -- with three
 * refusals configuration collection never needed: BK-12's reason-length
 * gate, BK-1's pilot-device allowlist (empty by default, so every backup is
 * refused until the Product Owner names a device -- WORKER.md: "empty means
 * every backup is refused"), and BK-11's distinct-credential precondition,
 * checked here too so a doomed job never reaches {@code REQUESTED} in the
 * first place.
 */
public final class BackupCollectService {

    public sealed interface Outcome {
        record Admitted(String jobId) implements Outcome {
        }

        record DeviceNotFound() implements Outcome {
        }

        record AdmissionRefused(String code, String reason) implements Outcome {
        }
    }

    private com.securityexpert.nexus.ui2.persistence.device.DevicePlatformFactsRepository platformFacts =
            com.securityexpert.nexus.ui2.persistence.device.DevicePlatformFactsRepository.NONE;

    public BackupCollectService withPlatformFacts(
            com.securityexpert.nexus.ui2.persistence.device.DevicePlatformFactsRepository repository) {
        platformFacts = Objects.requireNonNull(repository);
        return this;
    }

    private static final java.util.logging.Logger LOG = java.util.logging.Logger.getLogger(BackupCollectService.class.getName());
    /** The reason a scheduled backup is refused while its credential has an open failure alert (V207). */
    public static final String CREDENTIAL_HOLD = "credential_auth_failed_hold";

    private com.securityexpert.nexus.ui2.persistence.artefact.CredentialFailureAlertRepository credentialAlerts =
            com.securityexpert.nexus.ui2.persistence.artefact.CredentialFailureAlertRepository.NONE;
    private Optional<String> checkPointBackupCredentialRef = Optional.empty();

    /**
     * V207: the credential failure alerts that hold scheduled backups, and the one environment-wide Check Point backup
     * credential reference ({@code UI2_CP_BACKUP_CREDENTIAL_REF}) the hold and the canary resolve devices against.
     */
    public BackupCollectService withCredentialAlerts(
            com.securityexpert.nexus.ui2.persistence.artefact.CredentialFailureAlertRepository alerts,
            Optional<String> checkPointCredentialRef) {
        this.credentialAlerts = Objects.requireNonNull(alerts, "alerts");
        this.checkPointBackupCredentialRef = Objects.requireNonNull(checkPointCredentialRef, "checkPointCredentialRef")
                .filter(ref -> !ref.isBlank());
        return this;
    }

    /**
     * BK-12 / BW-4: which authority holds {@code role:backup_admin} for a person who was just admitted, as opaque ids.
     * Empty when it cannot be established; the worker then does not start the job.
     */
    @FunctionalInterface
    public interface RequesterAuthority {
        record Grant(String authority, String bindingId) {
        }

        Optional<Grant> grantFor(String actorFingerprint);
    }

    private static final java.util.Set<String> SCHEDULE_ACTORS = java.util.Set.of(ScheduledBackupWindowPolicy.ACTOR,
            ScheduledBackupWindowPolicy.MDS_ACTOR, ScheduledBackupWindowPolicy.CANARY_ACTOR);

    private RequesterAuthority requesterAuthority;

    /** With it, every admitted backup keeps its reason and authorization with the job, for the check at claim. */
    public BackupCollectService withRequesterAuthority(RequesterAuthority authority) {
        this.requesterAuthority = Objects.requireNonNull(authority, "authority");
        return this;
    }

    private static final int MIN_REASON_LENGTH = 8;

    private final DeviceRepository deviceRepository;
    private final JobAdmissionService jobAdmissionService;
    private final Set<String> pilotAllowlist;
    private final boolean backupCredentialConfigured;
    private final Clock clock;

    public BackupCollectService(DeviceRepository deviceRepository, JobAdmissionService jobAdmissionService,
            Set<String> pilotAllowlist, boolean backupCredentialConfigured) {
        this(deviceRepository, jobAdmissionService, pilotAllowlist, backupCredentialConfigured, Clock.systemUTC());
    }

    BackupCollectService(DeviceRepository deviceRepository, JobAdmissionService jobAdmissionService,
            Set<String> pilotAllowlist, boolean backupCredentialConfigured, Clock clock) {
        this.deviceRepository = Objects.requireNonNull(deviceRepository, "deviceRepository");
        this.jobAdmissionService = Objects.requireNonNull(jobAdmissionService, "jobAdmissionService");
        this.pilotAllowlist = Set.copyOf(Objects.requireNonNull(pilotAllowlist, "pilotAllowlist"));
        this.backupCredentialConfigured = backupCredentialConfigured;
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    /** V64: vendors whose backup runs over HTTPS (one capability, routed by vendor in the worker). */
    static final java.util.Set<String> HTTPS_VENDORS = java.util.Set.of("infoblox", "radware", "bluecoat", "pulse_secure");

    public Outcome requestCollect(String deviceId, String actorFingerprint, String reason, Optional<String> clientNonce) {
        return requestCollect(deviceId, actorFingerprint, reason, clientNonce, "backup");
    }

    public Outcome requestCollect(String deviceId, String actorFingerprint, String reason, Optional<String> clientNonce,
            String backupType) {
        return requestCollect(deviceId, actorFingerprint, reason, clientNonce, backupType,
                () -> authorizationOf(actorFingerprint, reason));
    }

    private Outcome requestCollect(String deviceId, String actorFingerprint, String reason, Optional<String> clientNonce,
            String backupType, java.util.function.Supplier<Optional<BackupJobAuthorization>> authorization) {
        if (reason == null || reason.strip().length() < MIN_REASON_LENGTH) {
            return new Outcome.AdmissionRefused("REASON_TOO_SHORT",
                    "a backup requires a reason of at least eight characters (BK-12)");
        }

        Optional<DeviceRecord> device = deviceRepository.find(deviceId);
        if (device.isEmpty()) {
            return new Outcome.DeviceNotFound();
        }
        String role = device.get().role();
        // A Check Point management server (MDS) takes the same Gaia backup a gateway does (PO, 2026-09-23: "normal
        // backup"); its MDS export (mds_backup) is a separate type. Other management servers stay unmeasured.
        boolean checkPointManagement = "management_server".equals(role) && "check_point".equals(device.get().vendorHint());
        // PO 2026-09-25: a Panorama takes the Palo Alto backup (device-state, else its running configuration XML).
        boolean panorama = "management_server".equals(role) && "palo_alto".equals(device.get().vendorHint());
        // V64: appliances backed up over HTTPS (Infoblox, Radware) carry role "appliance"
        boolean httpsVendor = HTTPS_VENDORS.contains(device.get().vendorHint());
        // V69: a Radware management server is a Cyber Controller; its own configuration backup is pushed to HOST-A's
        // SFTP receiver (the DefensePro devices it manages are backed up through it, V67).
        boolean cyberController = "radware".equals(device.get().vendorHint()) && "management_server".equals(role);
        // PO 2026-09-25: a Symantec Management Center backs up the ProxySGs it manages (show configuration through it).
        boolean managementCenter = "bluecoat".equals(device.get().vendorHint()) && "management_server".equals(role);
        if (!cyberController && !managementCenter && httpsVendor && "management_server".equals(role)) {
            return new Outcome.AdmissionRefused("MANAGEMENT_SERVER_UNGATED", "device " + deviceId + " is a management "
                    + "server of a vendor with no gated backup for it, so nothing was issued");
        }
        if (!"gateway".equals(role) && !"firewall".equals(role) && !checkPointManagement && !httpsVendor && !panorama) {
            if ("management_server".equals(role)) {
                return new Outcome.AdmissionRefused("MANAGEMENT_SERVER_UNGATED",
                        "device " + deviceId + " is a management server; its per-vendor read set has not been measured or gated yet, so nothing was issued (14I MS-2)");
            }
            return new Outcome.AdmissionRefused("ROLE_UNRECOGNISED",
                    "device " + deviceId + " carries role '" + role + "', which is not one the product knows how to collect from, so nothing was issued");
        }
        String vendorHint = device.get().vendorHint();
        boolean ciscoAsa = "cisco_asa".equals(vendorHint);
        boolean fortiGate = "fortinet".equals(vendorHint) && "gateway".equals(role);
        if (!"check_point".equals(vendorHint) && !"palo_alto".equals(vendorHint) && !httpsVendor && !ciscoAsa && !fortiGate) {
            return new Outcome.AdmissionRefused("VENDOR_UNSUPPORTED", "device " + deviceId + " vendor_hint="
                    + vendorHint + " has no registered backup capability (14H BK-9: Check Point gateway only)");
        }
        // Product Owner, 2026-09-22: targets are chosen on the Backups screen (devices.backup_target);
        // the env allowlist stays honoured for an operator who still sets it, never as the only door.
        if (!device.get().backupTarget() && !pilotAllowlist.contains(deviceId)) {
            return new Outcome.AdmissionRefused("DEVICE_NOT_A_BACKUP_TARGET",
                    "device " + deviceId + " is not a backup target (Backups > Backup targets) -- refused, never a "
                            + "silent skip");
        }
        if ("check_point".equals(vendorHint) && !backupCredentialConfigured) {
            return new Outcome.AdmissionRefused("BACKUP_CREDENTIAL_NOT_CONFIGURED",
                    "no distinct backup credential is configured for check_point (BK-11: never falls back to the "
                            + "collection credential)");
        }

        Optional<String> model = "check_point".equals(vendorHint) && !checkPointManagement
                ? deviceRepository.findSummary(deviceId).flatMap(
                        com.securityexpert.nexus.ui2.persistence.device.DeviceSummaryRecord::observedModel) : Optional.empty();
        boolean spark = "check_point".equals(vendorHint) && !checkPointManagement
                && (platformFacts.find(deviceId).flatMap(f -> f.platformFamily()).filter("gaia_embedded"::equals).isPresent()
                    || com.securityexpert.nexus.ui2.jobs.admission.CheckPointSparkModelHint.isKnownSparkModel(model));
        if (!spark && "check_point".equals(vendorHint) && !checkPointManagement
                && model.filter(value -> value.matches("[VH][0-9]+")).isPresent()) {
            return new Outcome.AdmissionRefused("SPARK_MODEL_UNRESOLVED", "Spark model unresolved");
        }
        String capabilityId;
        if (cyberController) {
            capabilityId = BackupCapabilityIds.RDW_CC_CONFIG_BACKUP;
        } else if (httpsVendor) {
            capabilityId = BackupCapabilityIds.HTTPS_VENDOR_BACKUP;
        } else if (ciscoAsa) {
            capabilityId = BackupCapabilityIds.ASA_CONFIG_BACKUP;
        } else if (fortiGate) {
            capabilityId = BackupCapabilityIds.FGT_CONFIG_BACKUP;
        } else if ("mds_export".equalsIgnoreCase(backupType)) {
            if (!checkPointManagement) {
                return new Outcome.AdmissionRefused("MDS_EXPORT_NOT_APPLICABLE",
                        "an MDS export applies only to a Check Point Multi-Domain Server; device " + deviceId + " is not one");
            }
            capabilityId = BackupCapabilityIds.CP_MDS_EXPORT;
        } else if ("palo_alto".equals(vendorHint)) {
            capabilityId = BackupCapabilityIds.PAN_DEVICE_STATE_BACKUP;
        } else if ("snapshot".equalsIgnoreCase(backupType)) {
            capabilityId = BackupCapabilityIds.CP_GAIA_SNAPSHOT;
        } else if (checkPointManagement && !gaiaBackupOnManagementEnabled()) {
            // PO 2026-10-16: the MDS crashed on both nights its scheduled Gaia backup ran (task count 3.8k -> 38k
            // after 02:00); a Multi-Domain Server is backed up by its MDS export, never by add backup local.
            return new Outcome.AdmissionRefused("GAIA_BACKUP_DISABLED_ON_MANAGEMENT",
                    "a Gaia backup is not taken on a Check Point management server; use its MDS export");
        } else if (spark) {
            capabilityId = BackupCapabilityIds.CP_SPARK_SFTP_BACKUP;
        } else {
            capabilityId = BackupCapabilityIds.CP_GAIA_BACKUP_LOCAL;
        }

        String nonce = clientNonce.filter(value -> !value.isBlank()).orElseGet(this::minuteBucket);
        String idempotencyKey = deviceId + ":" + capabilityId + ":" + nonce;

        AdmissionResult admission = submit(capabilityId, deviceId, idempotencyKey, actorFingerprint, authorization.get());
        return switch (admission) {
            case AdmissionResult.Admitted admitted -> new Outcome.Admitted(admitted.jobId());
            case AdmissionResult.Deduplicated deduplicated -> new Outcome.Admitted(deduplicated.jobId());
            case AdmissionResult.Refused refused -> new Outcome.AdmissionRefused(refused.code(), refused.reason());
        };
    }

    /** What is kept with the job: a scheduled run's own authorization, else the requesting person's. */
    private Optional<BackupJobAuthorization> authorizationOf(String actorFingerprint, String reason) {
        if (requesterAuthority == null || reason == null) {
            return Optional.empty();
        }
        String kept = reason.strip();
        if (SCHEDULE_ACTORS.contains(actorFingerprint)) {
            return Optional.of(BackupJobAuthorization.schedule(kept));
        }
        Optional<RequesterAuthority.Grant> grant;
        try {
            grant = requesterAuthority.grantFor(actorFingerprint);
        } catch (RuntimeException e) {
            LOG.warning("[BACKUP_AUTHORIZATION] requester authority could not be read: " + e.getClass().getSimpleName());
            grant = Optional.empty();
        }
        return Optional.of(BackupJobAuthorization.person(kept, grant.map(RequesterAuthority.Grant::authority).orElse(null),
                grant.map(RequesterAuthority.Grant::bindingId).orElse(null)));
    }

    private AdmissionResult submit(String capabilityId, String deviceId, String idempotencyKey, String actorFingerprint,
            Optional<BackupJobAuthorization> authorization) {
        return authorization.isPresent()
                ? jobAdmissionService.submitBackup(capabilityId, deviceId, idempotencyKey, actorFingerprint,
                        ActionRegistry.DEVICE_BACKUP_COLLECT, authorization.get())
                : jobAdmissionService.submit(capabilityId, deviceId, idempotencyKey, actorFingerprint,
                        ActionRegistry.DEVICE_BACKUP_COLLECT);
    }

    /** Off unless UI2_CP_MANAGEMENT_GAIA_BACKUP=enabled (PO 2026-10-16: "şimdilik kapalı"). */
    static boolean gaiaBackupOnManagementEnabled() {
        return "enabled".equals(OverwatchEnv.get("UI2_CP_MANAGEMENT_GAIA_BACKUP"));
    }

    /** Counts only, so a bulk request does not return a fleet's opaque device identifiers. */
    public record BulkOutcome(int targets, int admitted, int refused, int held) {
        public BulkOutcome(int targets, int admitted, int refused) {
            this(targets, admitted, refused, 0);
        }
    }

    /** The backup credential reference a device's backup uses: Check Point's environment value, Palo Alto's own, else none. */
    private Optional<String> backupCredentialRefOf(String deviceId, String vendorHint) {
        if ("check_point".equals(vendorHint)) {
            return checkPointBackupCredentialRef;
        }
        if ("palo_alto".equals(vendorHint)) {
            return deviceRepository.find(deviceId).map(DeviceRecord::credentialReferenceId).filter(ref -> !ref.isBlank());
        }
        return Optional.empty();
    }

    /** True while the device's backup credential has an open failure alert; a lookup failure never holds a backup. */
    private boolean heldByCredentialAlert(String deviceId, String vendorHint) {
        try {
            Optional<String> ref = backupCredentialRefOf(deviceId, vendorHint);
            return ref.isPresent() && credentialAlerts.hasOpenAlert(ref.get());
        } catch (RuntimeException e) {
            LOG.warning("[CREDENTIAL_HOLD] alert lookup failed, not holding: " + e.getClass().getSimpleName());
            return false;
        }
    }

    /**
     * The nightly credential canary (V207): one {@code credential_canary} job for the Check Point backup credential, on
     * the first enrolled, enabled Check Point backup-target gateway by device id. Check Point only in this release.
     * Deduplicated per device and day, so a repeated call admits nothing new.
     *
     * @return the number of canary jobs admitted or already present for {@code day}
     */
    public int requestCredentialCanaries(String actorFingerprint, java.time.LocalDate day) {
        if (checkPointBackupCredentialRef.isEmpty()) {
            return 0;
        }
        Optional<String> canary = deviceRepository.listAll().stream()
                .filter(d -> "check_point".equals(d.vendorHint()) && "gateway".equals(d.role()) && d.backupTarget()
                        && d.enrollmentState() == com.securityexpert.nexus.ui2.platform.DeviceEnrollmentState.ENROLLED)
                .map(d -> d.deviceId())
                .sorted()
                .filter(id -> deviceRepository.find(id).map(r -> !r.disabled()).orElse(false))
                .findFirst();
        if (canary.isEmpty()) {
            return 0;
        }
        try {
            AdmissionResult admission = submit(BackupCapabilityIds.CREDENTIAL_CANARY, canary.get(),
                    canary.get() + ":" + BackupCapabilityIds.CREDENTIAL_CANARY + ":" + day, actorFingerprint,
                    authorizationOf(actorFingerprint, "Nightly credential canary"));
            return admission instanceof AdmissionResult.Refused ? 0 : 1;
        } catch (com.securityexpert.nexus.ui2.platform.JobWindowPolicy.OutsideWindow e) {
            return 0;
        }
    }

    private java.util.function.Supplier<java.util.Map<String, Instant>> lastSuccessfulBackups = java.util.Map::of;

    /** Where the scheduled run learns each device's last successful backup; without it the device list order stands. */
    public BackupCollectService withBackupHistory(java.util.function.Supplier<java.util.Map<String, Instant>> history) {
        this.lastSuccessfulBackups = java.util.Objects.requireNonNull(history, "history");
        return this;
    }

    /**
     * Never backed up first, then the oldest last success. The claim takes backups in submission order (one priority
     * class, then {@code submitted_at}), so what does not fit into the window is the most recently backed up.
     */
    private java.util.List<com.securityexpert.nexus.ui2.persistence.device.DeviceSummaryRecord> oldestBackupFirst(
            java.util.List<com.securityexpert.nexus.ui2.persistence.device.DeviceSummaryRecord> devices) {
        var last = lastSuccessfulBackups.get();
        return devices.stream()
                .sorted(java.util.Comparator.comparing((com.securityexpert.nexus.ui2.persistence.device.DeviceSummaryRecord d) -> last.getOrDefault(d.deviceId(), Instant.MIN)))
                .toList();
    }

    /** "Run Fleet Backup": one backup per enrolled, non-disabled backup target -- nothing else is touched. */
    public BulkOutcome requestCollectAll(String actorFingerprint, String reason) {
        int targets = 0;
        int admitted = 0;
        int held = 0;
        boolean scheduled = ScheduledBackupWindowPolicy.ACTOR.equals(actorFingerprint);
        Optional<String> nonce = scheduled
                ? Optional.of("scheduled:" + clock.instant().atZone(
                        com.securityexpert.nexus.ui2.platform.JobWindowPolicy.ZONE_ID).toLocalDate())
                : Optional.empty();
        var devices = deviceRepository.listAll();
        if (scheduled) devices = oldestBackupFirst(devices);
        // One read of the requester's authority for the whole run, at the first device that reaches admission.
        var once = new java.util.concurrent.atomic.AtomicReference<Optional<BackupJobAuthorization>>();
        java.util.function.Supplier<Optional<BackupJobAuthorization>> authorization = () -> {
            if (once.get() == null) once.set(authorizationOf(actorFingerprint, reason));
            return once.get();
        };
        for (var device : devices) {
            if (!device.backupTarget()
                    || device.enrollmentState() != com.securityexpert.nexus.ui2.platform.DeviceEnrollmentState.ENROLLED) {
                continue;
            }
            targets++;
            // V207: a scheduled run never sends a credential that has an open authentication-failure alert to its devices;
            // a manual fleet backup is never held.
            if (scheduled && heldByCredentialAlert(device.deviceId(), device.vendorHint())) {
                held++;
                continue;
            }
            if (requestCollect(device.deviceId(), actorFingerprint, reason, nonce, "backup", authorization) instanceof Outcome.Admitted) {
                admitted++;
            }
        }
        return new BulkOutcome(targets, admitted, targets - admitted, held);
    }

    /**
     * One scheduled MDS export for one management server (PO 2026-11-18). The caller has already checked that the device
     * is due (no non-terminal job, no export yet tonight); the idempotency key is per device and local day, so a repeat
     * of this call the same night admits nothing new. Only inside the backup window; a credential held by an open
     * failure alert is not sent.
     */
    public boolean requestScheduledMdsExport(String deviceId) {
        Instant now = clock.instant();
        if (!ScheduledBackupWindowPolicy.isOpen(now)) return false;
        var device = deviceRepository.find(deviceId);
        if (device.isPresent() && heldByCredentialAlert(deviceId, device.get().vendorHint())) return false;
        Optional<String> nonce = Optional.of("scheduled:" + now.atZone(
                com.securityexpert.nexus.ui2.platform.JobWindowPolicy.ZONE_ID).toLocalDate());
        try {
            return requestCollect(deviceId, ScheduledBackupWindowPolicy.MDS_ACTOR,
                    "Scheduled MDS export", nonce, "mds_export") instanceof Outcome.Admitted;
        } catch (com.securityexpert.nexus.ui2.platform.JobWindowPolicy.OutsideWindow e) {
            return false;
        }
    }

    private String minuteBucket() {
        Instant now = Instant.now(clock);
        return String.valueOf(now.getEpochSecond() / 60);
    }
}
