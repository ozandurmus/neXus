package com.securityexpert.nexus.ui2.worker.backup;

import java.util.Objects;
import java.util.Optional;
import java.util.Set;

import com.securityexpert.nexus.ui2.jobs.device.DeviceEnrollmentReadPort;
import com.securityexpert.nexus.ui2.persistence.artefact.BackupPolicyRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.jobrecords.BackupJobAuthorization;
import com.securityexpert.nexus.ui2.persistence.jobrecords.BackupJobAuthorizationRepository;
import com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime;

/**
 * BK-12 / BW-4: what a backup job was admitted on is checked again when a worker claims it, before any device session.
 * In order: the device is still enrolled and enabled; it is still a backup target (or in the pilot list); and the
 * authorization still holds -- the backup schedule being on for a scheduled run, the requester still holding
 * {@code role:backup_admin} for a person's request. A job admitted before those facts were kept is judged by the first
 * two only. Anything that cannot be read refuses the job; it is never read as allowed.
 */
public final class BackupClaimAuthorization {

    public static final String DEVICE_NOT_ELIGIBLE = "DEVICE_NOT_ELIGIBLE_AT_CLAIM_TIME";
    public static final String TARGET_REMOVED = "BACKUP_TARGET_REMOVED";
    public static final String REQUESTER_NOT_ALLOWED = "BACKUP_REQUESTER_NOT_ALLOWED";
    public static final String SCHEDULE_DISABLED = "BACKUP_SCHEDULE_DISABLED";
    public static final String UNREADABLE = "BACKUP_AUTHORIZATION_UNREADABLE";

    /** The audit action of a claim that refused on the authorization (the device check keeps the executor's own). */
    static final String ACTION_REFUSED = "job_backup_claim_time_authorization_check";
    /** Appended to the claim-to-executing audit action of a job whose authorization was never stored. */
    static final String UNKNOWN_SUFFIX = "_authorization_unknown";

    /** {@code refusal} empty means the job may start. */
    public record Verdict(Optional<String> refusal, boolean authorizationUnknown) {

        static Verdict allowed(boolean authorizationUnknown) {
            return new Verdict(Optional.empty(), authorizationUnknown);
        }

        static Verdict refused(String reason) {
            return new Verdict(Optional.of(reason), false);
        }
    }

    private static final java.util.logging.Logger LOG = java.util.logging.Logger.getLogger(BackupClaimAuthorization.class.getName());

    private final DeviceRepository devices;
    private final Set<String> pilotAllowlist;
    private final BackupJobAuthorizationRepository authorizations;
    private final BackupPolicyRepository policies;

    public BackupClaimAuthorization(DeviceRepository devices, Set<String> pilotAllowlist,
            BackupJobAuthorizationRepository authorizations, BackupPolicyRepository policies) {
        this.devices = Objects.requireNonNull(devices, "devices");
        this.pilotAllowlist = Set.copyOf(Objects.requireNonNull(pilotAllowlist, "pilotAllowlist"));
        this.authorizations = Objects.requireNonNull(authorizations, "authorizations");
        this.policies = Objects.requireNonNull(policies, "policies");
    }

    /**
     * The claim-time check of one job. {@code authorization} may be null (compositions without it, such as unit tests of
     * one executor), which leaves the enrollment check alone.
     */
    static Verdict check(DeviceEnrollmentReadPort enrollments, BackupClaimAuthorization authorization, String jobId,
            String deviceId) {
        try {
            var enrollment = enrollments.findEnrollment(deviceId);
            if (enrollment.isEmpty() || !enrollment.get().permitsReadCollection()) {
                return Verdict.refused(DEVICE_NOT_ELIGIBLE);
            }
            return authorization == null ? Verdict.allowed(false) : authorization.judge(jobId, deviceId);
        } catch (RuntimeException e) {
            EndpointRuntime.rethrow(e);
            LOG.warning("[BACKUP_CLAIM] the claim-time check could not be read: " + e.getClass().getSimpleName());
            return Verdict.refused(UNREADABLE);
        }
    }

    private Verdict judge(String jobId, String deviceId) {
        boolean target = pilotAllowlist.contains(deviceId)
                || devices.find(deviceId).map(device -> device.backupTarget()).orElse(false);
        if (!target) {
            return Verdict.refused(TARGET_REMOVED);
        }
        var recorded = authorizations.find(jobId);
        if (recorded.isEmpty()) {
            return Verdict.allowed(true);
        }
        var facts = recorded.get();
        if (BackupJobAuthorization.SCHEDULE.equals(facts.origin())) {
            var policy = policies.find();
            if (policy.isEmpty()) {
                return Verdict.refused(UNREADABLE);
            }
            return policy.get().scheduleEnabled() ? Verdict.allowed(false) : Verdict.refused(SCHEDULE_DISABLED);
        }
        if (!BackupJobAuthorization.PERSON.equals(facts.origin())) {
            return Verdict.refused(UNREADABLE);
        }
        String standing = authorizations.requesterStanding(facts.actorFingerprint(), facts.authority(), facts.bindingId());
        return switch (standing == null ? "" : standing) {
            case BackupJobAuthorizationRepository.HELD -> Verdict.allowed(false);
            case BackupJobAuthorizationRepository.ROLE_NOT_HELD, BackupJobAuthorizationRepository.IDENTITY_DISABLED,
                    BackupJobAuthorizationRepository.IDENTITY_UNKNOWN -> Verdict.refused(REQUESTER_NOT_ALLOWED);
            default -> Verdict.refused(UNREADABLE);
        };
    }
}
