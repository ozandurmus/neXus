package com.securityexpert.nexus.ui2.worker.backup;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.OutputStream;
import java.time.Duration;
import java.time.Instant;
import java.util.Optional;
import java.util.Set;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.jobs.JobState;
import com.securityexpert.nexus.ui2.jobs.device.DeviceEnrollmentReadPort;
import com.securityexpert.nexus.ui2.jobs.executor.JobOutcome;
import com.securityexpert.nexus.ui2.jobs.transport.ApiTarget;
import com.securityexpert.nexus.ui2.jobs.transport.ConnectResult;
import com.securityexpert.nexus.ui2.jobs.transport.ConnectSpec;
import com.securityexpert.nexus.ui2.jobs.transport.ConnectionTarget;
import com.securityexpert.nexus.ui2.jobs.transport.DeviceTransport;
import com.securityexpert.nexus.ui2.jobs.transport.ExecResult;
import com.securityexpert.nexus.ui2.jobs.transport.ExecSpec;
import com.securityexpert.nexus.ui2.jobs.transport.FetchResult;
import com.securityexpert.nexus.ui2.jobs.transport.FetchSpec;
import com.securityexpert.nexus.ui2.jobs.transport.FetchStreamResult;
import com.securityexpert.nexus.ui2.jobs.transport.TransportSession;
import com.securityexpert.nexus.ui2.jobs.transport.XmlApiResult;
import com.securityexpert.nexus.ui2.jobs.transport.XmlApiSpec;
import com.securityexpert.nexus.ui2.persistence.artefact.ArtefactRef;
import com.securityexpert.nexus.ui2.persistence.artefact.ArtefactStore;
import com.securityexpert.nexus.ui2.persistence.artefact.BackupPolicyRepository;
import com.securityexpert.nexus.ui2.persistence.artefact.CredentialFailureAlertRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRecord;
import com.securityexpert.nexus.ui2.persistence.jobrecords.BackupJobAuthorization;
import com.securityexpert.nexus.ui2.persistence.jobrecords.BackupJobAuthorizationRepository;
import com.securityexpert.nexus.ui2.platform.DeviceEnrollmentState;

/** BK-12 / BW-4: the claim re-checks what admitted the job, and a refused claim never opens a device session. */
class BackupJobExecutorClaimAuthorizationTest {

    private static final String JOB_ID = "job-claim-1";
    private static final long EPOCH = 4L;
    private static final String DEVICE_ID = "FW-TANGO-04";

    /** Records every session attempt; a connect answers "authentication failed", so an allowed job ends FAILED. */
    private static final class CountingTransport implements DeviceTransport {
        int connects;

        @Override
        public ConnectResult connect(ConnectionTarget target, ConnectSpec spec, Duration timeout) {
            connects++;
            return new ConnectResult.AuthenticationFailed("synthetic");
        }

        @Override
        public ExecResult exec(TransportSession session, ExecSpec spec, Duration timeout) {
            throw new UnsupportedOperationException("no session is ever opened");
        }

        @Override
        public FetchResult fetch(TransportSession session, FetchSpec spec, Duration timeout) {
            throw new UnsupportedOperationException("no session is ever opened");
        }

        @Override
        public FetchStreamResult fetchStreaming(TransportSession session, FetchSpec spec, Duration timeout, OutputStream sink) {
            throw new UnsupportedOperationException("no session is ever opened");
        }

        @Override
        public XmlApiResult xmlApiCall(ApiTarget target, XmlApiSpec spec, Duration timeout) {
            connects++;
            throw new UnsupportedOperationException("no session is ever opened");
        }

        @Override
        public void disconnect(TransportSession session) {
            throw new UnsupportedOperationException("no session is ever opened");
        }
    }

    private static final class UnusedStore implements ArtefactStore {
        @Override
        public ArtefactHandle open(String deviceId, String jobId, String vendor, boolean gzip) {
            throw new UnsupportedOperationException("nothing is ever stored");
        }

        @Override
        public java.io.InputStream retrieve(ArtefactRef ref, byte[] wrappedDataKey, boolean gzip) {
            throw new UnsupportedOperationException("not used");
        }
    }

    private static final class Records implements BackupJobAuthorizationRepository {
        Optional<Recorded> recorded = Optional.of(new Recorded(BackupJobAuthorization.PERSON, "actor-1", "ui2_local", "bind-1"));
        String standing = HELD;
        boolean unreadable;

        @Override
        public Optional<Recorded> find(String jobId) {
            if (unreadable) {
                throw new IllegalStateException("synthetic read failure");
            }
            return recorded;
        }

        @Override
        public String requesterStanding(String actorFingerprint, String authority, String bindingId) {
            assertEquals("actor-1", actorFingerprint);
            return standing;
        }
    }

    private static final class Policy implements BackupPolicyRepository {
        boolean enabled = true;

        @Override
        public Optional<BackupPolicy> find() {
            return Optional.of(new BackupPolicy("p", enabled, "0 0 2 * * *", 30, 3, 30, Optional.empty(), Instant.EPOCH));
        }

        @Override
        public boolean update(boolean scheduleEnabled, String dailyBackupCron, int backupRetentionDays,
                int snapshotRetentionDepth, Integer configurationRetentionDays, String actorFingerprint, String actionId) {
            throw new UnsupportedOperationException();
        }

        @Override
        public boolean claimScheduledRun(Instant dueSince, Instant runAt, String actorFingerprint, String actionId) {
            throw new UnsupportedOperationException();
        }
    }

    private final CountingTransport transport = new CountingTransport();
    private final Records records = new Records();
    private final Policy policy = new Policy();
    private final BackupJobExecutorFakes.FakeLeaseRepository lease =
            new BackupJobExecutorFakes.FakeLeaseRepository(JOB_ID, EPOCH, JobState.CLAIMED);
    private final BackupJobExecutorFakes.FakeStepAttemptRepository attempts = new BackupJobExecutorFakes.FakeStepAttemptRepository();
    private final BackupJobExecutorFakes.FakeDeviceEnrollmentReadPort enrollment =
            new BackupJobExecutorFakes.FakeDeviceEnrollmentReadPort();
    private final BackupJobExecutorFakes.FakeDeviceRepository devices = new BackupJobExecutorFakes.FakeDeviceRepository();
    private Set<String> pilot = Set.of();

    private void target(boolean backupTarget) {
        devices.deviceRecord = Optional.of(new DeviceRecord(DEVICE_ID, "gateway", "check_point", "manual", Instant.EPOCH,
                false, DeviceEnrollmentState.ENROLLED, false, "cred-collect", backupTarget));
    }

    private BackupClaimAuthorization authorization() {
        return new BackupClaimAuthorization(devices, pilot, records, policy);
    }

    private static BackupRequest request() {
        return new BackupRequest(new ConnectionTarget("ep-1", "192.0.2.10", 22), Optional.of("cred-backup"), "trust-1");
    }

    private JobOutcome run(DeviceEnrollmentReadPort port) {
        BackupCapabilityExecutor capability = new BackupCapabilityExecutor(transport, new UnusedStore(), 1L,
                Duration.ofMillis(5), Duration.ofSeconds(5));
        return new BackupJobExecutor(lease, attempts, port, devices, capability,
                new BackupJobExecutorFakes.FakeBackupArtefactManifestRepository(),
                new BackupJobExecutorFakes.FakeBackupEndpointEligibilityRepository(), fingerprint(),
                System.getProperty("java.io.tmpdir"))
                .withClaimAuthorization(authorization())
                .execute(JOB_ID, EPOCH, DEVICE_ID, request());
    }

    private void assertRefused(JobOutcome outcome, String reason) {
        assertEquals(new JobOutcome.Rejected(reason), outcome);
        assertEquals(JobState.REJECTED, lease.currentState);
        assertEquals(reason, lease.lastTerminalReason);
        assertEquals(java.util.List.of("CLAIMED->REJECTED"), lease.transitions, "one transition, so one audit row");
        assertEquals(0, transport.connects, "no device session was opened");
        assertTrue(attempts.attempts.isEmpty(), "no contact attempt was recorded");
    }

    private void assertStarted(JobOutcome outcome) {
        assertNotEquals(JobOutcome.Rejected.class, outcome.getClass());
        assertTrue(lease.transitions.contains("CLAIMED->EXECUTING"));
        assertEquals(1, transport.connects, "the backup reached the device as before");
    }

    @Test
    void aRequesterWhoStillHoldsTheRoleOnATargetDeviceRuns() {
        target(true);
        assertStarted(run(enrollment));
    }

    @Test
    void aDeviceRemovedFromTheBackupTargetsIsNotContacted() {
        target(false);
        assertRefused(run(enrollment), "BACKUP_TARGET_REMOVED");
    }

    @Test
    void thePilotListKeepsADeviceAllowedWithoutTheTargetFlag() {
        target(false);
        pilot = Set.of(DEVICE_ID);
        assertStarted(run(enrollment));
    }

    @Test
    void aRevokedRoleIsNotContacted() {
        target(true);
        records.standing = BackupJobAuthorizationRepository.ROLE_NOT_HELD;
        assertRefused(run(enrollment), "BACKUP_REQUESTER_NOT_ALLOWED");
    }

    @Test
    void aDisabledRequesterIsNotContacted() {
        target(true);
        records.standing = BackupJobAuthorizationRepository.IDENTITY_DISABLED;
        assertRefused(run(enrollment), "BACKUP_REQUESTER_NOT_ALLOWED");
    }

    @Test
    void aDisabledDeviceIsNotContacted() {
        target(true);
        enrollment.disabled = true;
        assertRefused(run(enrollment), "DEVICE_NOT_ELIGIBLE_AT_CLAIM_TIME");
    }

    @Test
    void anUnreadableAuthorizationIsNeverReadAsAllowed() {
        target(true);
        records.unreadable = true;
        assertRefused(run(enrollment), "BACKUP_AUTHORIZATION_UNREADABLE");
    }

    @Test
    void anUnreadableEnrollmentIsNeverReadAsAllowed() {
        target(true);
        assertRefused(run(deviceId -> {
            throw new IllegalStateException("synthetic read failure");
        }), "BACKUP_AUTHORIZATION_UNREADABLE");
    }

    @Test
    void aRequestWhoseAuthorityWasNeverEstablishedIsNotStarted() {
        target(true);
        records.standing = BackupJobAuthorizationRepository.NOT_RECORDED;
        assertRefused(run(enrollment), "BACKUP_AUTHORIZATION_UNREADABLE");
    }

    @Test
    void aScheduledBackupRunsOnTheSchedulesOwnAuthorization() {
        target(true);
        records.recorded = Optional.of(new BackupJobAuthorizationRepository.Recorded(BackupJobAuthorization.SCHEDULE,
                "system:backup-scheduler", null, null));
        records.standing = BackupJobAuthorizationRepository.ROLE_NOT_HELD; // never asked for a schedule
        assertStarted(run(enrollment));
    }

    @Test
    void aScheduledBackupDoesNotStartOnceTheScheduleIsOff() {
        target(true);
        records.recorded = Optional.of(new BackupJobAuthorizationRepository.Recorded(BackupJobAuthorization.SCHEDULE,
                "system:backup-scheduler", null, null));
        policy.enabled = false;
        assertRefused(run(enrollment), "BACKUP_SCHEDULE_DISABLED");
    }

    @Test
    void anOldJobWithoutTheFactsIsJudgedByTargetAndEnrollmentAndMarkedUnknownInTheAudit() {
        target(true);
        records.recorded = Optional.empty();
        records.standing = BackupJobAuthorizationRepository.ROLE_NOT_HELD;
        var actions = new java.util.ArrayList<String>();
        var recording = new BackupJobExecutorFakes.FakeLeaseRepository(JOB_ID, EPOCH, JobState.CLAIMED);
        var capability = new BackupCapabilityExecutor(transport, new UnusedStore(), 1L, Duration.ofMillis(5),
                Duration.ofSeconds(5));
        var executor = new BackupJobExecutor(new ActionRecordingLease(recording, actions), attempts, enrollment, devices,
                capability, new BackupJobExecutorFakes.FakeBackupArtefactManifestRepository(),
                new BackupJobExecutorFakes.FakeBackupEndpointEligibilityRepository(), fingerprint(),
                System.getProperty("java.io.tmpdir")).withClaimAuthorization(authorization());
        executor.execute(JOB_ID, EPOCH, DEVICE_ID, request());
        assertEquals(1, transport.connects);
        assertEquals("job_backup_claim_to_executing_authorization_unknown", actions.get(0));
    }

    @Test
    void anOldJobWithoutTheFactsStillLosesToTheTargetList() {
        target(false);
        records.recorded = Optional.empty();
        assertRefused(run(enrollment), "BACKUP_TARGET_REMOVED");
    }

    @Test
    void theCredentialCanaryIsCheckedTheSameWayBeforeItSignsIn() {
        target(false);
        var canary = new CredentialCanaryJobExecutor(lease, attempts, enrollment, transport,
                new CredentialFailureReporter(CredentialFailureAlertRepository.NONE)).withClaimAuthorization(authorization());
        assertInstanceOf(JobOutcome.Rejected.class, canary.execute(JOB_ID, EPOCH, DEVICE_ID, request()));
        assertEquals("BACKUP_TARGET_REMOVED", lease.lastTerminalReason);
        assertEquals(0, transport.connects);
    }

    private static com.securityexpert.nexus.ui2.platform.HostnameFingerprint fingerprint() {
        byte[] key = new byte[32];
        java.util.Arrays.fill(key, (byte) 7);
        return com.securityexpert.nexus.ui2.platform.HostnameFingerprint.fromBase64Key(
                java.util.Base64.getEncoder().encodeToString(key));
    }

    /** The shared fake records states only; this adds the audit action of each transition. */
    private record ActionRecordingLease(BackupJobExecutorFakes.FakeLeaseRepository delegate, java.util.List<String> actions)
            implements com.securityexpert.nexus.ui2.jobs.lease.JobLeaseRepository {
        @Override
        public Optional<com.securityexpert.nexus.ui2.jobs.lease.ClaimedJob> claimNext(String workerId,
                java.util.List<String> eligibleCapabilityIds, Duration leaseDuration) {
            throw new UnsupportedOperationException();
        }

        @Override
        public boolean heartbeat(String jobId, long leaseEpoch, Duration leaseDuration) {
            return true;
        }

        @Override
        public boolean transitionState(String jobId, long leaseEpoch, JobState expectedFrom, JobState to,
                String actorFingerprint, String actionId) {
            actions.add(actionId);
            return delegate.transitionState(jobId, leaseEpoch, expectedFrom, to, actorFingerprint, actionId);
        }

        @Override
        public boolean transitionState(String jobId, long leaseEpoch, JobState expectedFrom, JobState to,
                String actorFingerprint, String actionId, String terminalReason) {
            actions.add(actionId);
            return delegate.transitionState(jobId, leaseEpoch, expectedFrom, to, actorFingerprint, actionId, terminalReason);
        }

        @Override
        public java.util.List<com.securityexpert.nexus.ui2.jobs.lease.ClaimedJob> findExpiredWithNoAttempt() {
            return java.util.List.of();
        }

        @Override
        public java.util.List<com.securityexpert.nexus.ui2.jobs.lease.ClaimedJob> findExpiredAllBoundaryNo() {
            return java.util.List.of();
        }

        @Override
        public java.util.List<com.securityexpert.nexus.ui2.jobs.lease.ClaimedJob> findExpiredUnconfirmedYes() {
            return java.util.List.of();
        }
    }
}
