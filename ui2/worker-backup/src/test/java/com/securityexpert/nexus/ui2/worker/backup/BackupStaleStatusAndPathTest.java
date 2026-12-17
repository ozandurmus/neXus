package com.securityexpert.nexus.ui2.worker.backup;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.securityexpert.nexus.ui2.jobs.JobState;
import com.securityexpert.nexus.ui2.jobs.executor.JobOutcome;
import com.securityexpert.nexus.ui2.jobs.transport.ConnectionTarget;
import com.securityexpert.nexus.ui2.persistence.artefact.DeviceArchiveLedger;
import com.securityexpert.nexus.ui2.persistence.artefact.FileArtefactStore;
import com.securityexpert.nexus.ui2.platform.ArtefactStoreCipher;
import com.securityexpert.nexus.ui2.platform.HostnameFingerprint;

/**
 * Reproduces and locks down ROOT_CAUSE_CP_GATEWAY_BACKUP_SFTP_NOFILE options B and E:
 * - Option B: a SUCCEEDED status whose archive basename equals the device's last deleted ledger entry
 *   is treated as stale (not yet current) and polling continues within the existing poll budget.
 * - Option E: when the parsed archive name is bare (no '/'), the known Gaia backups directory is joined
 *   before SFTP fetch and digest.
 * - Poll budget exhaustion keeps today's OUTCOME_UNKNOWN terminal reason and deletes nothing.
 */
class BackupStaleStatusAndPathTest {

    private static final String DEVICE_ID = "device-fw-tango-04";
    private static final String JOB_ID = "job-backup-stale-1";
    private static final long LEASE_EPOCH = 3L;
    private static final String OLD_ARCHIVE = "backup_fw-tango-04_20261216.tgz";
    private static final String NEW_ARCHIVE = "backup_fw-tango-04_20261217.tgz";
    private static final String OLD_FULL_PATH = "/var/log/CPbackup/backups/" + OLD_ARCHIVE;
    private static final String NEW_FULL_PATH = "/var/log/CPbackup/backups/" + NEW_ARCHIVE;

    private static final class InMemoryLedger implements DeviceArchiveLedger {
        final LinkedHashMap<String, Boolean> deletedByName = new LinkedHashMap<>();
        final Map<String, String> lastDeletedByDevice = new HashMap<>();

        @Override
        public void record(String deviceId, String archiveName) {
            deletedByName.putIfAbsent(archiveName, false);
        }

        @Override
        public void markDeleted(String deviceId, String archiveName) {
            deletedByName.put(archiveName, true);
            lastDeletedByDevice.put(deviceId, archiveName);
        }

        @Override
        public List<String> pendingFor(String deviceId) {
            return deletedByName.entrySet().stream()
                    .filter(e -> !e.getValue())
                    .map(Map.Entry::getKey)
                    .toList();
        }

        @Override
        public Optional<String> lastDeletedFor(String deviceId) {
            return Optional.ofNullable(lastDeletedByDevice.get(deviceId));
        }
    }

    private static BackupRequest request() {
        return new BackupRequest(new ConnectionTarget("endpoint-1", "192.0.2.10", 22),
                Optional.of("credential-1"), "test-trust");
    }

    private static FileArtefactStore newStore(Path dir) {
        return new FileArtefactStore(dir, ArtefactStoreCipher.fromBase64Key(
                Base64.getEncoder().encodeToString(new byte[32])));
    }

    private static HostnameFingerprint testFingerprint() {
        byte[] key = new byte[32];
        java.util.Arrays.fill(key, (byte) 7);
        return HostnameFingerprint.fromBase64Key(Base64.getEncoder().encodeToString(key));
    }

    private static String sha256Hex(String content) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(content.getBytes(StandardCharsets.UTF_8));
        return HexFormat.of().formatHex(digest);
    }

    private static BackupCapabilityExecutor executor(ScriptedBackupTransport transport, Path dir,
            DeviceArchiveLedger ledger, AtomicReference<Instant> clock, Duration pollInterval, Duration runDeadline) {
        return new BackupCapabilityExecutor(transport, newStore(dir), 1L, pollInterval, runDeadline,
                ledger, clock::get, duration -> clock.updateAndGet(time -> time.plus(duration)));
    }

    @Test
    void staleSucceededStatusNamingLastDeletedArchiveKeepsPollingAndFetchesNewOne(@TempDir Path dir) throws Exception {
        var ledger = new InMemoryLedger();
        ledger.record(DEVICE_ID, OLD_ARCHIVE);
        ledger.markDeleted(DEVICE_ID, OLD_ARCHIVE);

        var transport = new ScriptedBackupTransport();
        transport.execOutputs.put(BackupReadPlan.CP_SHOW_DISKSPACE, "1000000\n");
        transport.execOutputs.put(BackupReadPlan.CP_ADD_BACKUP_LOCAL,
                "Creating backup package. Use the command 'show backup status' to monitor creation progress.\n");
        transport.statusSequence.add("Local backup succeeded.\nBackup file location: " + OLD_FULL_PATH
                + "\nBackup process finished in 00:04 seconds\nBackup Date: 16-Dec-2026 03:01:05\n");
        transport.statusSequence.add("Performing backup\nCreating Compressed Backup File [45%]\n");
        transport.statusSequence.add("Local backup succeeded.\nBackup file location: " + NEW_FULL_PATH
                + "\nBackup process finished in 00:05 seconds\nBackup Date: 17-Dec-2026 03:01:05\n");
        transport.fetchedContent = "new-archive-bytes";
        transport.execOutputs.put(BackupReadPlan.archiveDigestCommand(NEW_FULL_PATH),
                sha256Hex(transport.fetchedContent) + "  " + NEW_FULL_PATH + "\n");
        transport.execOutputs.put(BackupReadPlan.deleteBackupCommand(NEW_ARCHIVE), "");

        var clock = new AtomicReference<>(Instant.parse("2026-12-17T03:00:00Z"));
        BackupResult result = executor(transport, dir, ledger, clock, Duration.ofMinutes(1), Duration.ofMinutes(30))
                .collect(request(), DEVICE_ID, JOB_ID);

        assertInstanceOf(BackupResult.Completed.class, result);
        assertEquals(3, transport.statusCallCount, "poll 1 stale SUCCEEDED ignored, poll 2 in progress, poll 3 new SUCCEEDED");
        assertEquals(1, transport.commandsIssued.stream().filter(BackupReadPlan.CP_ADD_BACKUP_LOCAL::equals).count(),
                "submit is never retried");
        assertEquals(List.of(NEW_FULL_PATH), transport.fetchedPaths,
                "only the new archive is fetched; the previously deleted archive is never requested");
        assertTrue(transport.commandsIssued.contains(BackupReadPlan.archiveDigestCommand(NEW_FULL_PATH)));
        assertTrue(transport.commandsIssued.contains(BackupReadPlan.deleteBackupCommand(NEW_ARCHIVE)));
        assertFalse(transport.commandsIssued.contains(BackupReadPlan.deleteBackupCommand(OLD_ARCHIVE)));
        assertEquals(Optional.of(NEW_ARCHIVE), ledger.lastDeletedFor(DEVICE_ID));
    }

    @Test
    void staleSucceededStatusAfterPreRunCleanupIsAlsoIgnored(@TempDir Path dir) throws Exception {
        var ledger = new InMemoryLedger();
        // Left open by a previous run; pre-run cleanup deletes it and marks it deleted before submit/poll.
        ledger.record(DEVICE_ID, OLD_ARCHIVE);

        var transport = new ScriptedBackupTransport();
        transport.execOutputs.put(BackupReadPlan.CP_SHOW_BACKUPS, "Backup files:\n" + OLD_ARCHIVE + "  2026-12-16\n");
        transport.execOutputs.put(BackupReadPlan.deleteBackupCommand(OLD_ARCHIVE), "");
        transport.execOutputs.put(BackupReadPlan.CP_SHOW_DISKSPACE, "1000000\n");
        transport.execOutputs.put(BackupReadPlan.CP_ADD_BACKUP_LOCAL, "Creating backup package.\n");
        transport.statusSequence.add("Local backup succeeded.\nBackup file location: " + OLD_FULL_PATH + "\n");
        transport.statusSequence.add("Local backup succeeded.\nBackup file location: " + NEW_FULL_PATH + "\n");
        transport.fetchedContent = "fresh-archive-after-cleanup";
        transport.execOutputs.put(BackupReadPlan.archiveDigestCommand(NEW_FULL_PATH),
                sha256Hex(transport.fetchedContent) + "  " + NEW_FULL_PATH + "\n");
        transport.execOutputs.put(BackupReadPlan.deleteBackupCommand(NEW_ARCHIVE), "");

        var clock = new AtomicReference<>(Instant.parse("2026-12-17T03:00:00Z"));
        BackupResult result = executor(transport, dir, ledger, clock, Duration.ofMinutes(1), Duration.ofMinutes(30))
                .collect(request(), DEVICE_ID, JOB_ID);

        assertInstanceOf(BackupResult.Completed.class, result);
        assertEquals(2, transport.statusCallCount);
        assertEquals(List.of(NEW_FULL_PATH), transport.fetchedPaths);
        assertEquals(Optional.of(NEW_ARCHIVE), ledger.lastDeletedFor(DEVICE_ID));
    }

    @Test
    void bareArchiveNameInStatusResolvesToBackupsDirectoryBeforeFetch(@TempDir Path dir) throws Exception {
        var transport = new ScriptedBackupTransport();
        transport.execOutputs.put(BackupReadPlan.CP_SHOW_DISKSPACE, "1000000\n");
        transport.execOutputs.put(BackupReadPlan.CP_ADD_BACKUP_LOCAL, "Creating backup package.\n");
        transport.statusSequence.add("Local backup succeeded.\nBackup file location: " + NEW_ARCHIVE + "\n");
        transport.fetchedContent = "bare-name-archive-bytes";
        transport.execOutputs.put(BackupReadPlan.archiveDigestCommand(NEW_FULL_PATH),
                sha256Hex(transport.fetchedContent) + "  " + NEW_FULL_PATH + "\n");
        transport.execOutputs.put(BackupReadPlan.deleteBackupCommand(NEW_ARCHIVE), "");

        var clock = new AtomicReference<>(Instant.parse("2026-12-17T03:00:00Z"));
        BackupResult result = executor(transport, dir, new InMemoryLedger(), clock,
                Duration.ofMinutes(1), Duration.ofMinutes(30))
                .collect(request(), DEVICE_ID, JOB_ID);

        assertInstanceOf(BackupResult.Completed.class, result);
        assertEquals(List.of(NEW_FULL_PATH), transport.fetchedPaths,
                "a bare filename must be joined with /var/log/CPbackup/backups before SFTP fetch");
        assertTrue(transport.commandsIssued.contains(BackupReadPlan.archiveDigestCommand(NEW_FULL_PATH)),
                "sha256sum uses the same resolved absolute path");
        assertTrue(transport.commandsIssued.contains(BackupReadPlan.deleteBackupCommand(NEW_ARCHIVE)),
                "delete backup still takes the bare filename");
    }

    @Test
    void absoluteArchivePathInStatusIsPreservedVerbatim(@TempDir Path dir) throws Exception {
        assertEquals(NEW_FULL_PATH, BackupCapabilityExecutor.resolveArchivePath(NEW_ARCHIVE));
        assertEquals(NEW_FULL_PATH, BackupCapabilityExecutor.resolveArchivePath(NEW_FULL_PATH));
        assertEquals("/custom/backups/" + NEW_ARCHIVE,
                BackupCapabilityExecutor.resolveArchivePath("/custom/backups/" + NEW_ARCHIVE));

        var transport = new ScriptedBackupTransport();
        transport.execOutputs.put(BackupReadPlan.CP_SHOW_DISKSPACE, "1000000\n");
        transport.execOutputs.put(BackupReadPlan.CP_ADD_BACKUP_LOCAL, "Creating backup package.\n");
        transport.statusSequence.add("Local backup succeeded.\nBackup file location: " + NEW_FULL_PATH + "\n");
        transport.fetchedContent = "abs-path-archive-bytes";
        transport.execOutputs.put(BackupReadPlan.archiveDigestCommand(NEW_FULL_PATH),
                sha256Hex(transport.fetchedContent) + "  " + NEW_FULL_PATH + "\n");
        transport.execOutputs.put(BackupReadPlan.deleteBackupCommand(NEW_ARCHIVE), "");

        var clock = new AtomicReference<>(Instant.parse("2026-12-17T03:00:00Z"));
        BackupResult result = executor(transport, dir, new InMemoryLedger(), clock,
                Duration.ofMinutes(1), Duration.ofMinutes(30))
                .collect(request(), DEVICE_ID, JOB_ID);

        assertInstanceOf(BackupResult.Completed.class, result);
        assertEquals(List.of(NEW_FULL_PATH), transport.fetchedPaths);
    }

    @Test
    void staleStatusExhaustingPollBudgetKeepsTodaysOutcomeUnknownTerminalReason(@TempDir Path dir) {
        var ledger = new InMemoryLedger();
        ledger.record(DEVICE_ID, OLD_ARCHIVE);
        ledger.markDeleted(DEVICE_ID, OLD_ARCHIVE);

        var transport = new ScriptedBackupTransport();
        transport.execOutputs.put(BackupReadPlan.CP_SHOW_DISKSPACE, "1000000\n");
        transport.execOutputs.put(BackupReadPlan.CP_ADD_BACKUP_LOCAL,
                "Creating backup package. Use the command 'show backup status' to monitor creation progress.\n");
        transport.statusSequence.add("Local backup succeeded.\nBackup file location: " + OLD_FULL_PATH
                + "\nBackup process finished in 00:04 seconds\n");

        var clock = new AtomicReference<>(Instant.parse("2026-12-17T03:00:00Z"));
        var capabilityExecutor = executor(transport, dir, ledger, clock, Duration.ofMinutes(1), Duration.ofMinutes(5));
        var leaseRepo = new BackupJobExecutorFakes.FakeLeaseRepository(JOB_ID, LEASE_EPOCH, JobState.CLAIMED);
        var attemptRepo = new BackupJobExecutorFakes.FakeStepAttemptRepository();
        var enrollmentPort = new BackupJobExecutorFakes.FakeDeviceEnrollmentReadPort();
        var deviceRepo = new BackupJobExecutorFakes.FakeDeviceRepository();
        deviceRepo.confirmFacts = Optional.of(BackupJobExecutorFakes.confirmFactsWithSoftwareVersion("R81.20"));
        var manifestRepo = new BackupJobExecutorFakes.FakeBackupArtefactManifestRepository();
        var eligibilityRepo = new BackupJobExecutorFakes.FakeBackupEndpointEligibilityRepository();
        var jobExecutor = new BackupJobExecutor(leaseRepo, attemptRepo, enrollmentPort, deviceRepo,
                capabilityExecutor, manifestRepo, eligibilityRepo, testFingerprint(), dir.toString());

        JobOutcome outcome = jobExecutor.execute(JOB_ID, LEASE_EPOCH, DEVICE_ID, request());

        var unknown = assertInstanceOf(JobOutcome.OutcomeUnknown.class, outcome);
        assertEquals(JobState.OUTCOME_UNKNOWN, leaseRepo.currentState);
        assertEquals(unknown.reason(), leaseRepo.lastTerminalReason);
        assertTrue(unknown.reason().startsWith(
                "show backup status never reported a terminal state for <unnamed> before the run deadline "
                        + "(stage=poll_backup_status, start_acknowledged=true, polls=5, transport=completed, "),
                unknown.reason());
        assertTrue(unknown.reason().endsWith("); the device-side archive is not deleted"), unknown.reason());
        assertFalse(unknown.reason().contains(OLD_ARCHIVE), "raw archive name must never leak into terminal reason");
        assertEquals(5, transport.statusCallCount, "respects existing poll budget without extra polls");
        assertEquals(1, transport.commandsIssued.stream().filter(BackupReadPlan.CP_ADD_BACKUP_LOCAL::equals).count());
        assertTrue(transport.fetchedPaths.isEmpty(), "stale status must never trigger an SFTP fetch");
        assertFalse(transport.commandsIssued.stream().anyMatch(c -> c.contains("delete backup")),
                "nothing is deleted on budget exhaustion");
        assertTrue(ledger.pendingFor(DEVICE_ID).isEmpty(), "stale deleted archive is not re-opened in the ledger");
    }
}
