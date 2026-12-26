package com.securityexpert.nexus.ui2.worker.backup;

import com.securityexpert.nexus.ui2.capability.CheckPointCommand;
import com.securityexpert.nexus.ui2.platform.OverwatchEnv;

import java.io.IOException;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Optional;
import java.util.function.Consumer;
import java.util.function.Supplier;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.securityexpert.nexus.ui2.jobs.transport.ConnectResult;
import com.securityexpert.nexus.ui2.jobs.transport.ConnectSpec;
import com.securityexpert.nexus.ui2.jobs.transport.DeviceTransport;
import com.securityexpert.nexus.ui2.jobs.transport.ExecResult;
import com.securityexpert.nexus.ui2.jobs.transport.ExecSpec;
import com.securityexpert.nexus.ui2.jobs.transport.FetchSpec;
import com.securityexpert.nexus.ui2.jobs.transport.FetchStreamResult;
import com.securityexpert.nexus.ui2.jobs.transport.TransportSession;
import com.securityexpert.nexus.ui2.persistence.artefact.ArtefactStore;

/**
 * The Check Point gateway backup's own device contact (14H BK-1..BK-8): the
 * submit-then-poll-then-fetch-then-verify-then-delete state machine section
 * 2 of the frozen record requires in place of the superseded blocking-exec
 * profile. Mirrors {@code worker.configuration.ConfigurationCapabilityExecutor}'s
 * connect/exec/disconnect shape, but this movement's flow has more terminal
 * states than a completed/failed split (a digest mismatch and a failed
 * cleanup are each their own outcome, never folded into a generic failure
 * string -- see {@link BackupResult}).
 *
 * <p>One SSH session is opened and held for the entire run (free-space read
 * through delete) -- {@code connect} once, {@code disconnect} once, exactly
 * as the gate doc's own "session reuse" column states for every literal.</p>
 */
public final class BackupCapabilityExecutor {

    static final String SPARK_DETECTED = "gaia_embedded_backup_route";

    private static final System.Logger LOG = System.getLogger(BackupCapabilityExecutor.class.getName());

    private static final Duration CONNECT_TIMEOUT = Duration.ofSeconds(30);
    private static final Duration DISKSPACE_TIMEOUT = Duration.ofSeconds(30);
    private static final Duration SUBMIT_TIMEOUT = Duration.ofSeconds(60);
    private static final Duration POLL_TIMEOUT = Duration.ofSeconds(30);
    private static final Duration DIGEST_TIMEOUT = Duration.ofSeconds(60);
    private static final Duration DELETE_TIMEOUT = Duration.ofSeconds(60);
    private static final Duration FETCH_TIMEOUT = Duration.ofSeconds(900);
    /** A generous safety bound on the SFTP fetch (entry 5's own timeout column) -- never a vendor-stated archive size limit. */
    // 2026-09-24: 5 GB -> 50 GB (UI2_BACKUP_MAX_ARCHIVE_BYTES): a Multi-Domain Server's Gaia backup carries every domain.
    private static final long MAX_ARCHIVE_BYTES = Long.parseLong(
            OverwatchEnv.getOrDefault("UI2_BACKUP_MAX_ARCHIVE_BYTES", String.valueOf(50L * 1024 * 1024 * 1024)));

    private static final Pattern ARCHIVE_NAME = Pattern.compile("([\\w][\\w.\\-]*\\.tgz)");
    private static final Pattern FIRST_INTEGER = Pattern.compile("(\\d+)");
    static final String DEFAULT_BACKUPS_DIR = "/var/log/CPbackup/backups";

    private enum BackupStatus {
        IN_PROGRESS, SUCCEEDED, FAILED, NOT_STARTED
    }

    private final DeviceTransport transport;
    private final ArtefactStore artefactStore;
    /** BK-6: a configurable local heuristic, never presented as a vendor requirement. */
    private final long freeSpaceThresholdBytes;
    private final Duration pollInterval;
    private final Duration runDeadline;
    private final Supplier<Instant> now;
    private final Consumer<Duration> pause;

    /** V45: the device-side archives this product created and has not yet deleted; null in compositions without one. */
    private final com.securityexpert.nexus.ui2.persistence.artefact.DeviceArchiveLedger archiveLedger;

    public BackupCapabilityExecutor(DeviceTransport transport, ArtefactStore artefactStore,
            long freeSpaceThresholdBytes, Duration pollInterval, Duration runDeadline) {
        this(transport, artefactStore, freeSpaceThresholdBytes, pollInterval, runDeadline, null);
    }

    public BackupCapabilityExecutor(DeviceTransport transport, ArtefactStore artefactStore,
            long freeSpaceThresholdBytes, Duration pollInterval, Duration runDeadline,
            com.securityexpert.nexus.ui2.persistence.artefact.DeviceArchiveLedger archiveLedger) {
        this(transport, artefactStore, freeSpaceThresholdBytes, pollInterval, runDeadline, archiveLedger,
                Instant::now, BackupCapabilityExecutor::sleep);
    }

    BackupCapabilityExecutor(DeviceTransport transport, ArtefactStore artefactStore,
            long freeSpaceThresholdBytes, Duration pollInterval, Duration runDeadline,
            com.securityexpert.nexus.ui2.persistence.artefact.DeviceArchiveLedger archiveLedger,
            Supplier<Instant> now, Consumer<Duration> pause) {
        this.archiveLedger = archiveLedger;
        this.transport = Objects.requireNonNull(transport, "transport");
        this.artefactStore = Objects.requireNonNull(artefactStore, "artefactStore");
        this.freeSpaceThresholdBytes = freeSpaceThresholdBytes;
        this.pollInterval = Objects.requireNonNull(pollInterval, "pollInterval");
        this.runDeadline = Objects.requireNonNull(runDeadline, "runDeadline");
        this.now = Objects.requireNonNull(now, "now");
        this.pause = Objects.requireNonNull(pause, "pause");
    }

    public BackupResult collect(BackupRequest request, String deviceId, String jobId) {
        return BackupTranscript.record("Gaia backup", () -> collectRecorded(request, deviceId, jobId));
    }

    private BackupResult collectRecorded(BackupRequest request, String deviceId, String jobId) {
        if (request.credentialRef().isEmpty() || request.credentialRef().get().isBlank()) {
            // BK-11: fails closed, before any device contact.
            return new BackupResult.CredentialUnresolvable(
                    "no distinct backup credential configured for check_point (BK-11: never falls back to the "
                            + "collection credential) -- refused before any device contact");
        }

        try {
            artefactStore.checkQuota("check_point");
        } catch (ArtefactStore.QuotaExceededException e) {
            return new BackupResult.ArtefactStoreFailed(e.getMessage());
        } catch (IOException e) {
            return new BackupResult.ArtefactStoreFailed("artefact store quota check failed: " + e.getMessage());
        }

        ConnectSpec spec = new ConnectSpec(request.credentialRef().get(), request.trustRuleRef(), Optional.empty());
        ConnectResult connectResult;
        try {
            connectResult = transport.connect(request.connectionTarget(), spec, CONNECT_TIMEOUT);
        } catch (IllegalStateException credentialUnresolvable) {
            com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime.rethrow(credentialUnresolvable);
            return new BackupResult.CredentialUnresolvable(String.valueOf(credentialUnresolvable.getMessage()));
        }
        if (!(connectResult instanceof ConnectResult.Authenticated authenticated)) {
            return new BackupResult.ConnectFailed(describeConnect(connectResult),
                    connectResult instanceof ConnectResult.AuthenticationFailed);
        }
        TransportSession session = authenticated.session();
        try {
            return runAgainstSession(session, deviceId, jobId);
        } finally {
            transport.disconnect(session);
        }
    }

    private BackupResult runAgainstSession(TransportSession session, String deviceId, String jobId) {
        // V45 (cp_backup_stale_device_archives_cleanup): before anything else, delete the archives an
        // earlier run of ours left on this device -- exactly the names the ledger holds open, and only
        // those `show backups` still lists. Best effort: a failure here is logged, never the run's fate.
        RunCommands commands = new RunCommands(session);
        cleanupStaleArchives(commands, deviceId);
        // C7 §3.3's third version source: the run's own read (2026-09-24: an MDS had no version from confirm or
        // inventory and its verified backup was refused at the store).
        Optional<String> observedVersion = BackupReadPlan.parseGaiaVersion(
                commands.exec(BackupReadPlan.CP_SHOW_VERSION_ALL, DISKSPACE_TIMEOUT).output());

        // Entry 1 (BK-6): free-space precondition. Gate row cp_backup_show_diskspace, BK-7: "if the
        // Clish form fails, the Expert fallback df -P /var/log becomes primary". Measured live on the
        // first real run (2026-09-22): the Clish form answered a one-line CLI error with exit 0, and
        // the first integer of that error code was read as "329 KB free" -- so a CLI error is now
        // "the Clish form failed", never a number, and df -P /var/log is read instead.
        BackupTranscript.note("free-space precheck started");
        ExecOutcome diskspace = commands.exec(BackupReadPlan.CP_SHOW_DISKSPACE, DISKSPACE_TIMEOUT);
        Optional<Long> freeBytes = parseFreeSpaceBytes(diskspace.output());
        if (freeBytes.isEmpty()) {
            BackupTranscript.note("Clish free-space answer unavailable; using approved Expert fallback");
            ExecOutcome df = commands.exec(BackupReadPlan.CP_DF_VAR_LOG, DISKSPACE_TIMEOUT);
            freeBytes = parseDfAvailableBytes(df.output());
            if (freeBytes.isEmpty()) {
                LOG.log(System.Logger.Level.WARNING,
                        "[BACKUP_FREE_SPACE_UNPARSED] clish_shape={0} df_shape={1}",
                        maskedShape(diskspace.output()), maskedShape(df.output()));
                if (isGaiaEmbeddedCliError(diskspace.output()) || isGaiaEmbeddedCliError(df.output())) {
                    // Measured 2026-09-25: a Quantum Spark (Gaia Embedded) answers Gaia commands with "Bad parameter
                    // starting at ..."; its backup is "backup settings to sftp ..." -- a different contract, not built yet.
                    return new BackupResult.SubmitRefused(SPARK_DETECTED);
                }
                return new BackupResult.InsufficientFreeSpace(
                        "neither show diskspace nor df -P /var/log could be parsed for a free-space value; refusing (fail-closed)");
            }
        }
        BackupTranscript.note("free-space precheck: available=" + freeBytes.get() + " required=" + freeSpaceThresholdBytes + " bytes");
        if (freeBytes.get() < freeSpaceThresholdBytes) {
            return new BackupResult.InsufficientFreeSpace("free space " + freeBytes.get() + " bytes is below the "
                    + "configured heuristic threshold " + freeSpaceThresholdBytes + " bytes (BK-6: a local "
                    + "heuristic, never presented as a vendor requirement)");
        }

        // Submit is retried only for exit 0 with zero output (PO fleet fix, 2026-09-30).
        ExecOutcome submit = commands.exec(BackupReadPlan.CP_ADD_BACKUP_LOCAL, SUBMIT_TIMEOUT);
        String submitShape = maskedShape(String.join("\n", submit.output().lines().limit(2).toList()));
        LOG.log(System.Logger.Level.INFO, "[BACKUP_SUBMIT] shape={0}", submitShape);
        if (!submit.succeeded()) {
            // BK-8: a vendor refusal (snapshot in progress, an open management client) is the failure reason.
            return new BackupResult.SubmitRefused("add backup local was refused: " + submitShape);
        }
        // Measured live (2026-09-22) and in the reference backup trail: a non-interactive
        // "add backup local" only announces that the package is being created -- the archive is
        // named by "show backup status" ("Backup file location: /var/log/CPbackup/backups/<name>")
        // once it succeeds. The submit's own output is still honoured when it does name one.
        boolean startAcknowledged = submit.output().lines().anyMatch(line -> line.startsWith("Creating backup package"));
        BackupTranscript.note("submit completed; start-acknowledged=" + startAcknowledged + "; polling backup status");
        Optional<String> archivePath = parseArchiveName(submit.output());

        // Entry 3 (BK-5): poll until terminal or the run's own deadline.
        // Option B: read the device's last deleted ledger entry (after any pre-run stale cleanup) so a stale
        // SUCCEEDED status still naming the previous run's deleted archive is treated as not-yet-current.
        Optional<String> lastDeletedArchive = readLastDeleted(deviceId);
        Poll poll = pollUntilTerminalOrDeadline(commands, now.get(), startAcknowledged, lastDeletedArchive);
        BackupStatus status = poll.status();
        BackupTranscript.note("backup polling finished: " + status);
        if (status == BackupStatus.NOT_STARTED) {
            return new BackupResult.SubmitRefused("the device did not start a backup; add backup local said: "
                    + submitShape);
        }
        if (archivePath.isEmpty() && status == BackupStatus.SUCCEEDED) {
            archivePath = parseBackupLocation(poll.lastOutput());
        }
        if (status == BackupStatus.SUCCEEDED && archivePath.isEmpty()) {
            return new BackupResult.SubmitOutputUnparseable(
                    "neither add backup local nor show backup status named the archive; refusing rather than guessing");
        }
        String name = archivePath.orElse("<unnamed>");
        if (archivePath.isPresent() && archiveLedger != null) {
            // On record before the fetch: whatever happens from here, the next run knows what to delete.
            try {
                archiveLedger.record(deviceId, archiveBaseName(archivePath.get()));
            } catch (RuntimeException e) {
            com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime.rethrow(e);
                LOG.log(System.Logger.Level.WARNING, "[BACKUP] archive ledger record failed: " + e.getMessage());
            }
        }
        if (status == BackupStatus.FAILED) {
            // The device's own words, digits masked, so a refusal ("backup already in progress", a full
            // disk) can be told apart from a run the device really failed -- the run's reason carries
            // the same shape, never the archive name's hostname.
            String shape = maskedShape(poll.lastOutput());
            LOG.log(System.Logger.Level.WARNING, "[BACKUP_STATUS_FAILED] status_shape=" + shape);
            return new BackupResult.SubmitRefused("show backup status reported a failed backup; status said: "
                    + shape.replaceAll("[A-Za-z0-9._-]+\\.tgz", "<archive>"));
        }
        if (status != BackupStatus.SUCCEEDED) {
            String lastStatus = poll.lastOutput() == null || poll.lastOutput().isBlank()
                    ? "<empty>" : maskedShape(poll.lastOutput());
            return new BackupResult.OutcomeUnknown("show backup status never reported a terminal state for " + name
                    + " before the run deadline (stage=poll_backup_status, start_acknowledged=" + startAcknowledged
                    + ", polls=" + poll.iterations() + ", transport=" + poll.transportState()
                    + ", last_status=" + lastStatus + "); the device-side archive is not deleted");
        }

        // Entry 5 (BK-3): SFTP fetch, streamed straight into the artefact store.
        // Option E: join Gaia's known backups directory when the archive name is bare (no '/').
        String remotePath = resolveArchivePath(name);
        ArtefactStore.ArtefactHandle handle;
        try {
            handle = artefactStore.open(deviceId, jobId, "check_point", false);
        } catch (ArtefactStore.QuotaExceededException e) {
            return new BackupResult.ArtefactStoreFailed(e.getMessage());
        } catch (IOException e) {
            return new BackupResult.ArtefactStoreFailed("artefact store open failed: " + e.getMessage());
        }
        FetchStreamResult fetchResult;
        try {
            fetchResult = transport.fetchStreaming(session, new FetchSpec(remotePath, MAX_ARCHIVE_BYTES), FETCH_TIMEOUT,
                    handle.sink());
        } catch (RuntimeException e) {
            com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime.rethrow(e);
            closeQuietly(handle);
            var quota = ArtefactStore.QuotaExceededException.reasonIn(e);
            if (quota.isPresent()) {
                return new BackupResult.ArtefactStoreFailed(quota.get());
            }
            // Measured live 2026-09-22: three runs ended "sftp fetch failed: " with nothing after the colon --
            // an exception with no message. The class name is the reason then, and the stack goes to the log.
            LOG.log(System.Logger.Level.WARNING, "[BACKUP] sftp fetch threw " + e.getClass().getName(), e);
            String message = e.getMessage() == null || e.getMessage().isBlank() ? e.getClass().getSimpleName()
                    : e.getClass().getSimpleName() + ": " + e.getMessage();
            return new BackupResult.ArtefactStoreFailed("sftp fetch failed: " + message);
        }
        if (!(fetchResult instanceof FetchStreamResult.Fetched)) {
            closeQuietly(handle);
            String reason = fetchResult instanceof FetchStreamResult.Failed failed ? failed.reason() : "unknown";
            if (reason != null && reason.startsWith(
                    ArtefactStore.QUOTA_EXCEEDED_REASON)) {
                return new BackupResult.ArtefactStoreFailed(reason);
            }
            return new BackupResult.ArtefactStoreFailed("sftp fetch failed: " + reason);
        }
        ArtefactStore.ArtefactMetadata metadata;
        try {
            metadata = handle.finish();
        } catch (ArtefactStore.QuotaExceededException e) {
            closeQuietly(handle);
            return new BackupResult.ArtefactStoreFailed(e.getMessage());
        } catch (IOException e) {
            closeQuietly(handle);
            return new BackupResult.ArtefactStoreFailed("artefact store finish failed: " + e.getMessage());
        }

        // Entry 6 (BK-3): the digest computed on the device is compared with
        // the digest of the bytes actually received -- nothing is deleted
        // until they match.
        BackupTranscript.note("archive received; verifying device digest before cleanup");
        ExecOutcome digest = commands.exec(BackupReadPlan.archiveDigestCommand(remotePath), digestTimeout(metadata.plaintextBytes()));
        Optional<String> deviceDigest = parseSha256sumOutput(digest.output());
        if (deviceDigest.isEmpty()) {
            LOG.log(System.Logger.Level.WARNING, "[BACKUP_DIGEST_UNPARSED] shape={0}", maskedShape(digest.output()));
        }
        if (deviceDigest.isEmpty() || !deviceDigest.get().equalsIgnoreCase(metadata.plaintextSha256())) {
            return new BackupResult.DigestMismatch(deviceDigest.orElse("UNPARSEABLE"), metadata.plaintextSha256());
        }

        // Entry 7 (BK-7): delete the exact archive name this run created --
        // may be retried once, never a pattern, never a listing.
        ExecOutcome delete = commands.exec(BackupReadPlan.deleteBackupCommand(archiveBaseName(name)), DELETE_TIMEOUT);
        if (!delete.succeeded()) {
            BackupTranscript.note("cleanup failed; retry 1 of 1");
            delete = commands.exec(BackupReadPlan.deleteBackupCommand(archiveBaseName(name)), DELETE_TIMEOUT);
        }
        if (!delete.succeeded()) {
            return new BackupResult.CleanupFailed(metadata, name,
                    "delete backup " + name + " failed after its one retry (BK-7): " + delete.output());
        }

        if (archiveLedger != null) {
            try {
                archiveLedger.markDeleted(deviceId, archiveBaseName(name));
            } catch (RuntimeException e) {
            com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime.rethrow(e);
                LOG.log(System.Logger.Level.WARNING, "[BACKUP] archive ledger mark-deleted failed: " + e.getMessage());
            }
        }

        return new BackupResult.Completed(metadata, name, observedVersion, Optional.empty());
    }

    private void cleanupStaleArchives(RunCommands commands, String deviceId) {
        if (archiveLedger == null) {
            return;
        }
        List<String> pending;
        try {
            pending = archiveLedger.pendingFor(deviceId);
        } catch (RuntimeException e) {
            com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime.rethrow(e);
            LOG.log(System.Logger.Level.WARNING, "[BACKUP] archive ledger read failed: " + e.getMessage());
            return;
        }
        if (pending.isEmpty()) {
            return;
        }
        ExecOutcome listing = commands.exec(BackupReadPlan.CP_SHOW_BACKUPS, POLL_TIMEOUT);
        String listed = listing.output() == null ? "" : listing.output();
        int deleted = 0;
        int gone = 0;
        for (String archive : pending) {
            if (!listed.contains(archive)) {
                gone++; // no longer on the device (an administrator removed it, or the disk was cleaned): close it
                archiveLedger.markDeleted(deviceId, archive);
                continue;
            }
            ExecOutcome delete = commands.exec(BackupReadPlan.deleteBackupCommand(archive), DELETE_TIMEOUT);
            if (delete.succeeded()) {
                archiveLedger.markDeleted(deviceId, archive);
                deleted++;
            } else {
                LOG.log(System.Logger.Level.WARNING, "[BACKUP_STALE_ARCHIVE] delete refused: " + maskedShape(delete.output()));
            }
        }
        LOG.log(System.Logger.Level.INFO, "[BACKUP_STALE_ARCHIVE] pending=" + pending.size() + " deleted=" + deleted + " gone=" + gone);
    }

    private Optional<String> readLastDeleted(String deviceId) {
        if (archiveLedger == null) {
            return Optional.empty();
        }
        try {
            return archiveLedger.lastDeletedFor(deviceId);
        } catch (RuntimeException e) {
            com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime.rethrow(e);
            LOG.log(System.Logger.Level.WARNING, "[BACKUP] archive ledger last-deleted read failed: " + e.getMessage());
            return Optional.empty();
        }
    }

    private record Poll(BackupStatus status, String lastOutput, int iterations, String transportState) {
    }

    private Poll pollUntilTerminalOrDeadline(RunCommands commands, Instant submittedAt, boolean startAcknowledged,
            Optional<String> lastDeletedArchive) {
        Instant deadline = submittedAt.plus(runDeadline);
        Instant noStartDeadline = submittedAt.plus(Duration.ofMinutes(3));
        boolean alwaysEmpty = true;
        int iterations = 0;
        while (true) {
            ExecOutcome statusOutcome = commands.exec(BackupReadPlan.CP_SHOW_BACKUP_STATUS, POLL_TIMEOUT);
            BackupStatus status = statusOutcome.completed()
                    ? classifyStatus(statusOutcome.output()) : BackupStatus.IN_PROGRESS;
            iterations++;
            if (status == BackupStatus.SUCCEEDED && isStaleArchiveStatus(statusOutcome.output(), lastDeletedArchive)) {
                status = BackupStatus.IN_PROGRESS;
                BackupTranscript.note("poll iteration=" + iterations
                        + " status=IN_PROGRESS (stale SUCCEEDED matching last deleted archive ignored)");
            } else {
                BackupTranscript.note("poll iteration=" + iterations + " status=" + status);
            }
            if (status == BackupStatus.SUCCEEDED || status == BackupStatus.FAILED) {
                return new Poll(status, statusOutcome.output(), iterations, statusOutcome.transportState());
            }
            alwaysEmpty &= statusOutcome.succeeded() && statusOutcome.output().isEmpty();
            if (!startAcknowledged && alwaysEmpty && !now.get().isBefore(noStartDeadline)) {
                return new Poll(BackupStatus.NOT_STARTED, "", iterations, statusOutcome.transportState());
            }
            if (!now.get().plus(pollInterval).isBefore(deadline)) {
                String lastOutput = statusOutcome.completed() ? statusOutcome.output() : "";
                return new Poll(BackupStatus.IN_PROGRESS, lastOutput, iterations, statusOutcome.transportState()); // never terminal before the deadline -> OUTCOME_UNKNOWN
            }
            pause.accept(pollInterval);
        }
    }

    private static boolean isStaleArchiveStatus(String statusOutput, Optional<String> lastDeletedArchive) {
        if (lastDeletedArchive.isEmpty()) {
            return false;
        }
        Optional<String> statusArchive = parseBackupLocation(statusOutput).or(() -> parseArchiveName(statusOutput));
        if (statusArchive.isEmpty()) {
            return false;
        }
        return archiveBaseName(statusArchive.get()).equals(archiveBaseName(lastDeletedArchive.get()));
    }

    /** Joins Gaia's known backups directory when the archive name is bare (no '/'). */
    static String resolveArchivePath(String archivePathOrName) {
        return archivePathOrName.contains("/")
                ? archivePathOrName
                : DEFAULT_BACKUPS_DIR + "/" + archivePathOrName;
    }

    private static final Pattern BACKUP_LOCATION = Pattern.compile("(?i)backup file location:\\s*(\\S+\\.tgz)");

    /** "show backup status" names the archive by full path once the backup succeeded. */
    static Optional<String> parseBackupLocation(String statusOutput) {
        if (statusOutput == null) {
            return Optional.empty();
        }
        Matcher matcher = BACKUP_LOCATION.matcher(statusOutput);
        return matcher.find() ? Optional.of(matcher.group(1)) : Optional.empty();
    }

    /** clish "delete backup" takes the file name, never a path. */
    static String archiveBaseName(String archivePathOrName) {
        int slash = archivePathOrName.lastIndexOf('/');
        return slash >= 0 ? archivePathOrName.substring(slash + 1) : archivePathOrName;
    }

    /** Login-environment detection belongs to one run, never to the shared executor. */
    private final class RunCommands {
        private final TransportSession session;
        private boolean loginShell;

        private RunCommands(TransportSession session) {
            this.session = session;
        }

        private ExecOutcome exec(String command, Duration timeout) {
            boolean eligible = command.startsWith("clish -c \"show ") || command.startsWith("clish -c 'show ")
                    || command.equals(BackupReadPlan.CP_ADD_BACKUP_LOCAL);
            boolean wrapped = eligible && loginShell;
            ExecOutcome result = BackupCapabilityExecutor.this.exec(session,
                    wrapped ? loginCommand(command) : command, timeout);
            if (eligible && !wrapped && result.succeeded() && result.output().isEmpty()) {
                BackupTranscript.note("empty Clish answer; retry with login shell");
                loginShell = true;
                LOG.log(System.Logger.Level.INFO, "[BACKUP] empty Clish result; using login shell for this run");
                return BackupCapabilityExecutor.this.exec(session, loginCommand(command), timeout);
            }
            return result;
        }
    }

    private static String loginCommand(String command) {
        return CheckPointCommand.withEnvironment(command);
    }

    private ExecOutcome exec(TransportSession session, String command, Duration timeout) {
        ExecResult result = transport.exec(session, new ExecSpec(command), timeout);
        return switch (result) {
            case ExecResult.Completed completed -> new ExecOutcome(completed.output(), completed.exitStatus() == 0,
                    true, completed.exitStatus() == 0 ? "completed" : "completed (exit " + completed.exitStatus() + ")");
            case ExecResult.TimedOut ignored -> new ExecOutcome("", false, false, "timed_out");
            case ExecResult.ChannelFailed failed -> new ExecOutcome(String.valueOf(failed.reason()), false, false,
                    "channel_failed");
        };
    }

    private record ExecOutcome(String output, boolean succeeded, boolean completed, String transportState) {
    }

    /** The same CLI-error vocabulary the interactive shell uses: any of these means the command
     * was not understood, so nothing in the output is a number to trust. */
    static boolean looksLikeCliError(String output) {
        return DfFreeSpace.looksLikeCliError(output);
    }

    /** {@code df -P /var/log}: POSIX format, one data line, "Available" is the 4th column in 1K blocks. */
    public static Optional<Long> parseDfAvailableBytes(String dfOutput) {
        return DfFreeSpace.parseDfAvailableBytes(dfOutput);
    }

    /** Structure-only projection for a diagnostic log: names and archives are removed, digits masked. */
    static String maskedShape(String output) {
        if (output == null) {
            return "<null>";
        }
        String s = output.replaceAll("(?i)\\S+\\.tgz", "<archive>")
                .replaceAll("\\b(?:[A-Za-z0-9-]+\\.)+[A-Za-z0-9-]+\\b", "<host>")
                .replaceAll("\\b[A-Za-z][A-Za-z0-9_-]*[-_][A-Za-z0-9_-]*\\d+[A-Za-z0-9_-]*\\b", "<host>")
                .replaceAll("\\d+", "#").replaceAll("\\s+", " ").trim();
        return s.length() > 160 ? s.substring(0, 160) + "..." : s;
    }

    static Optional<Long> parseFreeSpaceBytes(String diskspaceOutput) {
        if (diskspaceOutput == null || diskspaceOutput.isBlank() || looksLikeCliError(diskspaceOutput)) {
            return Optional.empty();
        }
        Matcher matcher = FIRST_INTEGER.matcher(diskspaceOutput);
        if (!matcher.find()) {
            return Optional.empty();
        }
        try {
            // Gaia's show diskspace reports free space in KB; a KB->byte
            // conversion is a representation detail, never a vendor
            // requirement re-derivation (BK-6).
            return Optional.of(Long.parseLong(matcher.group(1)) * 1024L);
        } catch (NumberFormatException notANumber) {
            return Optional.empty();
        }
    }

    static Optional<String> parseArchiveName(String submitOutput) {
        if (submitOutput == null) {
            return Optional.empty();
        }
        Matcher matcher = ARCHIVE_NAME.matcher(submitOutput);
        return matcher.find() ? Optional.of(matcher.group(1)) : Optional.empty();
    }

    static Optional<String> parseSha256sumOutput(String digestOutput) {
        if (digestOutput == null || digestOutput.isBlank()) {
            return Optional.empty();
        }
        // The digest line may follow a banner or a shell notice (2026-09-24: one gateway's answer was UNPARSEABLE with
        // the first token read): the first line whose first token is 64 hex characters is the digest.
        for (String line : digestOutput.split("\\R")) {
            String firstToken = line.strip().split("\\s+", 2)[0];
            if (firstToken.matches("[0-9a-fA-F]{64}")) {
                return Optional.of(firstToken);
            }
        }
        return Optional.empty();
    }

    /**
     * The device-side digest's time allowance: one second per 20 MB of archive, never below {@link #DIGEST_TIMEOUT}
     * nor above 600 s (gate cp_backup_archive_digest). Measured 2026-09-25: a multi-GB archive ran past a flat 60 s.
     */
    static Duration digestTimeout(long archiveBytes) {
        long seconds = Math.max(DIGEST_TIMEOUT.toSeconds(), archiveBytes / (20L * 1024 * 1024));
        return Duration.ofSeconds(Math.min(600, seconds));
    }

    /** A Gaia Embedded (Quantum Spark) clish error answer to a Gaia command. */
    static boolean isGaiaEmbeddedCliError(String output) {
        // Only the measured Gaia Embedded phrase: a full Gaia clish answers "CLINFR0329 Invalid command" and is not Spark.
        return output != null && output.contains("Bad parameter starting at");
    }

    private static BackupStatus classifyStatus(String statusOutput) {
        if (statusOutput == null) {
            return BackupStatus.IN_PROGRESS;
        }
        String lower = statusOutput.toLowerCase(Locale.ROOT);
        if (lower.contains("fail") || lower.contains("error")) {
            return BackupStatus.FAILED;
        }
        if (lower.contains("succeed") || lower.contains("success") || lower.contains("completed")
                || lower.contains("done")) {
            return BackupStatus.SUCCEEDED;
        }
        return BackupStatus.IN_PROGRESS;
    }

    private static void closeQuietly(ArtefactStore.ArtefactHandle handle) {
        if (handle == null) {
            return;
        }
        try {
            handle.close();
        } catch (IOException ignored) {
            // best-effort cleanup of a temp artefact file after a write failure
        }
    }

    private static void sleep(Duration duration) {
        try {
            Thread.sleep(duration.toMillis());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    private static String describeConnect(ConnectResult result) {
        return switch (result) {
            case ConnectResult.AuthenticationFailed failed -> "authentication_failed: " + failed.reason();
            case ConnectResult.HostKeyRejected rejected -> rejected.reason().startsWith("host_key_mismatch:")
                    ? rejected.reason()
                    : "host_key_rejected: " + rejected.reason();
            case ConnectResult.TimedOut timedOut -> timedOut.reason();
            case ConnectResult.ConnectionClosed closed -> closed.reason();
            case ConnectResult.Authenticated ignored -> "authenticated";
        };
    }
}
