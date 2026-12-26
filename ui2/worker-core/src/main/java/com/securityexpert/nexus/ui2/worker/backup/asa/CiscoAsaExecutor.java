package com.securityexpert.nexus.ui2.worker.backup.asa;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;

import com.securityexpert.nexus.ui2.jobs.transport.ConnectResult;
import com.securityexpert.nexus.ui2.jobs.transport.ConnectSpec;
import com.securityexpert.nexus.ui2.jobs.transport.ConnectionTarget;
import com.securityexpert.nexus.ui2.jobs.transport.DeviceTransport;
import com.securityexpert.nexus.ui2.jobs.transport.ExecResult;
import com.securityexpert.nexus.ui2.jobs.transport.ExecSpec;
import com.securityexpert.nexus.ui2.jobs.transport.TransportSession;
import com.securityexpert.nexus.ui2.persistence.artefact.ArtefactStore;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryContext;
import com.securityexpert.nexus.ui2.worker.backup.BackupResult;
import com.securityexpert.nexus.ui2.worker.backup.BackupTranscript;
import com.securityexpert.nexus.ui2.worker.backup.https.HttpsVendorExecutor;
import com.securityexpert.nexus.ui2.worker.transport.https.HttpsDeviceClient.Target;
import com.securityexpert.nexus.ui2.worker.transport.ssh.PersistedManagementEndpointTrustResolver;

/**
 * Cisco ASA confirm, inventory and backup over one SSH interactive shell per run (docs/design/CISCO_ASA_CONTRACT.md).
 * Answers in the vendor-executor outcome types so the confirm, inventory and backup jobs the HTTPS vendors use run it
 * unchanged. Every command is a read; the backup is the configuration text (running with keys, startup, version),
 * never the device's own {@code backup} command, which writes an archive to its flash.
 */
public final class CiscoAsaExecutor {

    private static final System.Logger LOG = System.getLogger(CiscoAsaExecutor.class.getName());
    private static final Duration CONNECT = Duration.ofSeconds(30);
    private static final Duration SHORT = Duration.ofSeconds(30);
    private static final Duration LONG = Duration.ofSeconds(180);
    /** The gated timeout of asa_lifecycle_show_license_all. */
    private static final Duration LICENSE = Duration.ofSeconds(60);

    private static final Duration ARCHIVE = Duration.ofSeconds(600);
    private static final long MAX_ARCHIVE_BYTES = 4L * 1024 * 1024 * 1024;

    /** SCP pull from the device (production: SshExecTransport#scpFetch). */
    public interface ScpFetcher {
        long fetch(TransportSession session, String remotePath,
                com.securityexpert.nexus.ui2.worker.transport.ssh.SshExecTransport.ScpSink sink, long maxBytes,
                Duration timeout) throws IOException;
    }

    private final DeviceTransport ssh;
    private final ArtefactStore artefactStore;
    private final ScpFetcher scp;
    /** Lifecycle read, group A (PO 2026-11-10): off unless the worker wires a switch in. */
    private com.securityexpert.nexus.ui2.worker.inventory.LifecycleReadSwitch lifecycleReads =
            com.securityexpert.nexus.ui2.worker.inventory.LifecycleReadSwitch.OFF;
    private java.util.function.Consumer<String> lifecycleSink = com.securityexpert.nexus.ui2.worker.inventory.LifecycleReadShape::log;
    private com.securityexpert.nexus.ui2.worker.inventory.LifecycleResultSink lifecycleResults =
            com.securityexpert.nexus.ui2.worker.inventory.LifecycleResultSink.NONE;

    public CiscoAsaExecutor(DeviceTransport ssh, ArtefactStore artefactStore) {
        this(ssh, artefactStore, null);
    }

    public CiscoAsaExecutor(DeviceTransport ssh, ArtefactStore artefactStore, ScpFetcher scp) {
        this.ssh = Objects.requireNonNull(ssh, "ssh");
        this.artefactStore = artefactStore;
        this.scp = scp;
    }

    public CiscoAsaExecutor withLifecycleReads(com.securityexpert.nexus.ui2.worker.inventory.LifecycleReadSwitch lifecycleReads) {
        this.lifecycleReads = Objects.requireNonNull(lifecycleReads, "lifecycleReads");
        return this;
    }

    /** The sink of the lifecycle read's result (called only for a read the switch allowed; a failing sink changes nothing). */
    public CiscoAsaExecutor withLifecycleResults(com.securityexpert.nexus.ui2.worker.inventory.LifecycleResultSink sink) {
        this.lifecycleResults = com.securityexpert.nexus.ui2.worker.inventory.LifecycleResultSink.guarded(sink);
        return this;
    }

    private AsaConfigRelationSink relationSink = AsaConfigRelationSink.NONE;

    /** Where the derived running-vs-startup relation of each stored backup goes (no new read; both texts are already held). */
    public CiscoAsaExecutor withConfigRelationSink(AsaConfigRelationSink sink) {
        this.relationSink = Objects.requireNonNull(sink, "sink");
        return this;
    }

    private AsaFailoverMeasure failoverMeasure = AsaFailoverMeasure.OFF;
    private java.util.function.Consumer<String> measureSink = line ->
            LOG.log(System.Logger.Level.INFO, "{0}", line);

    /** The one-time failover measurement switch (off unless {@value AsaFailoverMeasure#VARIABLE} names the device). */
    public CiscoAsaExecutor withFailoverMeasure(AsaFailoverMeasure measure) {
        this.failoverMeasure = Objects.requireNonNull(measure, "measure");
        return this;
    }

    CiscoAsaExecutor withMeasureSink(java.util.function.Consumer<String> sink) {
        this.measureSink = Objects.requireNonNull(sink, "sink");
        return this;
    }

    public CiscoAsaExecutor withLifecycleSink(java.util.function.Consumer<String> sink) {
        this.lifecycleSink = Objects.requireNonNull(sink, "sink");
        return this;
    }

    /** One open shell, at privilege 15 (paging is answered by the shell, never switched off) -- or why not. */
    private record Shell(TransportSession session, Optional<String> refusal, boolean authFailure) {
    }

    private ConnectResult connect(Target target, String credentialRef) {
        ConnectionTarget ct = new ConnectionTarget(UUID.randomUUID().toString(), target.host(), target.port());
        ConnectSpec spec = new ConnectSpec(credentialRef,
                PersistedManagementEndpointTrustResolver.scopeRef(target.host(), target.port()), Optional.empty());
        return ssh.connect(ct, spec, CONNECT);
    }

    private Shell open(Target target, String credentialRef) {
        ConnectResult r = connect(target, credentialRef);
        return switch (r) {
            case ConnectResult.Authenticated a -> {
                TransportSession s = a.session();
                // No pager setting is sent (PO 2026-11-15): the shell answers "<--- More --->" with a space.
                Optional<String> priv = read(s, CiscoAsaPlan.SHOW_CURPRIV, SHORT);
                Optional<Integer> level = priv.flatMap(CiscoAsaPlan::parsePrivilege);
                if (level.isPresent() && level.get() < 15) {
                    ssh.disconnect(s);
                    yield new Shell(null, Optional.of("the account is at privilege " + level.get()
                            + "; the ASA reads need a privilege-15 account"), true);
                }
                yield new Shell(s, Optional.empty(), false);
            }
            case ConnectResult.AuthenticationFailed f -> new Shell(null, Optional.of("authentication_failed"), true);
            case ConnectResult.HostKeyRejected h -> new Shell(null, Optional.of("host_key: " + h.reason()), false);
            case ConnectResult.TimedOut t -> new Shell(null, Optional.of("unreachable: " + t.reason()), false);
            case ConnectResult.ConnectionClosed c -> new Shell(null, Optional.of(c.reason()), false);
        };
    }

    private Optional<String> read(TransportSession s, String command, Duration timeout) {
        ExecResult r = ssh.execInteractive(s, new ExecSpec(command, true), timeout);
        if (r instanceof ExecResult.Completed c && !CiscoAsaPlan.isCliError(c.output())) {
            return Optional.of(stripEcho(c.output(), command));
        }
        LOG.log(System.Logger.Level.INFO, "[ASA] {0}: {1}", command, r instanceof ExecResult.Completed ? "cli_error" : r.getClass().getSimpleName());
        return Optional.empty();
    }

    /**
     * The four approved failover reads (gates asa_measure_*), in the inventory's own session (privilege 15),
     * one at a time, no retry. Each answer is reduced in memory to its shape and discarded; it is never returned, stored
     * or recorded in the job transcript. {@code show conn count} also logs its two counts.
     */
    private void measureFailover(TransportSession s) {
        for (AsaFailoverMeasure.Read read : AsaFailoverMeasure.Read.values()) {
            String line;
            try {
                ExecResult r = com.securityexpert.nexus.ui2.worker.transcript.JobTranscriptScope.withoutRecording(
                        () -> ssh.execInteractive(s, new ExecSpec(read.command(), true), Duration.ofSeconds(read.timeoutS())));
                if (r instanceof ExecResult.Completed c && !CiscoAsaPlan.isCliError(c.output())) {
                    String answer = stripEcho(c.output(), read.command());
                    java.util.List<String> shape = read.shape(answer);
                    String counts = read == AsaFailoverMeasure.Read.SHOW_CONN_COUNT
                            ? AsaFailoverMeasure.connCount(answer).map(n -> " in_use=" + n[0] + " most_used=" + n[1]).orElse(" counts=unparsed")
                            : "";
                    line = "[ASA] MEASURE " + read.gateId() + ": answered lines=" + answer.lines().filter(l -> !l.isBlank()).count()
                            + counts + " shape=" + shape;
                } else {
                    line = "[ASA] MEASURE " + read.gateId() + ": " + (r instanceof ExecResult.Completed ? "cli_error" : r.getClass().getSimpleName());
                }
            } catch (RuntimeException e) {
                com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime.rethrow(e);
                line = "[ASA] MEASURE " + read.gateId() + ": " + e.getClass().getSimpleName();
            }
            try {
                measureSink.accept(line);
            } catch (RuntimeException ignored) {
                // A measurement sink never changes an inventory result.
            }
        }
    }

    /**
     * {@code show license all} (gate asa_lifecycle_show_license_all, 60 s, no retry): sent in the session and context
     * {@code show version} was read in, after the inventory's other reads. Only a masked shape is
     * logged (with the already-read context mode word); the answer is neither returned, stored nor recorded.
     */
    private void lifecycleShowLicenseAll(TransportSession s, String deviceId, String modeWord) {
        var kind = com.securityexpert.nexus.ui2.worker.inventory.LifecycleReadSwitch.Kind.ASA_SHOW_LICENSE_ALL;
        if (!lifecycleReads.allows(kind, deviceId)) {
            return;
        }
        String line;
        try {
            ExecResult r = com.securityexpert.nexus.ui2.worker.transcript.JobTranscriptScope.withoutRecording(
                    () -> ssh.execInteractive(s, new ExecSpec(CiscoAsaPlan.SHOW_LICENSE_ALL, true), LICENSE));
            line = switch (r) {
                case ExecResult.Completed c -> {
                    if (CiscoAsaPlan.isCliError(c.output())) {
                        lifecycleResults.notCollected(kind, deviceId, "REFUSED", "CliRefusal");
                        yield com.securityexpert.nexus.ui2.worker.inventory.LifecycleReadShape.errorLine(kind, deviceId, "CliRefusal");
                    }
                    String answer = stripEcho(c.output(), CiscoAsaPlan.SHOW_LICENSE_ALL);
                    lifecycleResults.answer(kind, deviceId, null, answer);
                    yield com.securityexpert.nexus.ui2.worker.inventory.LifecycleReadShape.cliLine(kind, deviceId, answer);
                }
                case ExecResult.TimedOut t -> {
                    lifecycleResults.notCollected(kind, deviceId, "FAILED", "TimedOut");
                    yield com.securityexpert.nexus.ui2.worker.inventory.LifecycleReadShape.errorLine(kind, deviceId, "TimedOut");
                }
                case ExecResult.ChannelFailed f -> {
                    lifecycleResults.notCollected(kind, deviceId, "FAILED", "ChannelFailed");
                    yield com.securityexpert.nexus.ui2.worker.inventory.LifecycleReadShape.errorLine(kind, deviceId, "ChannelFailed");
                }
            };
        } catch (RuntimeException e) {
            com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime.rethrow(e);
            lifecycleResults.notCollected(kind, deviceId, "FAILED", e.getClass().getSimpleName());
            line = com.securityexpert.nexus.ui2.worker.inventory.LifecycleReadShape.errorLine(kind, deviceId, e.getClass().getSimpleName());
        }
        try {
            lifecycleSink.accept(line + " mode=" + modeWord);
        } catch (RuntimeException ignored) {
            // A measurement sink never changes an inventory result.
        }
    }

    /** Configuration plane: the backup's interactive read, limited to a single ASA context. */
    public record ConfigurationRead(Optional<String> text, String refusal) {
    }

    public ConfigurationRead configuration(Target target, String credentialRef) {
        Shell shell = open(target, credentialRef);
        if (shell.session() == null) {
            return new ConfigurationRead(Optional.empty(), shell.refusal().orElse("connect_failed"));
        }
        try {
            Optional<String> mode = read(shell.session(), CiscoAsaPlan.SHOW_MODE, SHORT);
            if (mode.isEmpty()) {
                return new ConfigurationRead(Optional.empty(), "show mode gave no answer");
            }
            if (CiscoAsaPlan.isMultipleContext(mode.get())) {
                return new ConfigurationRead(Optional.empty(), "multiple ASA contexts are not supported for configuration collection");
            }
            Optional<String> running = read(shell.session(), CiscoAsaPlan.MORE_SYSTEM_RUNNING_CONFIG, LONG);
            if (running.isEmpty() || !running.get().contains("ASA Version")) {
                return new ConfigurationRead(Optional.empty(), "more system:running-config gave no ASA configuration");
            }
            return new ConfigurationRead(running, "");
        } finally {
            ssh.disconnect(shell.session());
        }
    }

    /** The shell echoes the command on the first line and ends with the prompt: neither is device output. */
    public static String stripEcho(String out, String command) {
        String text = out;
        int nl = text.indexOf('\n');
        if (nl >= 0 && text.substring(0, nl).contains(command)) {
            text = text.substring(nl + 1);
        }
        int last = text.lastIndexOf('\n');
        if (last >= 0) {
            String tail = text.substring(last + 1).strip();
            if (tail.endsWith("#") || tail.endsWith(">")) {
                text = text.substring(0, last + 1);
            }
        }
        return text;
    }

    public HttpsVendorExecutor.ConfirmOutcome confirm(Target target, String credentialRef) {
        Shell shell = open(target, credentialRef);
        if (shell.session() == null) {
            return shell.authFailure() ? new HttpsVendorExecutor.ConfirmOutcome.AuthenticationFailed(shell.refusal().orElse(""))
                    : new HttpsVendorExecutor.ConfirmOutcome.Failed(shell.refusal().orElse(""));
        }
        try {
            Optional<String> version = read(shell.session(), CiscoAsaPlan.SHOW_VERSION, SHORT);
            if (version.isEmpty()) {
                return new HttpsVendorExecutor.ConfirmOutcome.Failed("show version gave no answer");
            }
            CiscoAsaPlan.Version v = CiscoAsaPlan.parseVersion(version.get());
            if (v.softwareVersion().isEmpty()) {
                return new HttpsVendorExecutor.ConfirmOutcome.Failed("not an ASA: show version names no Adaptive Security Appliance software");
            }
            LOG.log(System.Logger.Level.INFO, "[ASA] confirm: hostname={0} model={1} version={2}",
                    v.hostname().isPresent(), v.model().isPresent(), v.softwareVersion().isPresent());
            Optional<String> haRole = read(shell.session(), CiscoAsaPlan.SHOW_FAILOVER_THIS_HOST, SHORT)
                    .flatMap(CiscoAsaPlan::parseHaRole);
            return new HttpsVendorExecutor.ConfirmOutcome.Confirmed(
                    new HttpsVendorExecutor.Identity(v.hostname(), v.model(), v.softwareVersion(), haRole));
        } finally {
            ssh.disconnect(shell.session());
        }
    }

    public HttpsVendorExecutor.InventoryOutcome inventory(Target target, String credentialRef) {
        return inventory(target, credentialRef, null);
    }

    /** {@code deviceId}: the neXus device id the lifecycle read is switched by and logged under (null: none). */
    public HttpsVendorExecutor.InventoryOutcome inventory(Target target, String credentialRef, String deviceId) {
        Shell shell = open(target, credentialRef);
        if (shell.session() == null) {
            return shell.authFailure() ? new HttpsVendorExecutor.InventoryOutcome.AuthenticationFailed(shell.refusal().orElse(""))
                    : new HttpsVendorExecutor.InventoryOutcome.Failed(shell.refusal().orElse(""));
        }
        try {
            TransportSession s = shell.session();
            CiscoAsaPlan.Version v = CiscoAsaPlan.parseVersion(read(s, CiscoAsaPlan.SHOW_VERSION, SHORT).orElse(null));
            if (v.softwareVersion().isEmpty()) {
                return new HttpsVendorExecutor.InventoryOutcome.Failed("show version gave no ASA answer");
            }
            Optional<String> ip = read(s, CiscoAsaPlan.SHOW_IP_ADDRESS, SHORT);
            Optional<String> brief = read(s, CiscoAsaPlan.SHOW_INTERFACE_IP_BRIEF, SHORT);
            Optional<String> route = read(s, CiscoAsaPlan.SHOW_ROUTE, LONG);
            Optional<String> failover = read(s, CiscoAsaPlan.SHOW_FAILOVER_THIS_HOST, SHORT);
            Optional<String> haRole = failover.flatMap(CiscoAsaPlan::parseHaRole);
            Optional<String> modeAnswer = read(s, CiscoAsaPlan.SHOW_MODE, SHORT);
            boolean multiple = modeAnswer.map(CiscoAsaPlan::isMultipleContext).orElse(false);
            var interfaces = CiscoAsaPlan.interfaces(ip.orElse(null), brief.orElse(null));
            var routes = CiscoAsaPlan.parseRoutes(route.orElse(null));
            LOG.log(System.Logger.Level.INFO, "[ASA] inventory: interfaces={0} routes={1} ha={2} multiple_context={3}",
                    interfaces.size(), routes.size(), haRole.orElse("none"), multiple);
            // A single-context ASA has one context, the physical one (multiple-context ASAs are refused). The host name
            // here made the cluster view look for "physical" and find nothing (2026-09-27, first ASA failover pairs).
            String context = InventoryContext.PHYSICAL;
            // Lifecycle read, group A: after every existing read, never changes the outcome below.
            lifecycleShowLicenseAll(s, deviceId, CiscoAsaPlan.contextModeWord(modeAnswer.orElse(null)));
            // One-time PO-attended failover measurement: after every other read, never changes the result below.
            if (!multiple && failoverMeasure.claim(deviceId, java.time.Instant.now())) {
                measureFailover(s);
            }
            return new HttpsVendorExecutor.InventoryOutcome.Completed(List.of(new InventoryContext(context, interfaces, routes)),
                    List.of(), Optional.empty(), new HttpsVendorExecutor.Identity(v.hostname(), v.model(), v.softwareVersion(),
                            List.of(), haRole, Optional.empty(), v.serial(), Optional.empty()));
        } finally {
            ssh.disconnect(shell.session());
        }
    }

    /**
     * Both backups, in order (PO 2026-09-25): the configuration text, then the ASA's own archive (backup to flash, SCP
     * pull, delete). The text is required; a failed archive stores the text and names the archive as missing.
     */
    public BackupResult backup(Target target, String credentialRef, String deviceId, String jobId) {
        return BackupTranscript.record("ASA backup", () -> backupRecorded(target, credentialRef, deviceId, jobId));
    }

    private BackupResult backupRecorded(Target target, String credentialRef, String deviceId, String jobId) {
        if (artefactStore == null) {
            return new BackupResult.ArtefactStoreFailed("no artefact store in this worker");
        }
        Map<String, byte[]> members = new LinkedHashMap<>();
        List<String> manifest = new java.util.ArrayList<>();
        String archiveName = CiscoAsaPlan.archiveName(jobId);
        boolean archiveWritten = false;
        Optional<String> archiveProblem = Optional.empty();

        // 1. configuration text, and the archive written to flash, on one shell
        Shell shell = open(target, credentialRef);
        if (shell.session() == null) {
            return new BackupResult.ConnectFailed(shell.refusal().orElse("connect_failed"));
        }
        try {
            TransportSession s = shell.session();
            Optional<String> running = read(s, CiscoAsaPlan.MORE_SYSTEM_RUNNING_CONFIG, LONG);
            if (running.isEmpty() || !running.get().contains("ASA Version")) {
                return new BackupResult.SubmitOutputUnparseable("more system:running-config gave no ASA configuration");
            }
            members.put("running-config.txt", running.get().getBytes(StandardCharsets.UTF_8));
            read(s, CiscoAsaPlan.SHOW_STARTUP_CONFIG, LONG).ifPresent(t -> members.put("startup-config.txt", t.getBytes(StandardCharsets.UTF_8)));
            read(s, CiscoAsaPlan.SHOW_VERSION, SHORT).ifPresent(t -> members.put("show-version.txt", t.getBytes(StandardCharsets.UTF_8)));
            read(s, CiscoAsaPlan.SHOW_MODE, SHORT).ifPresent(t -> members.put("show-mode.txt", t.getBytes(StandardCharsets.UTF_8)));
            if (scp == null) {
                archiveProblem = Optional.of("ASA archive (no SCP client in this worker)");
            } else {
                ExecResult r = ssh.execInteractive(s, new ExecSpec(CiscoAsaPlan.backupArchive(archiveName), true), ARCHIVE);
                String out = r instanceof ExecResult.Completed c ? c.output() : "";
                archiveWritten = r instanceof ExecResult.Completed;
                if (!CiscoAsaPlan.archiveFinished(out)) {
                    archiveProblem = Optional.of("ASA archive (the backup command did not finish: "
                            + (r instanceof ExecResult.Completed ? (CiscoAsaPlan.isCliError(out) ? "refused" : "no 'Backup finished'")
                                    : r.getClass().getSimpleName()) + ")");
                } else {
                    List<String> failed = CiscoAsaPlan.archiveFailedItems(out);
                    manifest.add("archive items the ASA could not include: " + (failed.isEmpty() ? "none" : String.join(", ", failed)));
                }
            }
        } finally {
            ssh.disconnect(shell.session());
        }

        BackupTranscript.note("ASA configuration read; archive ready=" + archiveProblem.isEmpty());
        // 2. pull the archive over SCP into a temporary file (a torn transfer never reaches the bundle)
        java.nio.file.Path temp = null;
        long archiveBytes = -1;
        if (archiveProblem.isEmpty()) {
            try {
                temp = java.nio.file.Files.createTempFile("asa-archive-", ".part");
                java.nio.file.Path tempFile = temp;
                // ASA permits one channel per session: this connection must never open a shell.
                BackupTranscript.note("opening separate SCP-only session");
                ConnectResult pull = connect(target, credentialRef);
                if (!(pull instanceof ConnectResult.Authenticated authenticated)) {
                    archiveProblem = Optional.of("ASA archive (SCP connection: " + pull.getClass().getSimpleName() + ")");
                } else {
                    try {
                        LOG.log(System.Logger.Level.INFO, "[ASA] archive SCP session={0} purpose=scp_only",
                                authenticated.session().sessionId());
                        archiveBytes = scp.fetch(authenticated.session(), CiscoAsaPlan.scpPath(archiveName),
                                size -> java.nio.file.Files.newOutputStream(tempFile), MAX_ARCHIVE_BYTES, ARCHIVE);
                    } finally {
                        ssh.disconnect(authenticated.session());
                    }
                }
            } catch (IOException e) {
                // The whole message: "scp channel" alone hid the cause, and the configuration already had scopy (2026-09-27).
                LOG.log(System.Logger.Level.WARNING, "[ASA] archive SCP failed: " + e.getMessage());
                archiveProblem = Optional.of("ASA archive (SCP: " + e.getMessage() + ")");
                BackupTranscript.note("SCP transfer failed: " + e.getMessage());
                archiveBytes = -1;
            }
        }

        // 3. delete the file this run created (only that name), whether or not the pull worked
        Optional<String> cleanup = Optional.empty();
        if (archiveWritten) {
            Shell del = open(target, credentialRef);
            if (del.session() == null) {
                cleanup = Optional.of("could not reconnect to delete disk0:/" + archiveName);
            } else {
                try {
                    ExecResult r = ssh.execInteractive(del.session(), new ExecSpec(CiscoAsaPlan.deleteArchive(archiveName), true), SHORT);
                    if (r instanceof ExecResult.Completed c && CiscoAsaPlan.isCliError(c.output())) {
                        cleanup = Optional.of("delete of disk0:/" + archiveName + " was refused");
                    } else if (r instanceof ExecResult.TimedOut) {
                        cleanup = Optional.of("delete of disk0:/" + archiveName + " timed out");
                    }
                } finally {
                    ssh.disconnect(del.session());
                }
            }
        }

        // 4. one bundle: text, archive (when pulled), manifest
        ArtefactStore.ArtefactHandle handle;
        try {
            handle = artefactStore.open(deviceId, jobId, "cisco_asa", false);
        } catch (IOException e) {
            deleteQuietly(temp);
            return new BackupResult.ArtefactStoreFailed("artefact store open failed: " + e.getMessage());
        }
        try {
            try (com.securityexpert.nexus.ui2.persistence.artefact.content.TarWriter tar =
                    new com.securityexpert.nexus.ui2.persistence.artefact.content.TarWriter(new java.util.zip.GZIPOutputStream(handle.sink()))) {
                for (var e : members.entrySet()) {
                    tar.file(e.getKey(), e.getValue());
                }
                if (archiveProblem.isEmpty() && temp != null && archiveBytes >= 0) {
                    try (java.io.OutputStream o = tar.begin("asa-backup.tar.gz", archiveBytes)) {
                        java.nio.file.Files.copy(temp, o);
                    }
                }
                StringBuilder text = new StringBuilder("# Cisco ASA backup (Overwatch): configuration text, then the ASA archive\n");
                members.forEach((name, bytes) -> text.append(name).append('\t').append(bytes.length).append(" bytes\n"));
                text.append("asa-backup.tar.gz\t").append(archiveProblem.isEmpty() ? archiveBytes + " bytes" : "MISSING: " + archiveProblem.get()).append('\n');
                manifest.forEach(line -> text.append("# ").append(line).append('\n'));
                tar.file("manifest.txt", text.toString().getBytes(StandardCharsets.UTF_8));
            }
            ArtefactStore.ArtefactMetadata metadata = handle.finish();
            LOG.log(System.Logger.Level.INFO, "[ASA_BACKUP] stored {0} text files, archive={1}, {2} bytes", members.size(),
                    archiveProblem.isEmpty() ? archiveBytes : "missing", metadata.plaintextBytes());
            recordRelation(deviceId, metadata.ref().value(), members);
            if (cleanup.isPresent()) {
                return new BackupResult.CleanupFailed(metadata, "asa-backup.tgz", cleanup.get());
            }
            return archiveProblem.isPresent()
                    ? new BackupResult.Partial(metadata, "asa-backup.tgz", archiveProblem.get())
                    : new BackupResult.Completed(metadata, "asa-backup.tgz", Optional.empty(), Optional.empty());
        } catch (IOException e) {
            try {
                handle.close();
            } catch (IOException ignored) {
                // best effort
            }
            return new BackupResult.ArtefactStoreFailed("bundle could not be stored: " + e.getClass().getSimpleName());
        } finally {
            deleteQuietly(temp);
        }
    }

    /** Derives and stores the running-vs-startup relation; counts only, never text. A failure changes nothing else. */
    private void recordRelation(String deviceId, String artefactId, Map<String, byte[]> members) {
        try {
            byte[] running = members.get("running-config.txt");
            byte[] startup = members.get("startup-config.txt");
            AsaConfigRelation relation = AsaConfigRelation.compare(
                    running == null ? null : new String(running, StandardCharsets.UTF_8),
                    startup == null ? null : new String(startup, StandardCharsets.UTF_8));
            LOG.log(System.Logger.Level.INFO,
                    "[ASA_CONFIG_RELATION] device={0} result={1} compared={2} differing={3} equal_by_mask={4} keywords={5}",
                    deviceId, relation.result(), relation.linesCompared(), relation.linesDiffering(),
                    relation.linesEqualOnlyByMask(), relation.differingKeywords());
            relationSink.record(deviceId, artefactId, relation);
        } catch (RuntimeException e) {
            com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime.rethrow(e);
            LOG.log(System.Logger.Level.WARNING, "[ASA_CONFIG_RELATION] not stored: {0}", e.getClass().getSimpleName());
        }
    }

    private static void deleteQuietly(java.nio.file.Path p) {
        if (p != null) {
            try {
                java.nio.file.Files.deleteIfExists(p);
            } catch (IOException ignored) {
                // best effort
            }
        }
    }
}
