package com.securityexpert.nexus.ui2.worker.backup.fortinet;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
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
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryInterface;
import com.securityexpert.nexus.ui2.worker.backup.BackupResult;
import com.securityexpert.nexus.ui2.worker.backup.BackupTranscript;
import com.securityexpert.nexus.ui2.worker.backup.https.HttpsVendorExecutor;
import com.securityexpert.nexus.ui2.worker.inventory.InventoryReadPlan;
import com.securityexpert.nexus.ui2.worker.inventory.LifecycleReadShape;
import com.securityexpert.nexus.ui2.worker.inventory.LifecycleReadSwitch;
import com.securityexpert.nexus.ui2.worker.transcript.JobTranscriptScope;
import com.securityexpert.nexus.ui2.worker.transport.https.HttpsDeviceClient.Target;
import com.securityexpert.nexus.ui2.worker.transport.ssh.PersistedManagementEndpointTrustResolver;

/** FortiGate confirm, inventory and configuration backup over one SSH shell per run (docs/design/FORTINET_CONTRACT.md). */
public final class FortiGateExecutor {

    private static final System.Logger LOG = System.getLogger(FortiGateExecutor.class.getName());
    private static final Duration CONNECT = Duration.ofSeconds(30);
    private static final Duration SHORT = Duration.ofSeconds(30);
    private static final Duration HA_READ = Duration.ofSeconds(60);
    private static final Duration LONG = Duration.ofSeconds(180);
    private static final Duration BACKUP = Duration.ofSeconds(600);
    private static final int MAX_VDOMS = 64;

    private final DeviceTransport ssh;
    private final ArtefactStore artefactStore;

    public FortiGateExecutor(DeviceTransport ssh, ArtefactStore artefactStore) {
        this.ssh = Objects.requireNonNull(ssh, "ssh");
        this.artefactStore = artefactStore;
    }

    /** User name and password of a credential reference, for the one prompt that asks for them (execute ha manage). */
    public record LoginSecret(String username, char[] password) {
        @Override
        public String toString() {
            return "LoginSecret[username=" + username + ", password=<redacted>]";
        }
    }

    private java.util.function.Function<String, LoginSecret> secrets;

    /** Lifecycle reads, group B (PO 2026-11-10): off unless the worker wires a switch in. See {@link LifecycleReadSwitch}. */
    private LifecycleReadSwitch lifecycleReads = LifecycleReadSwitch.OFF;
    private java.util.function.Consumer<String> lifecycleSink = LifecycleReadShape::log;
    private com.securityexpert.nexus.ui2.worker.inventory.LifecycleResultSink lifecycleResults =
            com.securityexpert.nexus.ui2.worker.inventory.LifecycleResultSink.NONE;

    public FortiGateExecutor withLifecycleReads(LifecycleReadSwitch lifecycleReads) {
        this.lifecycleReads = Objects.requireNonNull(lifecycleReads, "lifecycleReads");
        return this;
    }

    /** The sink of the lifecycle reads' results (called only for a read the switch allowed; a failing sink changes nothing). */
    public FortiGateExecutor withLifecycleResults(com.securityexpert.nexus.ui2.worker.inventory.LifecycleResultSink sink) {
        this.lifecycleResults = com.securityexpert.nexus.ui2.worker.inventory.LifecycleResultSink.guarded(sink);
        return this;
    }

    public FortiGateExecutor withLifecycleSink(java.util.function.Consumer<String> sink) {
        this.lifecycleSink = Objects.requireNonNull(sink, "sink");
        return this;
    }

    public FortiGateExecutor withSecrets(java.util.function.Function<String, LoginSecret> secrets) {
        this.secrets = secrets;
        return this;
    }

    /** PO 2026-09-27: measure the secondary through the primary once per worker process and cluster address. */
    private static final java.util.Set<String> HA_MANAGE_MEASURED = java.util.concurrent.ConcurrentHashMap.newKeySet();
    private static final boolean HA_MANAGE_ENABLED = false;

    private record Shell(TransportSession session, Optional<String> refusal, boolean authFailure) {
    }

    private Shell open(Target target, String credentialRef) {
        ConnectionTarget ct = new ConnectionTarget(UUID.randomUUID().toString(), target.host(), target.port());
        ConnectSpec spec = new ConnectSpec(credentialRef,
                PersistedManagementEndpointTrustResolver.scopeRef(target.host(), target.port()), Optional.empty());
        return switch (ssh.connect(ct, spec, CONNECT)) {
            case ConnectResult.Authenticated a -> new Shell(a.session(), Optional.empty(), false);
            case ConnectResult.AuthenticationFailed f -> new Shell(null, Optional.of("authentication_failed"), true);
            case ConnectResult.HostKeyRejected h -> new Shell(null, Optional.of("host_key: " + h.reason()), false);
            case ConnectResult.TimedOut t -> new Shell(null, Optional.of("unreachable: " + t.reason()), false);
            case ConnectResult.ConnectionClosed c -> new Shell(null, Optional.of(c.reason()), false);
        };
    }

    private Optional<String> read(TransportSession s, String command, Duration timeout) {
        ExecResult r = ssh.execInteractive(s, new ExecSpec(command, true), timeout);
        if (r instanceof ExecResult.Completed c && !FortiGatePlan.isCliError(c.output())) {
            return Optional.of(stripEcho(c.output(), command));
        }
        LOG.log(System.Logger.Level.INFO, "[FGT] {0}: {1}", command, r instanceof ExecResult.Completed ? "cli_error" : r.getClass().getSimpleName());
        return Optional.empty();
    }

    /** A context move ("config global", "end"): its answer is the new prompt, often with no text. */
    private void move(TransportSession s, String command) {
        ssh.execInteractive(s, new ExecSpec(command, true), SHORT);
    }

    static String stripEcho(String out, String command) {
        String text = out;
        int nl = text.indexOf('\n');
        if (nl >= 0 && text.substring(0, nl).strip().equals(command)) {
            text = text.substring(nl + 1);
        }
        int last = text.lastIndexOf('\n');
        if (last >= 0 && text.substring(last + 1).strip().endsWith("#")) {
            text = text.substring(0, last + 1);
        }
        return text;
    }

    /** "get system status" at the top level; on a VDOM box that refuses it there, inside "config global". */
    private Optional<String> status(TransportSession s) {
        Optional<String> out = read(s, FortiGatePlan.GET_SYSTEM_STATUS, SHORT);
        if (out.isPresent() && out.get().contains("Version:")) {
            return out;
        }
        move(s, FortiGatePlan.CONFIG_GLOBAL);
        out = read(s, FortiGatePlan.GET_SYSTEM_STATUS, SHORT);
        move(s, FortiGatePlan.END);
        return out.filter(o -> o.contains("Version:"));
    }

    private record HaObservation(Optional<String> role, Optional<String> pairClaim, Optional<String> mode) {}

    private HaObservation haObservation(TransportSession s, Optional<String> ownSerial) {
        Optional<String> output = read(s, FortiGatePlan.GET_SYSTEM_HA_STATUS, HA_READ);
        if (output.isEmpty()) {
            // Measured 2026-09-26: two multi-VDOM FortiGates refused it at the top level; like "get system status",
            // it is a global command there.
            move(s, FortiGatePlan.CONFIG_GLOBAL);
            output = read(s, FortiGatePlan.GET_SYSTEM_HA_STATUS, HA_READ);
            move(s, FortiGatePlan.END);
        }
        if (output.isEmpty()) {
            LOG.log(System.Logger.Level.INFO, "[FGT] HA role unknown: status read refused or unavailable");
            return new HaObservation(Optional.empty(), Optional.empty(), Optional.empty());
        }
        String text = output.get();
        List<String> labels = text.lines().map(line -> {
            int colon = line.indexOf(':');
            return colon < 0 ? "" : line.substring(0, colon).strip();
        }).filter(label -> label.matches("[A-Za-z ]{1,64}")).distinct().limit(32).toList();
        LOG.log(System.Logger.Level.INFO, "[FGT] MEASURE HA status: lines={0} labels={1}", text.lines().count(), labels);
        // MEASURE (2026-09-26: the HA pair's Primary/Secondary lines did not match the parser): the shapes of the Mode,
        // Primary and Secondary lines (letters a, digits 9) and whether the own serial appears on them -- never values.
        List<String> shapes = text.lines().filter(line -> line.matches("(?i)\\s*(Mode|Primary|Secondary)\\b.*"))
                .map(line -> line.replaceAll("[A-Za-z]+", "a").replaceAll("[0-9]+", "9")
                        + (ownSerial.isPresent() && line.contains(ownSerial.get()) ? " <own-serial>" : ""))
                .limit(8).toList();
        LOG.log(System.Logger.Level.INFO, "[FGT] MEASURE HA lines: {0}", shapes);
        LOG.log(System.Logger.Level.INFO, "[FGT] MEASURE HA checks: {0}", FortiGatePlan.haRoleChecks(text, ownSerial));
        Optional<String> role = FortiGatePlan.haRole(text, ownSerial);
        if (role.isEmpty()) {
            LOG.log(System.Logger.Level.INFO, "[FGT] HA role unknown or standalone");
        }
        return new HaObservation(role, FortiGatePlan.haPairClaim(text, ownSerial),
                role.isPresent() ? FortiGatePlan.haMode(text) : Optional.empty());
    }

    /**
     * One-shot measurement (PO 2026-09-27, gates V95): from the HA primary, list the units (execute ha manage ?), open a
     * CLI on the secondary over the HA link with the same account (password answered from the credential store, never on
     * the command line, never logged), read its status and HA status (already gated), exit back. Logs shapes, labels and
     * booleans only; stores nothing. Any failure ends the measurement and leaves the primary's own read untouched.
     */
    private void measureSecondaryThroughPrimary(TransportSession s, FortiGatePlan.Status st, String credentialRef) {
        boolean global = st.multiVdom();
        boolean hopped = false;
        try {
            if (global) move(s, FortiGatePlan.CONFIG_GLOBAL);
            Optional<String> haStatus = read(s, FortiGatePlan.GET_SYSTEM_HA_STATUS, HA_READ);
            Optional<String> peer = haStatus.flatMap(h -> FortiGatePlan.haPeerSerial(h, st.serial().orElse(null)));
            // "execute ha manage ?" is inline help on FortiOS, not a command (measured 2026-09-27: CLI error); the peer's
            // index is on its HA status member line instead ("Secondary: <serial>, HA operating index = N").
            Optional<String> index = peer.flatMap(p -> haStatus.flatMap(h -> FortiGatePlan.haIndexOf(h, p)));
            LOG.log(System.Logger.Level.INFO, "[FGT] MEASURE ha manage index: peerKnown={0} indexKnown={1}", peer.isPresent(), index.isPresent());
            LoginSecret secret = secrets.apply(credentialRef);
            if (index.isEmpty() || secret == null || !FortiGatePlan.safeUsername(secret.username())) {
                LOG.log(System.Logger.Level.INFO, "[FGT] MEASURE ha manage: no unique secondary index or unusable account; stop");
                return;
            }
            ExecResult login = ssh.execInteractiveAnswering(s, new ExecSpec("execute ha manage " + index.get() + " " + secret.username(), true),
                    List.of(new com.securityexpert.nexus.ui2.jobs.transport.PromptAnswer("assword:", secret.password())), Duration.ofSeconds(20));
            hopped = true;
            boolean learned = ssh.resyncPrompt(s, Duration.ofSeconds(3));
            String loginText = login instanceof ExecResult.Completed c ? c.output() : "";
            LOG.log(System.Logger.Level.INFO, "[FGT] MEASURE ha manage login: result={0} promptLearned={1} outputShape={2}",
                    login.getClass().getSimpleName(), learned,
                    loginText.lines().limit(6).map(l -> l.replaceAll("[A-Za-z]+", "a").replaceAll("[0-9]+", "9")).toList());
            Optional<String> peerStatus = status(s);
            FortiGatePlan.Status ps = FortiGatePlan.parseStatus(peerStatus.orElse(null));
            Optional<String> peerHa = read(s, FortiGatePlan.GET_SYSTEM_HA_STATUS, HA_READ);
            if (peerHa.isEmpty()) {
                move(s, FortiGatePlan.CONFIG_GLOBAL);
                peerHa = read(s, FortiGatePlan.GET_SYSTEM_HA_STATUS, HA_READ);
                move(s, FortiGatePlan.END);
            }
            boolean serialIsPeer = ps.serial().isPresent() && peer.isPresent() && ps.serial().get().equals(peer.get());
            Optional<String> peerRole = peerHa.flatMap(h -> FortiGatePlan.haRole(h, ps.serial()));
            LOG.log(System.Logger.Level.INFO, "[FGT] MEASURE ha manage secondary: statusRead={0} model={1} serialIsPeer={2} role={3}",
                    peerStatus.isPresent(), ps.model().isPresent(), serialIsPeer, peerRole.orElse("unknown"));
        } catch (RuntimeException e) {
            com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime.rethrow(e);
            LOG.log(System.Logger.Level.INFO, "[FGT] MEASURE ha manage failed: {0}", e.getClass().getSimpleName());
        } finally {
            if (hopped) {
                move(s, "exit");
                boolean back = ssh.resyncPrompt(s, Duration.ofSeconds(3));
                LOG.log(System.Logger.Level.INFO, "[FGT] MEASURE ha manage exit: promptLearned={0}", back);
            }
            if (global) move(s, FortiGatePlan.END);
        }
    }

    public HttpsVendorExecutor.ConfirmOutcome confirm(Target target, String credentialRef) {
        Shell shell = open(target, credentialRef);
        if (shell.session() == null) {
            return shell.authFailure() ? new HttpsVendorExecutor.ConfirmOutcome.AuthenticationFailed(shell.refusal().orElse(""))
                    : new HttpsVendorExecutor.ConfirmOutcome.Failed(shell.refusal().orElse(""));
        }
        try {
            Optional<String> out = status(shell.session());
            FortiGatePlan.Status st = FortiGatePlan.parseStatus(out.orElse(null));
            if (st.model().isEmpty() || !st.model().get().startsWith("Forti")) {
                return new HttpsVendorExecutor.ConfirmOutcome.Failed("not a FortiGate: get system status names no Forti model");
            }
            LOG.log(System.Logger.Level.INFO, "[FGT] confirm: hostname={0} version={1} vdoms={2}", st.hostname().isPresent(),
                    st.version().isPresent(), st.multiVdom());
            return new HttpsVendorExecutor.ConfirmOutcome.Confirmed(
                    new HttpsVendorExecutor.Identity(st.hostname(), st.model(), st.version(),
                            haObservation(shell.session(), st.serial()).role()));
        } finally {
            ssh.disconnect(shell.session());
        }
    }

    public HttpsVendorExecutor.InventoryOutcome inventory(Target target, String credentialRef) {
        return inventory(target, credentialRef, null);
    }

    /** {@code deviceId}: the neXus device id the lifecycle reads (group B) are switched by and logged under (null: none). */
    public HttpsVendorExecutor.InventoryOutcome inventory(Target target, String credentialRef, String deviceId) {
        Shell shell = open(target, credentialRef);
        if (shell.session() == null) {
            return shell.authFailure() ? new HttpsVendorExecutor.InventoryOutcome.AuthenticationFailed(shell.refusal().orElse(""))
                    : new HttpsVendorExecutor.InventoryOutcome.Failed(shell.refusal().orElse(""));
        }
        try {
            TransportSession s = shell.session();
            FortiGatePlan.Status st = FortiGatePlan.parseStatus(status(s).orElse(null));
            if (st.model().isEmpty()) {
                return new HttpsVendorExecutor.InventoryOutcome.Failed("get system status gave no FortiGate answer");
            }
            HaObservation ha = haObservation(s, st.serial());
            Optional<String> haRole = ha.role();
            // Disabled 2026-09-27 after two measurement runs (the hop answered in 40 ms without a password prompt and did
            // not reach the secondary); the next run needs the Product Owner to trigger it -- never unattended.
            if (HA_MANAGE_ENABLED && haRole.filter("primary"::equals).isPresent() && secrets != null && HA_MANAGE_MEASURED.add(target.host())) {
                measureSecondaryThroughPrimary(s, st, credentialRef);
            }
            List<FortiGatePlan.Iface> ifaces;
            Map<String, List<com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryRoute>> routes = new LinkedHashMap<>();
            if (st.multiVdom()) {
                move(s, FortiGatePlan.CONFIG_GLOBAL);
                ifaces = FortiGatePlan.parseInterfaces(read(s, FortiGatePlan.SHOW_SYSTEM_INTERFACE, LONG).orElse(null));
                move(s, FortiGatePlan.END);
                Set<String> vdoms = new LinkedHashSet<>();
                ifaces.forEach(i -> vdoms.add(i.vdom()));
                for (String vdom : vdoms) {
                    if (routes.size() >= MAX_VDOMS || !FortiGatePlan.validVdom(vdom)) {
                        continue;
                    }
                    move(s, FortiGatePlan.CONFIG_VDOM);
                    move(s, FortiGatePlan.editVdom(vdom));
                    routes.put(vdom, FortiGatePlan.parseRoutes(read(s, FortiGatePlan.GET_ROUTING_TABLE, LONG).orElse(null)));
                    move(s, FortiGatePlan.END);
                }
            } else {
                ifaces = FortiGatePlan.parseInterfaces(read(s, FortiGatePlan.SHOW_SYSTEM_INTERFACE, LONG).orElse(null));
                routes.put("root", FortiGatePlan.parseRoutes(read(s, FortiGatePlan.GET_ROUTING_TABLE, LONG).orElse(null)));
            }
            // Lifecycle reads, group B: after every other read of the run; never changes the result.
            lifecycleReads(s, deviceId, st.multiVdom());
            Map<String, List<InventoryInterface>> byVdom = new LinkedHashMap<>();
            for (FortiGatePlan.Iface i : ifaces) {
                byVdom.computeIfAbsent(st.multiVdom() ? i.vdom() : "root", k -> new ArrayList<>()).add(i.row());
            }
            routes.keySet().forEach(v -> byVdom.computeIfAbsent(v, k -> new ArrayList<>()));
            List<InventoryContext> contexts = new ArrayList<>();
            byVdom.forEach((vdom, list) -> contexts.add(new InventoryContext(st.multiVdom() ? vdom : InventoryContext.PHYSICAL, list,
                    routes.getOrDefault(vdom, List.of()))));
            LOG.log(System.Logger.Level.INFO, "[FGT] inventory: vdoms={0} interfaces={1} routes={2} ha={3}", byVdom.size(), ifaces.size(),
                    routes.values().stream().mapToInt(List::size).sum(), haRole.orElse("none"));
            return new HttpsVendorExecutor.InventoryOutcome.Completed(contexts, List.of(),
                    st.multiVdom() ? Optional.of(String.join(", ", byVdom.keySet())) : Optional.empty(),
                    new HttpsVendorExecutor.Identity(st.hostname(), st.model(), st.version(), List.of(), haRole, ha.pairClaim(),
                            st.serial(), ha.mode()));
        } finally {
            ssh.disconnect(shell.session());
        }
    }

    /**
     * Lifecycle reads, group B (PO 2026-11-10, gates fgt_lifecycle_update_info_contract / fgt_lifecycle_autoupdate_versions):
     * the two {@code diagnose} reads in the context {@code get system status} needs -- the top level, or inside
     * {@code config global} on a multi-VDOM unit (where the status read is a global command, measured 2026-09-26). Each is
     * sent once (no second attempt in the other context), 60 s, outside any job transcript. A refusal is
     * {@code ERROR:CliRefusal}. The answer is reduced to a masked shape and logged; it is never returned or stored.
     */
    private void lifecycleReads(TransportSession s, String deviceId, boolean multiVdom) {
        LifecycleReadSwitch.Kind contract = LifecycleReadSwitch.Kind.FGT_UPDATE_INFO_CONTRACT;
        LifecycleReadSwitch.Kind versions = LifecycleReadSwitch.Kind.FGT_AUTOUPDATE_VERSIONS;
        boolean sendContract = lifecycleReads.allows(contract, deviceId);
        boolean sendVersions = lifecycleReads.allows(versions, deviceId);
        if (!sendContract && !sendVersions) {
            return;
        }
        try {
            JobTranscriptScope.withoutRecording(() -> {
                boolean moved = false;
                try {
                    if (multiVdom) {
                        move(s, FortiGatePlan.CONFIG_GLOBAL);
                        moved = true;
                    }
                    if (sendContract) {
                        emitLifecycle(lifecycleLine(s, contract, deviceId, InventoryReadPlan.FGT_DIAGNOSE_UPDATE_INFO_CONTRACT));
                    }
                    if (sendVersions) {
                        emitLifecycle(lifecycleLine(s, versions, deviceId, InventoryReadPlan.FGT_DIAGNOSE_AUTOUPDATE_VERSIONS));
                    }
                } finally {
                    if (moved) {
                        move(s, FortiGatePlan.END);
                    }
                }
                return null;
            });
        } catch (RuntimeException e) {
            com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime.rethrow(e);
            LOG.log(System.Logger.Level.INFO, "[LIFECYCLE_MEASURE] fortigate context move failed: {0}", e.getClass().getSimpleName());
        }
    }

    private String lifecycleLine(TransportSession s, LifecycleReadSwitch.Kind kind, String deviceId, String command) {
        try {
            ExecResult r = ssh.execInteractive(s, new ExecSpec(command, true), InventoryReadPlan.LIFECYCLE_READ_TIMEOUT);
            return switch (r) {
                case ExecResult.Completed c -> {
                    if (lifecycleRefused(c.output())) {
                        lifecycleResults.notCollected(kind, deviceId, "REFUSED", "CliRefusal");
                        yield LifecycleReadShape.errorLine(kind, deviceId, "CliRefusal");
                    }
                    String answer = stripEcho(c.output(), command);
                    lifecycleResults.answer(kind, deviceId, null, answer);
                    yield LifecycleReadShape.cliLine(kind, deviceId, answer);
                }
                case ExecResult.TimedOut t -> {
                    lifecycleResults.notCollected(kind, deviceId, "FAILED", "TimedOut");
                    yield LifecycleReadShape.errorLine(kind, deviceId, "TimedOut");
                }
                case ExecResult.ChannelFailed f -> {
                    lifecycleResults.notCollected(kind, deviceId, "FAILED", "ChannelFailed");
                    yield LifecycleReadShape.errorLine(kind, deviceId, "ChannelFailed");
                }
            };
        } catch (RuntimeException e) {
            com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime.rethrow(e);
            lifecycleResults.notCollected(kind, deviceId, "FAILED", e.getClass().getSimpleName());
            return LifecycleReadShape.errorLine(kind, deviceId, e.getClass().getSimpleName());
        }
    }

    /** A FortiOS refusal: a parse error, a failed command, an unknown action or command, or a missing permission. */
    static boolean lifecycleRefused(String out) {
        if (FortiGatePlan.isCliError(out)) {
            return true;
        }
        String l = out == null ? "" : out.toLowerCase(java.util.Locale.ROOT);
        return l.contains("permission denied") || l.contains("unknown command") || l.contains("not permitted")
                || l.contains("unrecognized command") || l.contains("invalid command");
    }

    private void emitLifecycle(String line) {
        try {
            lifecycleSink.accept(line);
        } catch (RuntimeException ignored) {
            // A measurement sink never changes an inventory result.
        }
    }

    /** The whole configuration ("show" at the top level: every VDOM, non-default values) and the system status. */
    public BackupResult backup(Target target, String credentialRef, String deviceId, String jobId) {
        return BackupTranscript.record("FortiGate backup", () -> backupRecorded(target, credentialRef, deviceId, jobId));
    }

    private BackupResult backupRecorded(Target target, String credentialRef, String deviceId, String jobId) {
        if (artefactStore == null) {
            return new BackupResult.ArtefactStoreFailed("no artefact store in this worker");
        }
        Shell shell = open(target, credentialRef);
        if (shell.session() == null) {
            return new BackupResult.ConnectFailed(shell.refusal().orElse("connect_failed"));
        }
        Map<String, byte[]> members = new LinkedHashMap<>();
        try {
            TransportSession s = shell.session();
            status(s).ifPresent(t -> members.put("system-status.txt", t.getBytes(StandardCharsets.UTF_8)));
            Optional<String> config = read(s, FortiGatePlan.SHOW, BACKUP);
            if (config.isEmpty() || !FortiGatePlan.isConfiguration(config.get())) {
                return new BackupResult.SubmitOutputUnparseable("show gave no FortiOS configuration (no #config-version header)");
            }
            BackupTranscript.note("FortiOS configuration header verified");
            members.put("fortigate.conf", config.get().getBytes(StandardCharsets.UTF_8));
        } finally {
            ssh.disconnect(shell.session());
        }
        StringBuilder manifest = new StringBuilder("# FortiGate configuration backup (Overwatch, read-only CLI: show)\n");
        members.forEach((n, b) -> manifest.append(n).append('\t').append(b.length).append(" bytes\n"));
        ArtefactStore.ArtefactHandle handle;
        try {
            handle = artefactStore.open(deviceId, jobId, "fortinet", false);
        } catch (IOException e) {
            return new BackupResult.ArtefactStoreFailed("artefact store open failed: " + e.getMessage());
        }
        try {
            try (com.securityexpert.nexus.ui2.persistence.artefact.content.TarWriter tar =
                    new com.securityexpert.nexus.ui2.persistence.artefact.content.TarWriter(new java.util.zip.GZIPOutputStream(handle.sink()))) {
                tar.file("manifest.txt", manifest.toString().getBytes(StandardCharsets.UTF_8));
                for (var e : members.entrySet()) {
                    tar.file(e.getKey(), e.getValue());
                }
            }
            ArtefactStore.ArtefactMetadata metadata = handle.finish();
            LOG.log(System.Logger.Level.INFO, "[FGT_BACKUP] stored {0} files, {1} bytes", members.size(), metadata.plaintextBytes());
            return new BackupResult.Completed(metadata, "fortigate-configuration.tgz", Optional.empty(), Optional.empty());
        } catch (IOException e) {
            try {
                handle.close();
            } catch (IOException ignored) {
                // best effort
            }
            return new BackupResult.ArtefactStoreFailed("bundle could not be stored: " + e.getClass().getSimpleName());
        }
    }
}
