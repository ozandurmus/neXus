package com.securityexpert.nexus.ui2.worker.failover;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import com.securityexpert.nexus.ui2.capability.GateResolution;
import com.securityexpert.nexus.ui2.jobs.stepattempt.JobStepAttemptRepository;
import com.securityexpert.nexus.ui2.jobs.transport.ConnectResult;
import com.securityexpert.nexus.ui2.jobs.transport.ConnectSpec;
import com.securityexpert.nexus.ui2.jobs.transport.ConnectionTarget;
import com.securityexpert.nexus.ui2.jobs.transport.DeviceTransport;
import com.securityexpert.nexus.ui2.jobs.transport.ExecResult;
import com.securityexpert.nexus.ui2.jobs.transport.ExecSpec;
import com.securityexpert.nexus.ui2.jobs.transport.TransportSession;
import com.securityexpert.nexus.ui2.persistence.failover.JooqCpFailoverRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.worker.backup.fortinet.FortiGatePlan;
import com.securityexpert.nexus.ui2.worker.failover.FgtFailoverChecks.Observation;
import com.securityexpert.nexus.ui2.worker.failover.FgtFailoverJobExecutor.Read;
import com.securityexpert.nexus.ui2.worker.transport.ssh.PersistedManagementEndpointTrustResolver;

/**
 * The FortiGate failover reads of one run, shared by the readiness executor ({@link FgtFailoverJobExecutor}) and the
 * execution executor ({@link FgtFailoverExecutionJobExecutor}): one trusted SSH session on the enrolled address, the
 * approved reads one at a time through their gate rows, each with its pre-contact attempt record, and the context moves.
 * This class sends reads and context moves only; it has no write path.
 *
 * <p>Amendment A1 (two-member pair on per-unit addresses): one reader serves both members of a job. {@link #connect(String,
 * String)} and {@link #collect(String, String, Map, boolean)} name the member whose own endpoint is used; the step index of
 * the job's attempt records stays one shared sequence, so the two members' reads never collide on an index.
 */
final class FgtReader {
    private static final System.Logger LOG = System.getLogger(FgtReader.class.getName());
    private static final Duration CONNECT = Duration.ofSeconds(30);
    private static final Duration READ_CAP = Duration.ofSeconds(30);
    private static final int MAX_OUTPUT_CHARS = 262144;
    /** The inventory's own bound on VDOMs per unit; the rest are counted as unread, never skipped silently. */
    private static final int MAX_VDOMS = 64;

    /** A stop with a reason code; the executors turn it into their own terminal state. */
    static final class Stop extends RuntimeException {
        final String code;
        Stop(String code) { super(code); this.code = code; }
    }

    private final JooqCpFailoverRepository store;
    private final DeviceRepository devices;
    private final JobStepAttemptRepository attempts;
    private final DeviceTransport ssh;
    private final FgtFailoverJobExecutor.Pause pause;
    private final Duration commandPause;
    private final String jobId, runId, deviceId;
    private final long epoch;
    private int commandIndex, sent;
    private final java.util.Set<Read> shapeLogged = new java.util.HashSet<>();

    FgtReader(JooqCpFailoverRepository store, DeviceRepository devices, JobStepAttemptRepository attempts, DeviceTransport ssh,
            FgtFailoverJobExecutor.Pause pause, Duration commandPause, String jobId, String runId, String deviceId, long epoch) {
        this.store = store; this.devices = devices; this.attempts = attempts; this.ssh = ssh; this.pause = pause;
        this.commandPause = commandPause; this.jobId = jobId; this.runId = runId; this.deviceId = deviceId; this.epoch = epoch;
    }

    /** The step index the next recorded command of this job takes (reads and the write share one sequence). */
    int nextIndex() { return commandIndex++; }

    /** One trusted SSH session on the enrolled address of the unit; TRUSTED_CONNECTION_REQUIRED when it cannot be opened. */
    TransportSession connect(String credentialRef) {
        return connect(deviceId, credentialRef);
    }

    /** One trusted SSH session on the named member's own enrolled address (its own endpoint and host key). */
    TransportSession connect(String member, String credentialRef) {
        var endpoint = devices.findEndpointByDeviceId(member)
            .filter(e -> member.equals(e.deviceId()) && "ssh_exec".equalsIgnoreCase(e.transportKind()))
            .orElseThrow(() -> new Stop("ENDPOINT_MISSING"));
        String host = com.securityexpert.nexus.ui2.persistence.runtime.EndpointAddress.host(endpoint.addressRef());
        int port = com.securityexpert.nexus.ui2.persistence.runtime.EndpointAddress.port(endpoint.addressRef(), 22);
        var connected = ssh.connect(new ConnectionTarget(endpoint.endpointId(), host, port),
            new ConnectSpec(credentialRef, PersistedManagementEndpointTrustResolver.scopeRef(host, port), Optional.empty()), CONNECT);
        if (!(connected instanceof ConnectResult.Authenticated auth)) throw new Stop("TRUSTED_CONNECTION_REQUIRED");
        return auth.session();
    }

    void disconnect(TransportSession session) {
        if (session != null) ssh.disconnect(session);
    }

    /** The whole read battery of a readiness run (or of an execution's pre- and post-check) on one fresh session. */
    Observation collect(String credentialRef, Map<Read, GateResolution.Known> approved, boolean movesOk) throws InterruptedException {
        return collect(deviceId, credentialRef, approved, movesOk);
    }

    /** The whole read battery on one fresh session to the named member's own address. */
    Observation collect(String member, String credentialRef, Map<Read, GateResolution.Known> approved, boolean movesOk)
            throws InterruptedException {
        TransportSession session = connect(member, credentialRef);
        boolean moved = false;
        try {
            Optional<String> status = Optional.empty();
            boolean multiVdom = false;
            if (approved.containsKey(Read.STATUS)) {
                status = read(session, approved.get(Read.STATUS), Read.STATUS).filter(o -> o.contains("Version:"));
                if (status.isEmpty() && movesOk) {
                    // The approved retry of this row: once inside the global context when refused at the top level.
                    move(session, FortiGatePlan.CONFIG_GLOBAL);
                    status = read(session, approved.get(Read.STATUS), Read.STATUS).filter(o -> o.contains("Version:"));
                    move(session, FortiGatePlan.END);
                    multiVdom = status.isPresent();
                }
            }
            var parsedStatus = FortiGatePlan.parseStatus(status.orElse(null));
            multiVdom = multiVdom || parsedStatus.multiVdom();
            boolean enterGlobal = multiVdom;
            if (enterGlobal && !movesOk) {
                // VDOMs are on and the context moves are not approved: the global reads cannot be asked.
                return observation(null, null, null, null, null, status, parsedStatus, null, false);
            }
            if (enterGlobal) { move(session, FortiGatePlan.CONFIG_GLOBAL); moved = true; }
            Optional<String> ha = approved.containsKey(Read.HA_STATUS) ? read(session, approved.get(Read.HA_STATUS), Read.HA_STATUS) : Optional.empty();
            Optional<String> config = approved.containsKey(Read.HA_CONFIG) ? read(session, approved.get(Read.HA_CONFIG), Read.HA_CONFIG) : Optional.empty();
            Optional<String> sums = approved.containsKey(Read.CHECKSUM) ? read(session, approved.get(Read.CHECKSUM), Read.CHECKSUM) : Optional.empty();
            Optional<String> dump = approved.containsKey(Read.DUMP) ? read(session, approved.get(Read.DUMP), Read.DUMP) : Optional.empty();
            Optional<String> flag = approved.containsKey(Read.FLAG) ? read(session, approved.get(Read.FLAG), Read.FLAG) : Optional.empty();
            Optional<String> performance = approved.containsKey(Read.PERFORMANCE) ? read(session, approved.get(Read.PERFORMANCE), Read.PERFORMANCE) : Optional.empty();
            var performanceParsed = FgtFailoverChecks.parsePerformance(performance.orElse(null));
            logShape(Read.PERFORMANCE, performance, approved.containsKey(Read.PERFORMANCE) && performanceParsed.bytesPerSecond() == null);
            Integer arpEntries = null;
            Map<String, Integer> arpByVdom = null;
            if (!enterGlobal) {
                Optional<String> arp = approved.containsKey(Read.ARP) ? read(session, approved.get(Read.ARP), Read.ARP) : Optional.empty();
                arpEntries = FgtFailoverChecks.arpEntries(arp.orElse(null));
                logShape(Read.ARP, arp, approved.containsKey(Read.ARP) && arpEntries == null);
            } else if (approved.containsKey(Read.ARP) && approved.containsKey(Read.INTERFACES)) {
                // Multi-VDOM: list the VDOMs from the global context, leave it, then read the ARP table inside each VDOM.
                Optional<String> listing = read(session, approved.get(Read.INTERFACES), Read.INTERFACES);
                var vdoms = vdomNames(listing.orElse(null));
                logShape(Read.INTERFACES, listing, vdoms.isEmpty());
                move(session, FortiGatePlan.END);
                moved = false;
                arpByVdom = new java.util.LinkedHashMap<>();
                int ordinal = 0;
                for (String vdom : vdoms) {
                    String label = String.valueOf(++ordinal);
                    arpByVdom.put(label, ordinal > MAX_VDOMS ? null : vdomArp(session, approved.get(Read.ARP), vdom));
                }
                int sum = 0;
                boolean complete = !arpByVdom.isEmpty();
                for (Integer count : arpByVdom.values()) { if (count == null) complete = false; else sum += count; }
                arpEntries = complete ? sum : null;
            }
            var reading = new TrafficArpCheck.Reading(performanceParsed.bytesPerSecond(), arpEntries, performanceParsed.averageSessions(),
                arpByVdom, enterGlobal ? "BOX" : null);
            var haParsed = FgtFailoverChecks.parseHaStatus(ha.orElse(null));
            var configParsed = FgtFailoverChecks.parseHaConfig(config.orElse(null));
            var sumsParsed = FgtFailoverChecks.parseChecksums(sums.orElse(null));
            var dumpParsed = FgtFailoverChecks.parseUptimes(dump.orElse(null));
            var flagParsed = FgtFailoverChecks.parseFlag(flag.orElse(null));
            logShape(Read.STATUS, status, !parsedStatus.model().isPresent());
            logShape(Read.HA_STATUS, ha, !haParsed.recognised());
            logShape(Read.HA_CONFIG, config, !configParsed.recognised());
            logShape(Read.CHECKSUM, sums, !sumsParsed.recognised());
            logShape(Read.DUMP, dump, !dumpParsed.recognised());
            logShape(Read.FLAG, flag, flagParsed == FgtFailoverChecks.Flag.UNRECOGNISED);
            return observation(ha.isPresent() ? haParsed : null, config.isPresent() ? configParsed : null,
                sums.isPresent() ? sumsParsed : null, dump.isPresent() ? dumpParsed : null,
                flag.isPresent() ? flagParsed : null, status, parsedStatus, reading, multiVdom);
        } finally {
            try { if (moved) move(session, FortiGatePlan.END); }
            finally { ssh.disconnect(session); }
        }
    }

    /** Whether the unit of the last {@link #collect} runs VDOMs (HA commands then go in the global context). */
    private boolean lastMultiVdom;
    boolean lastMultiVdom() { return lastMultiVdom; }

    private Observation observation(FgtFailoverChecks.HaStatus ha, FgtFailoverChecks.HaConfig config,
            FgtFailoverChecks.Checksums sums, FgtFailoverChecks.Uptimes dump, FgtFailoverChecks.Flag flag,
            Optional<String> status, FortiGatePlan.Status parsed, TrafficArpCheck.Reading traffic, boolean multiVdom) {
        lastMultiVdom = multiVdom;
        return new Observation(ha, config, sums, dump, flag, FgtFailoverChecks.systemTime(status.orElse(null)),
            parsed.serial(), parsed.version().isPresent(), traffic);
    }

    /**
     * The VDOM names of {@code show system interface} (the inventory's own enumeration), sorted so that the ordinal given to a
     * VDOM does not depend on the order the device printed its interfaces. A name outside FortiOS's own rules
     * ({@link FortiGatePlan#validVdom}) can not be put in "edit": it stays in the list and is counted as a VDOM that
     * could not be read, so the count of VDOMs stays true.
     */
    private static List<String> vdomNames(String listing) {
        java.util.Set<String> names = new java.util.TreeSet<>();
        for (FortiGatePlan.Iface iface : FortiGatePlan.parseInterfaces(listing)) names.add(iface.vdom());
        return new ArrayList<>(names);
    }

    /** One VDOM's ARP count: "config vdom", "edit <vdom>", the read, "end". Null (unread) when a move or the read fails. */
    private Integer vdomArp(TransportSession session, GateResolution.Known gate, String vdom) throws InterruptedException {
        if (!FortiGatePlan.validVdom(vdom)) return null;
        boolean entered = false;
        try {
            entered = moveChecked(session, FortiGatePlan.CONFIG_VDOM) && moveChecked(session, FortiGatePlan.editVdom(vdom));
            if (!entered) return null;
            Optional<String> arp = read(session, gate, Read.ARP);
            Integer count = FgtFailoverChecks.arpEntries(arp.orElse(null));
            logShape(Read.ARP, arp, count == null);
            return count;
        } finally {
            move(session, FortiGatePlan.END);
        }
    }

    /** A context move whose refusal is known: false when the shell answered with an error. */
    boolean moveChecked(TransportSession session, String command) {
        ExecResult result = com.securityexpert.nexus.ui2.worker.transcript.JobTranscriptScope.withoutRecording(
            () -> ssh.execInteractive(session, new ExecSpec(command, true), Duration.ofSeconds(30)));
        // A context move normally answers only with the new prompt, or with nothing at all: empty output is success. The SSH
        // transport reports a prompt that came back with no text as ChannelFailed("empty output") (seen live 2026-11-17).
        if (result instanceof ExecResult.ChannelFailed failed && "empty output".equals(failed.reason())) return true;
        return result instanceof ExecResult.Completed completed
            && (completed.output() == null || completed.output().isBlank() || !FortiGatePlan.isCliError(completed.output()));
    }

    /** A context move ("config global", "end"): the answer is the new prompt; it is never a read and never recorded. */
    void move(TransportSession session, String command) {
        com.securityexpert.nexus.ui2.worker.transcript.JobTranscriptScope.withoutRecording(
            () -> ssh.execInteractive(session, new ExecSpec(command, true), Duration.ofSeconds(30)));
    }

    /** One approved read: a pause, the attempt ledger, the send (never recorded in the job transcript), no retry. */
    Optional<String> read(TransportSession session, GateResolution.Known gate, Read read) throws InterruptedException {
        if (sent++ > 0 && !commandPause.isZero()) pause.sleep(commandPause);
        if (!attempts.findByJobAndStep(jobId, commandIndex).isEmpty()) throw new Stop("PRIOR_ATTEMPT_NOT_REPLAYED");
        String attempt = attempts.insertPreContact(jobId, epoch, commandIndex++, gate.gateId(), gate.actionClass().id(), 1);
        if (attempt == null) throw new Stop("PRE_CONTACT_RECORD_FAILED");
        if (!attempts.markBoundaryCrossed(attempt, epoch)) throw new Stop("PRE_CONTACT_UNCERTAIN");
        store.command(runId, gate.gateId());
        Duration timeout = read != Read.INTERFACES && Duration.ofSeconds(gate.timeoutS()).compareTo(READ_CAP) > 0 ? READ_CAP : Duration.ofSeconds(gate.timeoutS());
        ExecResult result = com.securityexpert.nexus.ui2.worker.transcript.JobTranscriptScope.withoutRecording(
            () -> ssh.execInteractive(session, new ExecSpec(read.command, true), timeout));
        if (!(result instanceof ExecResult.Completed completed) || FortiGatePlan.isCliError(completed.output())
                || completed.output() == null || completed.output().length() > MAX_OUTPUT_CHARS) {
            attempts.writeOutcome(attempt, epoch, "FAILED", "COMMAND_UNAVAILABLE", false, null, null, null);
            return Optional.empty();
        }
        if (!attempts.writeOutcome(attempt, epoch, "MATCHED", null, true, null, null, null))
            throw new Stop("ATTEMPT_RECORD_FAILED");
        return Optional.of(FgtFailoverJobExecutor.stripEcho(completed.output(), read.command));
    }

    void logShape(Read read, Optional<String> answer, boolean unparsed) {
        if (!unparsed || !shapeLogged.add(read)) return;
        String shape = answer.isEmpty() ? "[no answer]" : String.valueOf(FgtShape.shape(answer.get(), read.maxShapeLines));
        LOG.log(System.Logger.Level.INFO, "[READINESS_SHAPE] vendor=fortinet read={0} shape={1}", read.gateId, shape);
    }
}
