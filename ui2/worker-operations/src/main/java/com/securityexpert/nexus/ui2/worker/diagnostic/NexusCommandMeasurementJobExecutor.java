package com.securityexpert.nexus.ui2.worker.diagnostic;

import java.io.IOException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.function.LongSupplier;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.capability.GateRegistryPort;
import com.securityexpert.nexus.ui2.capability.GateResolution;
import com.securityexpert.nexus.ui2.jobs.admission.TopologyMeasurementTargets;
import com.securityexpert.nexus.ui2.jobs.JobState;
import com.securityexpert.nexus.ui2.jobs.diagnostic.NexusCommandMeasurement;
import com.securityexpert.nexus.ui2.jobs.diagnostic.NexusCommandMeasurement.Row;
import com.securityexpert.nexus.ui2.jobs.lease.JobLeaseRepository;
import com.securityexpert.nexus.ui2.jobs.stepattempt.JobStepAttemptRepository;
import com.securityexpert.nexus.ui2.jobs.transport.ConnectResult;
import com.securityexpert.nexus.ui2.jobs.transport.ConnectSpec;
import com.securityexpert.nexus.ui2.jobs.transport.ConnectionTarget;
import com.securityexpert.nexus.ui2.jobs.transport.DeviceTransport;
import com.securityexpert.nexus.ui2.jobs.transport.ExecSpec;
import com.securityexpert.nexus.ui2.jobs.transport.LineSink;
import com.securityexpert.nexus.ui2.jobs.transport.StreamedInteractiveResult;
import com.securityexpert.nexus.ui2.jobs.transport.TransportSession;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRecord;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.diagnostic.SystemLogMeasurementRepository;
import com.securityexpert.nexus.ui2.worker.transport.ssh.PersistedManagementEndpointTrustResolver;

/**
 * The {@code nexus_command_measurement} job (PO 2026-12-16; docs/design/NEXUS_COMMAND_GATE_PROPOSAL_2026_12_16.md sections 1-3):
 * one security_admin-started measurement of the enabled Nexus rows on one Cisco NX-OS switch, over the existing trusted SSH
 * transport and the persistent interactive shell, exactly like the ASA collectors:
 *
 * <ul>
 *   <li><b>Before any session opens</b>: the device is an enabled {@code cisco_nxos} gateway, enrolled or {@code DRAFT} (PO
 *       2026-12-23, {@link TopologyMeasurementTargets}; the job never enrolls it), with an SSH endpoint, the
 *       server setting {@value NexusCommandMeasurement#ALLOWED_SETTING} enables at least one row, and every enabled row resolves
 *       to its own MEASUREMENT_ONLY gate. Otherwise the job is rejected and nothing is contacted.</li>
 *   <li>One session per device per job; the enabled rows in the approved issue order, each sent once (no retry, a recorded
 *       attempt is never replayed), each resolved again right before it is sent and ledgered like every device step.</li>
 *   <li>No terminal setting is changed: the {@code --More--} pager prompt is answered with a space by the shell.</li>
 *   <li>The answer is held in memory only (bounded at {@value #MAX_HELD_CHARS} characters), turned into the
 *       {@link NexusMeasurementProjection} and dropped. The streaming shell path writes neither the answer to the job
 *       transcript nor any device text to a log line; only the projection is stored ({@code system_log_measurement}, vendor
 *       {@code cisco_nxos}, source = the row's gate id). No parsing into inventory.</li>
 *   <li>A timeout, a refusal, an empty or an unreadable answer ends that row with its outcome; the session continues with the next row.
 *       A lost session stops the job; the rows not sent are recorded as {@code NOT_SENT}.</li>
 * </ul>
 */
public final class NexusCommandMeasurementJobExecutor {
    static final String ACTOR = "system:worker";
    /** The in-memory bound of one held answer; above it the shell is interrupted and the row is {@code CHANNEL_FAILED}. */
    static final int MAX_HELD_CHARS = 16 * 1024 * 1024;

    private final JobLeaseRepository leases;
    private final JobStepAttemptRepository attempts;
    private final DeviceRepository devices;
    private final DeviceTransport ssh;
    private final GateRegistryPort gates;
    private final SystemLogMeasurementRepository measurements;
    private final NexusCommandMeasurement.Settings settings;
    private final LongSupplier nanoClock;
    private final ObjectMapper json = new ObjectMapper();

    public NexusCommandMeasurementJobExecutor(JobLeaseRepository leases, JobStepAttemptRepository attempts, DeviceRepository devices,
            DeviceTransport ssh, GateRegistryPort gates, SystemLogMeasurementRepository measurements,
            NexusCommandMeasurement.Settings settings) {
        this(leases, attempts, devices, ssh, gates, measurements, settings, System::nanoTime);
    }

    NexusCommandMeasurementJobExecutor(JobLeaseRepository leases, JobStepAttemptRepository attempts, DeviceRepository devices,
            DeviceTransport ssh, GateRegistryPort gates, SystemLogMeasurementRepository measurements,
            NexusCommandMeasurement.Settings settings, LongSupplier nanoClock) {
        this.leases = leases; this.attempts = attempts; this.devices = devices; this.ssh = ssh; this.gates = gates;
        this.measurements = measurements; this.settings = settings; this.nanoClock = nanoClock;
    }

    /** A step the job could not record, a withdrawn gate or a lost lease: the job stops; nothing further is sent. */
    private static final class Abort extends RuntimeException {
        final JobState state; final String code;
        Abort(JobState state, String code) { super(code, null, false, false); this.state = state; this.code = code; }
    }

    /** The bounded in-memory holder of one answer; never logged, never stored. */
    private static final class Held implements LineSink {
        private final StringBuilder text = new StringBuilder();
        boolean overBound;

        @Override public void line(String line) throws IOException {
            if (text.length() + line.length() + 1 > MAX_HELD_CHARS) {
                overBound = true;
                throw new IOException("OUTPUT_OVER_BOUND");
            }
            if (text.length() > 0) text.append('\n');
            text.append(line);
        }

        String text() { return text.toString(); }
        void discard() { text.setLength(0); text.trimToSize(); }
    }

    public void execute(String jobId, long epoch, String deviceId, String host, int port, String credentialRef) {
        Optional<DeviceRecord> device = devices.find(deviceId);
        var endpoint = devices.findEndpointByDeviceId(deviceId)
                .filter(e -> deviceId.equals(e.deviceId()) && "ssh_exec".equals(e.transportKind()));
        if (device.isEmpty() || !TopologyMeasurementTargets.permits(NexusCommandMeasurement.CAPABILITY, device.get().vendorHint(),
                device.get().enrollmentState(), device.get().disabled()) || !NexusCommandMeasurement.VENDOR.equals(device.get().vendorHint())
                || !"gateway".equals(device.get().role()) || endpoint.isEmpty() || measurements == null || settings == null
                || host == null || credentialRef == null) {
            reject(jobId, epoch, "NEXUS_MEASUREMENT_UNAVAILABLE");
            return;
        }
        // The per-row server setting is checked before the session opens: off (the default) means no contact at all.
        List<Row> rows = settings.allowedRows();
        if (rows.isEmpty()) {
            reject(jobId, epoch, settings.allowedSettingInvalid() ? "NEXUS_MEASUREMENT_SETTING_INVALID" : "NEXUS_MEASUREMENT_NOT_ALLOWED");
            return;
        }
        for (Row row : rows) {
            if (NexusCommandMeasurement.issuable(row.literal(), settings, gates).isEmpty()) {
                reject(jobId, epoch, "NEXUS_MEASUREMENT_GATE_NOT_KNOWN");
                return;
            }
        }
        if (!leases.transitionState(jobId, epoch, JobState.CLAIMED, JobState.EXECUTING, ACTOR, "nexus_measurement_start")) return;
        TransportSession session = null;
        List<Row> pending = new ArrayList<>(rows);
        try {
            if (!attempts.findByJobAndStep(jobId, 0).isEmpty()) throw new Abort(JobState.OUTCOME_UNKNOWN, "PRIOR_ATTEMPT_NOT_REPLAYED");
            var connected = ssh.connect(new ConnectionTarget(UUID.randomUUID().toString(), host, port),
                    new ConnectSpec(credentialRef, PersistedManagementEndpointTrustResolver.scopeRef(host, port), Optional.empty()),
                    Duration.ofSeconds(30));
            if (!(connected instanceof ConnectResult.Authenticated authenticated)) {
                String reason = connectReason(connected);
                recordNotSent(jobId, epoch, deviceId, pending, reason);
                finish(jobId, epoch, JobState.FAILED, reason);
                return;
            }
            session = authenticated.session();
            String stopReason = null;
            int step = 0;
            for (Row row : rows) {
                StreamedInteractiveResult.Kind kind = measure(jobId, epoch, deviceId, session, row, step++);
                pending.remove(row);
                if (kind == StreamedInteractiveResult.Kind.SESSION_LOST || kind == StreamedInteractiveResult.Kind.NOT_SENT) {
                    stopReason = "SESSION_LOST";
                    break;
                }
            }
            if (stopReason != null) {
                recordNotSent(jobId, epoch, deviceId, pending, stopReason);
                finish(jobId, epoch, JobState.FAILED, stopReason);
            } else {
                finish(jobId, epoch, JobState.COMPLETED, "NEXUS_MEASUREMENT_RECORDED");
            }
        } catch (Abort abort) {
            try {
                if (abort.state == JobState.FAILED) recordNotSent(jobId, epoch, deviceId, pending, abort.code);
            } catch (RuntimeException notRecorded) {
                // the job ends with the abort code either way
            }
            finish(jobId, epoch, abort.state, abort.code);
        } catch (Exception failure) {
            com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime.rethrow(failure);
            finish(jobId, epoch, JobState.OUTCOME_UNKNOWN, "NEXUS_MEASUREMENT_OUTCOME_UNCERTAIN");
        } finally {
            if (session != null) ssh.disconnect(session);
        }
    }

    /**
     * Why the session did not open, as one closed code (PO 2026-12-23). The transport's own text is never passed on, so
     * no address, user or library message reaches the row or the job; anything else stays {@code CONNECTION_FAILED}.
     */
    static String connectReason(ConnectResult result) {
        return switch (result) {
            case ConnectResult.HostKeyRejected rejected -> switch (rejected.reason()) {
                case "TRUST_ENTRY_MISSING" -> "TRUST_ENTRY_MISSING";
                case "TRUST_ENROLLMENT_FAILED" -> "HOST_KEY_NOT_RECORDED";
                case "HOST_KEY_MISMATCH" -> "HOST_KEY_MISMATCH";
                default -> rejected.reason().startsWith("host_key_mismatch") ? "HOST_KEY_MISMATCH" : "HOST_KEY_REJECTED";
            };
            case ConnectResult.AuthenticationFailed failed ->
                    "AUTH_FAILED".equals(failed.reason()) ? "AUTH_FAILED" : "CONNECTION_FAILED";
            case ConnectResult.TimedOut timedOut ->
                    "TCP_CONNECT_FAILED".equals(timedOut.reason()) ? "TCP_CONNECT_FAILED" : "SSH_CONNECT_TIMEOUT";
            case ConnectResult.ConnectionClosed closed -> closed.reason();
            case ConnectResult.Authenticated ignored -> "CONNECTION_FAILED";
        };
    }

    /** One row: gate again, ledger, one send, projection, discard. Returns how the shell ended the command. */
    private StreamedInteractiveResult.Kind measure(String jobId, long epoch, String deviceId, TransportSession session, Row row,
            int step) {
        GateResolution.Known gate = NexusCommandMeasurement.issuable(row.literal(), settings, gates)
                .orElseThrow(() -> new Abort(JobState.FAILED, "GATE_NOT_KNOWN"));
        if (!attempts.findByJobAndStep(jobId, step).isEmpty()) throw new Abort(JobState.OUTCOME_UNKNOWN, "PRIOR_ATTEMPT_NOT_REPLAYED");
        String attempt = attempts.insertPreContact(jobId, epoch, step, gate.gateId(), "read", 1);
        if (attempt == null || !attempts.markBoundaryCrossed(attempt, epoch))
            throw new Abort(JobState.OUTCOME_UNKNOWN, "PRE_CONTACT_UNCERTAIN");
        Held held = new Held();
        long started = nanoClock.getAsLong();
        StreamedInteractiveResult result = ssh.execInteractiveStreaming(session, new ExecSpec(row.literal()),
                Duration.ofSeconds(gate.timeoutS()), NexusCommandMeasurement.PAGER_MARKER, held);
        long elapsedMs = Duration.ofNanos(Math.max(0L, nanoClock.getAsLong() - started)).toMillis();
        if (result == null) result = new StreamedInteractiveResult(StreamedInteractiveResult.Kind.NOT_SENT, 0, 0, 0);
        Map<String, Object> projection;
        try {
            projection = NexusMeasurementProjection.project(row, result, held.text(), elapsedMs,
                    settings.identityDigest(deviceId, row));
        } finally {
            held.discard();
        }
        if (held.overBound) projection.put("reason", "OUTPUT_OVER_BOUND");
        String outcome = String.valueOf(projection.get("outcome"));
        boolean ok = NexusMeasurementProjection.Outcome.OK.name().equals(outcome);
        if (!attempts.writeOutcome(attempt, epoch, ok ? "MATCHED" : "EXPECTATION_UNMET", ok ? null : outcome, ok,
                result.bytes(), result.lines(), null))
            throw new Abort(JobState.OUTCOME_UNKNOWN, "ATTEMPT_RECORD_FAILED");
        record(jobId, epoch, deviceId, row, projection);
        return result.kind();
    }

    private void recordNotSent(String jobId, long epoch, String deviceId, List<Row> rows, String reason) {
        for (Row row : List.copyOf(rows)) record(jobId, epoch, deviceId, row, NexusMeasurementProjection.notSent(row, reason));
    }

    private void record(String jobId, long epoch, String deviceId, Row row, Map<String, Object> projection) {
        String text;
        try {
            text = json.writeValueAsString(new LinkedHashMap<>(projection));
        } catch (Exception unwritable) {
            throw new Abort(JobState.OUTCOME_UNKNOWN, "MEASUREMENT_NOT_RECORDED");
        }
        if (!measurements.record(jobId, epoch, deviceId, NexusCommandMeasurement.VENDOR, row.source(), text))
            throw new Abort(JobState.OUTCOME_UNKNOWN, "MEASUREMENT_NOT_RECORDED");
    }

    private void reject(String jobId, long epoch, String code) {
        leases.transitionState(jobId, epoch, JobState.CLAIMED, JobState.REJECTED, ACTOR, "nexus_measurement_claim_check", code);
    }

    private void finish(String jobId, long epoch, JobState state, String reason) {
        leases.transitionState(jobId, epoch, JobState.EXECUTING, state, ACTOR, "nexus_measurement_finished", reason);
    }
}
