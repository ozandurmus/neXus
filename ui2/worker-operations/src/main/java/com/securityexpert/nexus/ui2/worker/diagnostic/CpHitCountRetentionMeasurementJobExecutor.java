package com.securityexpert.nexus.ui2.worker.diagnostic;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.function.LongSupplier;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.capability.GateRegistryPort;
import com.securityexpert.nexus.ui2.capability.GateResolution;
import com.securityexpert.nexus.ui2.jobs.JobState;
import com.securityexpert.nexus.ui2.jobs.diagnostic.CpHitCountRetentionMeasurement;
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
import com.securityexpert.nexus.ui2.worker.transcript.JobTranscriptScope;
import com.securityexpert.nexus.ui2.worker.transport.ssh.PersistedManagementEndpointTrustResolver;

/**
 * The {@code cp_hitcount_retention_measurement} job (PO approval 2026-12-16, poll answer B; decision record
 * PO_DECISION_RECORD_2026_12_16_PAN_CONFIG_LOG_BACKFILL_AND_CP_RETENTION_MEASUREMENT.md D5/D6; gate proposal
 * CP_HITCOUNT_RETENTION_READ_COMMAND_GATE_PROPOSAL_2026_12_16.md sections 2-3): ONE read-only command, at most {@value CpHitCountRetentionMeasurement#MAX_ATTEMPTS} times in total (each further attempt only after readable non-OK prior attempts, PO 2026-12-18 and 2026-12-22), on ONE domain of one
 * Check Point Multi-Domain management server, over the existing trusted SSH transport and the management credential of the
 * policy collection.
 *
 * <ul>
 *   <li><b>Before any session opens</b>: the device is an enrolled, enabled {@code check_point} management server with an SSH
 *       endpoint, the server setting {@value CpHitCountRetentionMeasurement#DOMAIN_SETTING} names exactly the domain id of the
 *       job, at most {@value CpHitCountRetentionMeasurement#MAX_ATTEMPTS} attempts are ever recorded and each further attempt runs only when every prior recorded attempt was non-OK (PO 2026-12-16 once, widened by the
 *       PO 2026-12-18 and 2026-12-22 addenda to at most four attempts), and the MEASUREMENT_ONLY gate row resolves. Otherwise the
 *       job is rejected and nothing is contacted.</li>
 *   <li>One session, one command, no retry; the gate is resolved again right before the command is sent and the step is
 *       ledgered like every device step; a recorded attempt is never replayed.</li>
 *   <li>The answer is held in memory only, bounded to {@value CpHitCountRetentionMeasurement#MAX_BYTES} bytes, over the session's
 *       persistent interactive Expert PTY shell ({@link DeviceTransport#execInteractiveStreaming}, matching
 *       {@code CheckPointPolicyCollector}) inside {@link JobTranscriptScope#withoutRecording} so {@code mgmt_cli} has its login
 *       environment, PTY-merged stderr reaches the failure shape, and neither the command nor the answer enters any job transcript
 *       or log line. {@link CpHitCountRetentionProjection} reads the two {@code hit-count} values and drops everything else; the
 *       raw answer is wiped in {@code finally}. Only the projection is stored ({@code system_log_measurement}, vendor
 *       {@code check_point}, source = the gate id).</li>
 *   <li>Device text never reaches a reason code, a log line or an exception message.</li>
 * </ul>
 */
public final class CpHitCountRetentionMeasurementJobExecutor {
    static final String ACTOR = "system:worker";

    private final JobLeaseRepository leases;
    private final JobStepAttemptRepository attempts;
    private final DeviceRepository devices;
    private final DeviceTransport ssh;
    private final GateRegistryPort gates;
    private final SystemLogMeasurementRepository measurements;
    private final CpHitCountRetentionMeasurement.Settings settings;
    private final LongSupplier nanoClock;
    private final ObjectMapper json = new ObjectMapper();

    public CpHitCountRetentionMeasurementJobExecutor(JobLeaseRepository leases, JobStepAttemptRepository attempts,
            DeviceRepository devices, DeviceTransport ssh, GateRegistryPort gates, SystemLogMeasurementRepository measurements,
            CpHitCountRetentionMeasurement.Settings settings) {
        this(leases, attempts, devices, ssh, gates, measurements, settings, System::nanoTime);
    }

    CpHitCountRetentionMeasurementJobExecutor(JobLeaseRepository leases, JobStepAttemptRepository attempts,
            DeviceRepository devices, DeviceTransport ssh, GateRegistryPort gates, SystemLogMeasurementRepository measurements,
            CpHitCountRetentionMeasurement.Settings settings, LongSupplier nanoClock) {
        this.leases = leases; this.attempts = attempts; this.devices = devices; this.ssh = ssh; this.gates = gates;
        this.measurements = measurements; this.settings = settings; this.nanoClock = nanoClock;
    }

    /** A step the job could not record or a lease it lost: the job stops; nothing further is sent. */
    private static final class Abort extends RuntimeException {
        final JobState state; final String code;
        Abort(JobState state, String code) { super(code, null, false, false); this.state = state; this.code = code; }
    }

    /** The domain is never carried by the job: it is the one id the server setting names (the typed intent is the device only). */
    public void execute(String jobId, long epoch, String deviceId, String host, int port, String credentialRef) {
        Optional<DeviceRecord> device = devices.find(deviceId);
        var endpoint = devices.findEndpointByDeviceId(deviceId)
                .filter(e -> deviceId.equals(e.deviceId()) && "ssh_exec".equals(e.transportKind()));
        if (device.isEmpty() || !device.get().permitsReadCollection()
                || !CpHitCountRetentionMeasurement.VENDOR.equals(device.get().vendorHint())
                || !"management_server".equals(device.get().role()) || endpoint.isEmpty() || measurements == null
                || settings == null || host == null || credentialRef == null) {
            reject(jobId, epoch, "CP_RETENTION_MEASUREMENT_UNAVAILABLE");
            return;
        }
        if (settings.allowedDomain().isEmpty()) {
            reject(jobId, epoch, settings.invalid() ? "CP_RETENTION_MEASUREMENT_SETTING_INVALID" : "CP_RETENTION_MEASUREMENT_NOT_ALLOWED");
            return;
        }
        String domainId = settings.allowedDomain().get();
        Optional<String> command = CpHitCountRetentionMeasurement.command(domainId);
        if (command.isEmpty() || CpHitCountRetentionMeasurement.issuable(domainId, settings, gates).isEmpty()) {
            reject(jobId, epoch, "CP_RETENTION_MEASUREMENT_GATE_NOT_KNOWN");
            return;
        }
        // At most MAX_ATTEMPTS attempts in total, each further attempt only when every prior recorded attempt was non-OK (PO 2026-12-18 and 2026-12-22 addenda);
        // a job that sent nothing records nothing and uses up nothing.
        Optional<String> spent = attemptsSpent();
        if (spent.isPresent()) {
            reject(jobId, epoch, spent.get());
            return;
        }
        if (!leases.transitionState(jobId, epoch, JobState.CLAIMED, JobState.EXECUTING, ACTOR, "cp_retention_measurement_start")) return;
        TransportSession session = null;
        try {
            if (!attempts.findByJobAndStep(jobId, 0).isEmpty()) throw new Abort(JobState.OUTCOME_UNKNOWN, "PRIOR_ATTEMPT_NOT_REPLAYED");
            var connected = JobTranscriptScope.withoutRecording(() -> ssh.connect(
                    new ConnectionTarget(UUID.randomUUID().toString(), host, port),
                    new ConnectSpec(credentialRef, PersistedManagementEndpointTrustResolver.scopeRef(host, port), Optional.empty()),
                    Duration.ofSeconds(30)));
            if (!(connected instanceof ConnectResult.Authenticated authenticated)) {
                finish(jobId, epoch, JobState.FAILED, "CONNECTION_FAILED"); // nothing was sent: the measurement is not used up
                return;
            }
            session = authenticated.session();
            Map<String, Object> projection = measure(jobId, epoch, session, domainId, command.get());
            record(jobId, epoch, deviceId, projection);
            finish(jobId, epoch, JobState.COMPLETED, "CP_RETENTION_MEASUREMENT_RECORDED");
        } catch (Abort abort) {
            finish(jobId, epoch, abort.state, abort.code);
        } catch (Exception failure) {
            com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime.rethrow(failure);
            finish(jobId, epoch, JobState.OUTCOME_UNKNOWN, "CP_RETENTION_MEASUREMENT_OUTCOME_UNCERTAIN");
        } finally {
            if (session != null) {
                TransportSession open = session;
                JobTranscriptScope.withoutRecording(() -> {
                    ssh.disconnect(open);
                    return null;
                });
            }
        }
    }

    /** The one send: gate again, ledger, interactive Expert PTY shell exec (bounded, transcript-free), projection, discard. */
    private Map<String, Object> measure(String jobId, long epoch, TransportSession session, String domainId, String command) {
        GateResolution.Known gate = CpHitCountRetentionMeasurement.issuable(domainId, settings, gates)
                .orElseThrow(() -> new Abort(JobState.FAILED, "GATE_NOT_KNOWN"));
        String attempt = attempts.insertPreContact(jobId, epoch, 0, gate.gateId(), "read", 1);
        if (attempt == null || !attempts.markBoundaryCrossed(attempt, epoch))
            throw new Abort(JobState.OUTCOME_UNKNOWN, "PRE_CONTACT_UNCERTAIN");
        Held held = new Held(CpHitCountRetentionMeasurement.MAX_BYTES);
        long started = nanoClock.getAsLong();
        Map<String, Object> projection;
        long bytes = 0;
        try {
            // Bare mgmt_cli requires the persistent interactive Expert PTY shell environment (matching CheckPointPolicyCollector),
            // never a bare non-PTY SSH exec channel; withoutRecording keeps command, counts and answer out of any job transcript.
            StreamedInteractiveResult result = JobTranscriptScope.withoutRecording(() -> ssh.execInteractiveStreaming(
                    session, new ExecSpec(command), Duration.ofSeconds(gate.timeoutS()), null, held));
            long elapsedMs = Duration.ofNanos(Math.max(0L, nanoClock.getAsLong() - started)).toMillis();
            if (held.overBound()) {
                bytes = held.bytes();
                projection = CpHitCountRetentionProjection.failed(CpHitCountRetentionProjection.Outcome.TRANSPORT_ERROR,
                        elapsedMs, bytes);
            } else if (result != null && (result.kind() == StreamedInteractiveResult.Kind.COMPLETED
                    || result.kind() == StreamedInteractiveResult.Kind.CLI_ERROR)) {
                String answer = held.text();
                bytes = held.bytes();
                int exitStatus = result.kind() == StreamedInteractiveResult.Kind.CLI_ERROR ? cliErrorExitStatus(answer) : 0;
                projection = bytes > CpHitCountRetentionMeasurement.MAX_BYTES
                        ? CpHitCountRetentionProjection.failed(CpHitCountRetentionProjection.Outcome.TRANSPORT_ERROR,
                                elapsedMs, bytes)
                        : CpHitCountRetentionProjection.project(answer, exitStatus, elapsedMs);
            } else if (result != null && result.kind() == StreamedInteractiveResult.Kind.TIMED_OUT) {
                projection = CpHitCountRetentionProjection.failed(CpHitCountRetentionProjection.Outcome.TIMEOUT, elapsedMs, 0);
            } else {
                projection = CpHitCountRetentionProjection.failed(CpHitCountRetentionProjection.Outcome.TRANSPORT_ERROR,
                        elapsedMs, 0);
            }
        } finally {
            held.discard();
        }
        String outcome = String.valueOf(projection.get("outcome"));
        boolean ok = CpHitCountRetentionProjection.Outcome.OK.name().equals(outcome);
        if (!attempts.writeOutcome(attempt, epoch, ok ? "MATCHED" : "EXPECTATION_UNMET", ok ? null : outcome, ok, bytes, null, null))
            throw new Abort(JobState.OUTCOME_UNKNOWN, "ATTEMPT_RECORD_FAILED");
        return projection;
    }

    /**
     * An interactive PTY shell reports CLI refusals via {@link StreamedInteractiveResult.Kind#CLI_ERROR} rather than a channel
     * exit code: treat that as exit status 1 unless the answer parses as a non-error JSON object whose own values happened to
     * match a CLI-error substring.
     */
    private int cliErrorExitStatus(String answer) {
        if (answer == null || answer.isBlank()) return 1;
        try {
            var root = json.readTree(answer);
            if (root != null && root.isObject() && !(root.has("code") && root.has("message") && !root.has("hit-count"))) {
                return 0;
            }
        } catch (Exception notJson) {
            // non-JSON CLI refusal: exit status 1
        }
        return 1;
    }

    /**
     * Bounded in-memory sink for {@link DeviceTransport#execInteractiveStreaming}: enforces {@code maxBytes} in UTF-8 as lines
     * arrive (throwing {@link IOException} so the transport interrupts the command, closes the shell and reports
     * {@link StreamedInteractiveResult.Kind#SINK_ABORTED}) and wipes its buffer in {@code finally}.
     */
    private static final class Held implements LineSink {
        private final int maxBytes;
        private StringBuilder text = new StringBuilder();
        private boolean hasLine;
        private long bytes;
        private boolean overBound;

        Held(int maxBytes) { this.maxBytes = maxBytes; }

        @Override
        public void line(String line) throws IOException {
            String piece = line == null ? "" : line;
            long add = piece.getBytes(StandardCharsets.UTF_8).length + (hasLine ? 1L : 0L);
            if (bytes + add > maxBytes) {
                bytes += add;
                overBound = true;
                throw new IOException("OUTPUT_OVER_BOUND");
            }
            if (hasLine) text.append('\n');
            text.append(piece);
            hasLine = true;
            bytes += add;
        }

        String text() { return text == null ? "" : text.toString(); }
        long bytes() { return bytes; }
        boolean overBound() { return overBound; }

        void discard() {
            if (text != null) {
                text.setLength(0);
                text = null;
            }
        }
    }

    private void record(String jobId, long epoch, String deviceId, Map<String, Object> projection) {
        String text;
        try {
            text = json.writeValueAsString(new LinkedHashMap<>(projection));
        } catch (Exception unwritable) {
            throw new Abort(JobState.OUTCOME_UNKNOWN, "MEASUREMENT_NOT_RECORDED");
        }
        if (!measurements.record(jobId, epoch, deviceId, CpHitCountRetentionMeasurement.VENDOR,
                CpHitCountRetentionMeasurement.SOURCE, text))
            throw new Abort(JobState.OUTCOME_UNKNOWN, "MEASUREMENT_NOT_RECORDED");
    }

    /**
     * Empty when one more attempt is allowed: no projection is recorded yet, or fewer than
     * {@link CpHitCountRetentionMeasurement#MAX_ATTEMPTS} are recorded and every one of their outcomes is a readable non-OK
     * token. {@value CpHitCountRetentionMeasurement#MAX_ATTEMPTS} recorded projections, any OK recorded outcome, or any recorded
     * projection whose outcome cannot be read (fail closed) refuse.
     */
    private Optional<String> attemptsSpent() {
        var recorded = measurements.list(Optional.empty(), Optional.of(CpHitCountRetentionMeasurement.VENDOR),
                Optional.of(CpHitCountRetentionMeasurement.SOURCE), CpHitCountRetentionMeasurement.MAX_ATTEMPTS);
        if (recorded == null) return Optional.of("CP_RETENTION_MEASUREMENT_ALREADY_RECORDED");
        if (recorded.isEmpty()) return Optional.empty();
        if (recorded.size() >= CpHitCountRetentionMeasurement.MAX_ATTEMPTS) return Optional.of("CP_RETENTION_MEASUREMENT_ATTEMPTS_USED");
        return recorded.stream().allMatch(this::recordedNonOk)
                ? Optional.empty()
                : Optional.of("CP_RETENTION_MEASUREMENT_ALREADY_RECORDED");
    }

    private boolean recordedNonOk(SystemLogMeasurementRepository.Measurement first) {
        String outcome;
        try {
            var summary = first == null || first.summaryJson() == null ? null : json.readTree(first.summaryJson());
            outcome = summary != null && summary.path("outcome").isTextual() ? summary.path("outcome").textValue() : null;
        } catch (Exception unreadable) {
            return false; // the stored summary is never quoted
        }
        if (outcome == null || CpHitCountRetentionProjection.Outcome.OK.name().equals(outcome)) return false;
        for (CpHitCountRetentionProjection.Outcome known : CpHitCountRetentionProjection.Outcome.values()) {
            if (known.name().equals(outcome)) return true;
        }
        return false;
    }

    private void reject(String jobId, long epoch, String code) {
        leases.transitionState(jobId, epoch, JobState.CLAIMED, JobState.REJECTED, ACTOR, "cp_retention_measurement_claim_check", code);
    }

    private void finish(String jobId, long epoch, JobState state, String reason) {
        leases.transitionState(jobId, epoch, JobState.EXECUTING, state, ACTOR, "cp_retention_measurement_finished", reason);
    }
}
