package com.securityexpert.nexus.ui2.worker.diagnostic;

import java.io.IOException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.function.LongSupplier;
import java.util.regex.Pattern;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.capability.GateRegistryPort;
import com.securityexpert.nexus.ui2.capability.GateResolution;
import com.securityexpert.nexus.ui2.jobs.diagnostic.F5LoginQuestion;
import com.securityexpert.nexus.ui2.jobs.JobState;
import com.securityexpert.nexus.ui2.jobs.admission.TopologyMeasurementTargets;
import com.securityexpert.nexus.ui2.jobs.diagnostic.RouterCommandTrial;
import com.securityexpert.nexus.ui2.jobs.diagnostic.RouterCommandTrial.Row;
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
import com.securityexpert.nexus.ui2.worker.inventory.ciscorouter.RouterSizeCounts;
import com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime;
import com.securityexpert.nexus.ui2.worker.transport.ssh.PersistedManagementEndpointTrustResolver;
import com.securityexpert.nexus.ui2.worker.transport.ssh.SshExecTransport;

/**
 * The {@code router_command_trial} job (PO 2026-12-26, PO_DECISION_RECORD_2026_12_26_ROUTER_READ_COMMANDS.md): one
 * hand-started trial of the approved read commands on one Cisco IOS XR or IOS router, DRAFT or ENROLLED.
 *
 * <ul>
 *   <li>One SSH session and one login attempt per job: the login is ledgered as step 0 before it is made and is never made
 *       again, also when the job is claimed again. The transport given here sends the credential once and refuses a changed
 *       host key in either stored trust mode, before the credential is sent; a first contact records the key.</li>
 *   <li>The rows of the router's kind in the contract's order, each resolved again right before it is sent, ledgered and
 *       sent once: no retry, no {@code enable}, no terminal setting; the pager is answered with a space. After a timeout or
 *       an over-limit answer the transport opens a new shell on the same session. A lost session stops the job.</li>
 *   <li>XR8, XR9, IO6 and IO7 are sent only when the size row of this same session was read and is within its limit;
 *       otherwise the row ends {@code SIZE_UNKNOWN} or {@code TABLE_TOO_LARGE} and nothing of it is asked.</li>
 *   <li>Each answer is held in memory only. Stored per row ({@code system_log_measurement}): the status, outcome, duration, size,
 *       line count, the counts of a size row and the {@link RouterLineShapes line shapes}. No value leaves memory.</li>
 *   <li>Nothing on the device row is written: no enrollment, no identity, no inventory.</li>
 * </ul>
 */
public final class RouterCommandTrialJobExecutor {
    static final String ACTOR = "system:worker";
    static final String RECORDED = "ROUTER_TRIAL_RECORDED";
    private static final String AUTH_FAILED = "AUTH_FAILED";

    /** The closed set of row outcomes. */
    enum Outcome { OK, REFUSED, NOT_AUTHORIZED, EMPTY, TIMEOUT, OVER_LIMIT, SIZE_UNKNOWN, TABLE_TOO_LARGE, NOT_SENT }

    /** The time line IOS XR prints above every answer; it is no content of its own. */
    private static final Pattern TIMESTAMP = Pattern.compile(
            "^(Mon|Tue|Wed|Thu|Fri|Sat|Sun) [A-Z][a-z]{2} +\\d{1,2} \\d{1,2}:\\d{2}:\\d{2}(\\.\\d+)? [A-Za-z+\\-0-9]{1,6}$");
    private static final Pattern REFUSAL = Pattern.compile("^% *(invalid|incomplete|ambiguous|unknown|bad)\\b.*",
            Pattern.CASE_INSENSITIVE);
    private static final int REFUSAL_MAX_LINES = 6;

    private final JobLeaseRepository leases;
    private final JobStepAttemptRepository attempts;
    private final DeviceRepository devices;
    private final DeviceTransport ssh;
    private final GateRegistryPort gates;
    private final SystemLogMeasurementRepository measurements;
    private final LongSupplier nanoClock;
    private final int responseCapChars;
    private final ObjectMapper json = new ObjectMapper();

    /** {@code ssh} must send the credential once per connect and must refuse a changed host key. */
    public RouterCommandTrialJobExecutor(JobLeaseRepository leases, JobStepAttemptRepository attempts, DeviceRepository devices,
            DeviceTransport ssh, GateRegistryPort gates, SystemLogMeasurementRepository measurements) {
        this(leases, attempts, devices, ssh, gates, measurements, System::nanoTime, RouterCommandTrial.RESPONSE_CAP_CHARS);
    }

    RouterCommandTrialJobExecutor(JobLeaseRepository leases, JobStepAttemptRepository attempts, DeviceRepository devices,
            DeviceTransport ssh, GateRegistryPort gates, SystemLogMeasurementRepository measurements, LongSupplier nanoClock,
            int responseCapChars) {
        this.leases = leases; this.attempts = attempts; this.devices = devices; this.ssh = ssh; this.gates = gates;
        this.measurements = measurements; this.nanoClock = nanoClock; this.responseCapChars = responseCapChars;
    }

    /** A step the job could not record, a failed login or a lost session: the job stops; nothing further is sent. */
    private static final class Abort extends RuntimeException {
        private static final long serialVersionUID = 1L;
        final JobState state; final String code;
        Abort(JobState state, String code) { super(code, null, false, false); this.state = state; this.code = code; }
    }

    /** The bounded in-memory holder of one answer; never logged, never stored. */
    private static final class Held implements LineSink {
        private final int cap;
        private final List<String> lines = new ArrayList<>();
        private long chars;

        Held(int cap) { this.cap = cap; }

        @Override public void line(String line) throws IOException {
            chars += line.length() + 1L;
            if (chars > cap) throw new IOException("OUTPUT_OVER_BOUND");
            lines.add(line);
        }
    }

    public void execute(String jobId, long epoch, String deviceId, String host, int port, String credentialRef) {
        Optional<DeviceRecord> device = devices.find(deviceId);
        var endpoint = devices.findEndpointByDeviceId(deviceId)
                .filter(e -> deviceId.equals(e.deviceId()) && "ssh_exec".equals(e.transportKind()));
        if (device.isEmpty() || !TopologyMeasurementTargets.permits(RouterCommandTrial.CAPABILITY, device.get().vendorHint(),
                device.get().enrollmentState(), device.get().disabled())
                || !RouterCommandTrial.VENDORS.contains(device.get().vendorHint())
                || !RouterCommandTrial.DEVICE_ROLE.equals(device.get().role())
                || endpoint.isEmpty() || host == null || credentialRef == null) {
            reject(jobId, epoch, "ROUTER_TRIAL_TARGET_NOT_ELIGIBLE");
            return;
        }
        String vendor = device.get().vendorHint();
        List<Row> rows = RouterCommandTrial.rows(vendor);
        // Every gate of the kind before any session: a partly approved set is not a shorter trial.
        if (rows.isEmpty() || rows.stream().anyMatch(row -> RouterCommandTrial.gate(row, gates).isEmpty())) {
            reject(jobId, epoch, "ROUTER_TRIAL_GATE_NOT_KNOWN");
            return;
        }
        if (!leases.transitionState(jobId, epoch, JobState.CLAIMED, JobState.EXECUTING, ACTOR, "router_trial_start")) return;
        TransportSession session = null;
        List<Row> pending = new ArrayList<>(rows);
        try {
            if (!attempts.findByJobAndStep(jobId, 0).isEmpty()) throw new Abort(JobState.OUTCOME_UNKNOWN, "PRIOR_ATTEMPT_NOT_REPLAYED");
            session = login(jobId, epoch, rows.get(0), host, port, credentialRef);
            long started = nanoClock.getAsLong();
            Map<Row, RouterSizeCounts.Counts> sizes = new EnumMap<>(Row.class);
            int step = 1;
            for (Row row : rows) {
                long left = RouterCommandTrial.RUN_CEILING_MS - elapsedMs(started);
                if (left < 1000L) throw new Abort(JobState.FAILED, "RUN_CEILING_REACHED");
                Optional<Outcome> held = sizeGuard(row, sizes);
                if (held.isPresent()) {
                    record(jobId, epoch, deviceId, row, outcomeOnly(held.get()));
                    pending.remove(row);
                    continue;
                }
                send(jobId, epoch, deviceId, session, row, step++, left, sizes, pending);
            }
            finish(jobId, epoch, JobState.COMPLETED, RECORDED);
        } catch (Abort abort) {
            try {
                if (abort.state == JobState.FAILED) {
                    for (Row row : List.copyOf(pending)) record(jobId, epoch, deviceId, row, outcomeOnly(Outcome.NOT_SENT));
                }
            } catch (RuntimeException notRecorded) {
                // the job ends with the abort code either way
            }
            finish(jobId, epoch, abort.state, abort.code);
        } catch (Exception failure) {
            EndpointRuntime.rethrow(failure);
            finish(jobId, epoch, JobState.OUTCOME_UNKNOWN, "ROUTER_TRIAL_OUTCOME_UNCERTAIN");
        } finally {
            if (session != null) ssh.disconnect(session);
        }
    }

    /** Step 0 is the login: recorded before the contact, so a reclaimed job never logs in a second time. */
    private TransportSession login(String jobId, long epoch, Row first, String host, int port, String credentialRef) {
        String attempt = preContact(jobId, epoch, 0, resolve(first));
        ConnectResult connected = ssh.connect(new ConnectionTarget(UUID.randomUUID().toString(), host, port),
                new ConnectSpec(credentialRef, PersistedManagementEndpointTrustResolver.scopeRef(host, port), Optional.empty()),
                Duration.ofSeconds(30));
        if (!(connected instanceof ConnectResult.Authenticated authenticated)) {
            // The step ledger keeps the safe refusal class (the offered login methods); the job ends with the bare code.
            boolean refused = connected instanceof ConnectResult.AuthenticationFailed failed
                    && SshExecTransport.isLoginRefusalClass(failed.reason());
            String reason = refused ? ((ConnectResult.AuthenticationFailed) connected).reason()
                    : NexusCommandMeasurementJobExecutor.connectReason(connected);
            outcome(attempt, epoch, false, connected.withLedgerNote(reason), null, null);
            // A login that ended on a question before the password was sent is not a refused login: it holds nothing.
            throw new Abort(JobState.FAILED,
                    refused && reason.startsWith(AUTH_FAILED) ? AUTH_FAILED : F5LoginQuestion.jobReason(reason));
        }
        try {
            outcome(attempt, epoch, true, null, null, null);
        } catch (Abort notRecorded) {
            ssh.disconnect(authenticated.session());
            throw notRecorded;
        }
        return authenticated.session();
    }

    /** Contract section 5: not known or not readable = not sent; above the limit = not sent. */
    private static Optional<Outcome> sizeGuard(Row row, Map<Row, RouterSizeCounts.Counts> sizes) {
        Optional<Row> sizeRow = row.sizeRow();
        if (sizeRow.isEmpty()) return Optional.empty();
        RouterSizeCounts.Counts counts = sizes.get(sizeRow.get());
        Long count = counts == null ? null : row == Row.IO7 ? counts.tables() : counts.routes();
        if (count == null) return Optional.of(Outcome.SIZE_UNKNOWN);
        return count > row.sizeLimit() ? Optional.of(Outcome.TABLE_TOO_LARGE) : Optional.empty();
    }

    /** One row: gate again, ledger, one send, the stored result, discard. */
    private void send(String jobId, long epoch, String deviceId, TransportSession session, Row row, int step, long leftMs,
            Map<Row, RouterSizeCounts.Counts> sizes, List<Row> pending) {
        GateResolution.Known gate = resolve(row);
        if (!attempts.findByJobAndStep(jobId, step).isEmpty()) throw new Abort(JobState.OUTCOME_UNKNOWN, "PRIOR_ATTEMPT_NOT_REPLAYED");
        String attempt = preContact(jobId, epoch, step, gate);
        Held held = new Held(responseCapChars);
        long started = nanoClock.getAsLong();
        StreamedInteractiveResult result = ssh.execInteractiveStreaming(session, new ExecSpec(row.literal()),
                Duration.ofMillis(Math.min(gate.timeoutS() * 1000L, leftMs)), RouterCommandTrial.PAGER_MARKER, held);
        long elapsed = elapsedMs(started);
        if (result == null) result = new StreamedInteractiveResult(StreamedInteractiveResult.Kind.NOT_SENT, 0, 0, 0);
        Outcome outcome = classify(result.kind(), held.lines);
        boolean ok = outcome == Outcome.OK || outcome == Outcome.EMPTY;
        outcome(attempt, epoch, ok, ok ? null : outcome.name(), result.bytes(), result.lines());

        Map<String, Object> stored = outcomeOnly(outcome);
        if (outcome != Outcome.NOT_SENT) {
            stored.put("elapsedMs", elapsed);
            stored.put("bytes", result.bytes());
            stored.put("lineCount", result.lines());
        }
        if (outcome == Outcome.OK) {
            RouterSizeCounts.of(row, held.lines).ifPresent(counts -> {
                sizes.put(row, counts);
                if (counts.routes() != null) stored.put("routeCount", counts.routes());
                if (counts.tables() != null) stored.put("tableCount", counts.tables());
            });
        }
        if (outcome == Outcome.OK || outcome == Outcome.EMPTY || outcome == Outcome.REFUSED || outcome == Outcome.NOT_AUTHORIZED) {
            RouterLineShapes.Shapes shapes = RouterLineShapes.of(row, held.lines);
            stored.put("shapes", shapes.shapes());
            stored.put("otherShapeLines", shapes.otherShapeLines());
            stored.put("shapesWithheld", shapes.withheld());
        }
        record(jobId, epoch, deviceId, row, stored);
        pending.remove(row);
        if (result.kind() == StreamedInteractiveResult.Kind.SESSION_LOST
                || result.kind() == StreamedInteractiveResult.Kind.NOT_SENT) {
            throw new Abort(JobState.FAILED, "SESSION_LOST");
        }
    }

    static Outcome classify(StreamedInteractiveResult.Kind kind, List<String> lines) {
        return switch (kind) {
            // A lost session after the send gave no answer in time; the job's own reason says SESSION_LOST.
            case TIMED_OUT, SESSION_LOST -> Outcome.TIMEOUT;
            case SINK_ABORTED -> Outcome.OVER_LIMIT;
            case NOT_SENT -> Outcome.NOT_SENT;
            case COMPLETED, CLI_ERROR -> {
                List<String> body = lines.stream().map(String::strip)
                        .filter(line -> !line.isEmpty() && !TIMESTAMP.matcher(line).matches()).toList();
                boolean refusalSized = kind == StreamedInteractiveResult.Kind.CLI_ERROR || body.size() <= REFUSAL_MAX_LINES;
                if (refusalSized && body.stream().map(line -> line.toLowerCase(Locale.ROOT))
                        .anyMatch(line -> (line.startsWith("%") || kind == StreamedInteractiveResult.Kind.CLI_ERROR)
                                && (line.contains("not authorized") || line.contains("authorization failed")
                                        || line.contains("permission denied")))) {
                    yield Outcome.NOT_AUTHORIZED;
                }
                if (kind == StreamedInteractiveResult.Kind.CLI_ERROR
                        || (refusalSized && body.stream().anyMatch(line -> REFUSAL.matcher(line).matches()))) {
                    yield Outcome.REFUSED;
                }
                yield body.isEmpty() ? Outcome.EMPTY : Outcome.OK;
            }
        };
    }

    private long elapsedMs(long since) {
        return Duration.ofNanos(Math.max(0L, nanoClock.getAsLong() - since)).toMillis();
    }

    /**
     * {@code status} is the typed field the table itself requires of every summary (V151): {@code MEASURED} when the router
     * answered the row, else {@code UNKNOWN}.
     */
    private static Map<String, Object> outcomeOnly(Outcome outcome) {
        boolean answered = switch (outcome) {
            case OK, EMPTY, REFUSED, NOT_AUTHORIZED -> true;
            case TIMEOUT, OVER_LIMIT, SIZE_UNKNOWN, TABLE_TOO_LARGE, NOT_SENT -> false;
        };
        Map<String, Object> stored = new LinkedHashMap<>();
        stored.put("status", answered ? "MEASURED" : "UNKNOWN");
        stored.put("outcome", outcome.name());
        return stored;
    }

    private GateResolution.Known resolve(Row row) {
        return RouterCommandTrial.gate(row, gates).orElseThrow(() -> new Abort(JobState.FAILED, "ROUTER_TRIAL_GATE_NOT_KNOWN"));
    }

    private String preContact(String jobId, long epoch, int step, GateResolution.Known gate) {
        String attempt = attempts.insertPreContact(jobId, epoch, step, gate.gateId(), "read", 1);
        if (attempt == null || !attempts.markBoundaryCrossed(attempt, epoch))
            throw new Abort(JobState.OUTCOME_UNKNOWN, "PRE_CONTACT_UNCERTAIN");
        return attempt;
    }

    private void outcome(String attempt, long epoch, boolean ok, String result, Long bytes, Long lines) {
        if (!attempts.writeOutcome(attempt, epoch, ok ? "MATCHED" : "EXPECTATION_UNMET", result, ok, bytes, lines, null))
            throw new Abort(JobState.OUTCOME_UNKNOWN, "ATTEMPT_RECORD_FAILED");
    }

    private void record(String jobId, long epoch, String deviceId, Row row, Map<String, Object> stored) {
        String text;
        try {
            text = json.writeValueAsString(stored);
        } catch (IOException unwritable) {
            throw new Abort(JobState.OUTCOME_UNKNOWN, "MEASUREMENT_NOT_RECORDED");
        }
        if (!measurements.record(jobId, epoch, deviceId, row.vendor(), row.source(), text))
            throw new Abort(JobState.OUTCOME_UNKNOWN, "MEASUREMENT_NOT_RECORDED");
    }

    private void reject(String jobId, long epoch, String code) {
        leases.transitionState(jobId, epoch, JobState.CLAIMED, JobState.REJECTED, ACTOR, "router_trial_claim_check", code);
    }

    private void finish(String jobId, long epoch, JobState state, String reason) {
        leases.transitionState(jobId, epoch, JobState.EXECUTING, state, ACTOR, "router_trial_finished", reason);
    }
}
