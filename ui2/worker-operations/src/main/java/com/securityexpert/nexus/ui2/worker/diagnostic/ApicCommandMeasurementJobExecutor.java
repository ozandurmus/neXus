package com.securityexpert.nexus.ui2.worker.diagnostic;

import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.LongSupplier;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.capability.GateRegistryPort;
import com.securityexpert.nexus.ui2.capability.GateResolution;
import com.securityexpert.nexus.ui2.jobs.admission.TopologyMeasurementTargets;
import com.securityexpert.nexus.ui2.jobs.JobState;
import com.securityexpert.nexus.ui2.jobs.diagnostic.ApicCommandMeasurement;
import com.securityexpert.nexus.ui2.jobs.diagnostic.ApicCommandMeasurement.Row;
import com.securityexpert.nexus.ui2.jobs.lease.JobLeaseRepository;
import com.securityexpert.nexus.ui2.jobs.stepattempt.JobStepAttemptRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRecord;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.diagnostic.SystemLogMeasurementRepository;

/**
 * The {@code apic_command_measurement} job (PO 2026-12-17; docs/design/ACI_APIC_COMMAND_GATE_PROPOSAL_2026_12_16.md sections 1-3):
 * one security_admin-started measurement of the enabled APIC rows against one APIC endpoint, over the {@link ApicRestChannel}.
 *
 * <ul>
 *   <li><b>Certificate</b>: the endpoint's pinned certificate (2026-12-23). A changed one is refused in the handshake, before
 *       the request; the job ends {@code CERTIFICATE_CHANGED}, the token is dropped and nothing further is sent.</li>
 *   <li><b>Before any contact</b>: the device is an enrolled, enabled {@code cisco_apic} management server with an HTTPS
 *       endpoint, the server setting {@value ApicCommandMeasurement#ALLOWED_SETTING} enables at least A0a, every enabled row
 *       resolves to its own MEASUREMENT_ONLY gate, and the channel is available. Otherwise the job is rejected and nothing is
 *       contacted.</li>
 *   <li>One session per run: A0a first; a failed or withdrawn A0a sends nothing else and the enabled rows are recorded
 *       {@code NOT_ISSUED}. A0b, when enabled, is sent last in a {@code finally} path while a session is held. A0c, when enabled
 *       (AQ-3 option a), is sent before a request once half of the login answer's {@code refreshTimeoutSeconds} has elapsed; a
 *       failed refresh stops the reads ({@code SESSION_EXPIRED}). Without A0c (option b) the run ends 60 s before
 *       {@code refreshTimeoutSeconds}, never later than the 15-minute ceiling; an absent timeout is never assumed.</li>
 *   <li>The enabled reads in the approved issue order, strictly serial, at most 2 requests per second, every page resolved again
 *       right before it is sent, ledgered like every device step, sent once (no retry, a recorded attempt is never replayed).
 *       Pages run from 0 while a page returns 500 objects and the total count is not reached, at most 200. A failure, timeout or
 *       refusal ends that row with its outcome class; the run continues with the next row. {@code UNEXPECTED_CONTENT} (a
 *       secret-shaped property name or a class the literal does not name) discards that row and stops the run; the rows not
 *       issued are recorded {@code NOT_ISSUED}.</li>
 *   <li>Every answer is held in memory only (at most 16 MiB), turned into the {@link ApicMeasurementProjection} and wiped. Only the
 *       projection is stored ({@code system_log_measurement}, vendor {@code cisco_apic}, source = the row's gate id). No parsing
 *       into inventory or topology.</li>
 * </ul>
 */
public final class ApicCommandMeasurementJobExecutor {
    static final String ACTOR = "system:worker";
    static final String CERTIFICATE_CHANGED = ApicRestChannel.Failure.CERTIFICATE_CHANGED.name();

    /** Waits between two request starts (gate item 6, at most 2 requests per second). */
    @FunctionalInterface
    public interface Sleeper {
        void sleepMs(long millis) throws InterruptedException;
    }

    private final JobLeaseRepository leases;
    private final JobStepAttemptRepository attempts;
    private final DeviceRepository devices;
    private final ApicRestChannel channel;
    private final GateRegistryPort gates;
    private final SystemLogMeasurementRepository measurements;
    private final ApicCommandMeasurement.Settings settings;
    private final LongSupplier nanoClock;
    private final Sleeper sleeper;
    private final ObjectMapper json = new ObjectMapper();

    public ApicCommandMeasurementJobExecutor(JobLeaseRepository leases, JobStepAttemptRepository attempts, DeviceRepository devices,
            ApicRestChannel channel, GateRegistryPort gates, SystemLogMeasurementRepository measurements,
            ApicCommandMeasurement.Settings settings) {
        this(leases, attempts, devices, channel, gates, measurements, settings, System::nanoTime, Thread::sleep);
    }

    ApicCommandMeasurementJobExecutor(JobLeaseRepository leases, JobStepAttemptRepository attempts, DeviceRepository devices,
            ApicRestChannel channel, GateRegistryPort gates, SystemLogMeasurementRepository measurements,
            ApicCommandMeasurement.Settings settings, LongSupplier nanoClock, Sleeper sleeper) {
        this.leases = leases; this.attempts = attempts; this.devices = devices; this.channel = channel; this.gates = gates;
        this.measurements = measurements; this.settings = settings; this.nanoClock = nanoClock; this.sleeper = sleeper;
    }

    /**
     * A step the job could not record, a withdrawn gate or a lost lease: the job stops and nothing further is sent, A0b included
     * (the session then ends by its timeout, CT-A1).
     */
    private static final class Abort extends RuntimeException {
        final JobState state; final String code;
        Abort(JobState state, String code) { super(code, null, false, false); this.state = state; this.code = code; }
    }

    /** The one session of a run: its token (memory only), timing and request spacing. */
    private final class Run {
        final String jobId; final long epoch; final String deviceId; final ApicRestChannel.Target target; final String credentialRef;
        final long started;
        long lastStart = Long.MIN_VALUE;
        long sessionStarted;
        int step;
        char[] token;
        Long refreshTimeoutSeconds;
        int refreshCount;
        Map<String, Object> lastRefresh;
        String stopReason;
        String pendingAttempt;
        boolean opened;

        Run(String jobId, long epoch, String deviceId, ApicRestChannel.Target target, String credentialRef) {
            this.jobId = jobId; this.epoch = epoch; this.deviceId = deviceId; this.target = target; this.credentialRef = credentialRef;
            this.started = nanoClock.getAsLong();
        }

        long elapsedMs(long since) { return Duration.ofNanos(Math.max(0L, nanoClock.getAsLong() - since)).toMillis(); }

        /** The run ceiling: 15 minutes, or (AQ-3 option b) 60 s before the session timeout the login answer carried. */
        boolean ceilingReached() {
            long ceiling = ApicCommandMeasurement.RUN_CEILING_MS;
            if (!settings.refreshEnabled() && token != null && refreshTimeoutSeconds != null) {
                long sessionBudget = refreshTimeoutSeconds * 1000L - ApicCommandMeasurement.SESSION_MARGIN_MS;
                long sinceStart = Duration.ofNanos(Math.max(0L, sessionStarted - started)).toMillis();
                ceiling = Math.min(ceiling, sinceStart + Math.max(0L, sessionBudget));
            }
            return elapsedMs(started) >= ceiling;
        }

        boolean refreshDue() {
            return settings.refreshEnabled() && token != null && refreshTimeoutSeconds != null && refreshTimeoutSeconds > 0
                    && elapsedMs(sessionStarted) * 2L >= refreshTimeoutSeconds * 1000L;
        }

        void wipe() {
            if (token != null) Arrays.fill(token, '\0');
            token = null;
        }
    }

    public void execute(String jobId, long epoch, String deviceId, String host, int port, String credentialRef) {
        Optional<DeviceRecord> device = devices.find(deviceId);
        var endpoint = devices.findEndpointByDeviceId(deviceId)
                .filter(e -> deviceId.equals(e.deviceId()) && "https".equals(e.transportKind()));
        if (device.isEmpty() || !TopologyMeasurementTargets.permits(ApicCommandMeasurement.CAPABILITY, device.get().vendorHint(),
                device.get().enrollmentState(), device.get().disabled())
                || !ApicCommandMeasurement.VENDOR.equals(device.get().vendorHint())
                || !ApicCommandMeasurement.DEVICE_ROLE.equals(device.get().role())
                || endpoint.isEmpty() || measurements == null || settings == null || host == null || credentialRef == null) {
            reject(jobId, epoch, "APIC_MEASUREMENT_UNAVAILABLE");
            return;
        }
        // The per-row server setting is checked before any contact: off (the default) means no contact at all.
        List<Row> rows = settings.allowedRows();
        if (rows.isEmpty()) {
            reject(jobId, epoch, settings.allowedSettingInvalid() ? "APIC_MEASUREMENT_SETTING_INVALID" : "APIC_MEASUREMENT_NOT_ALLOWED");
            return;
        }
        for (Row row : Row.values()) {
            if (settings.enables(row) && ApicCommandMeasurement.issuable(row.literal(), settings, gates).isEmpty()) {
                reject(jobId, epoch, "APIC_MEASUREMENT_GATE_NOT_KNOWN");
                return;
            }
        }
        // A channel that cannot prove the endpoint sends nothing (2026-12-23: the certificate pin).
        if (channel == null || !channel.available()) {
            reject(jobId, epoch, "APIC_MEASUREMENT_TLS_TRUST_NOT_AVAILABLE");
            return;
        }
        if (!leases.transitionState(jobId, epoch, JobState.CLAIMED, JobState.EXECUTING, ACTOR, "apic_measurement_start")) return;
        Run run = new Run(jobId, epoch, deviceId, new ApicRestChannel.Target(host, port), credentialRef);
        List<Row> pending = new ArrayList<>(rows);
        pending.remove(Row.A0B);
        try {
            if (!attempts.findByJobAndStep(jobId, 0).isEmpty()) throw new Abort(JobState.OUTCOME_UNKNOWN, "PRIOR_ATTEMPT_NOT_REPLAYED");
            for (Row row : rows) {
                if (row == Row.A0B) continue;
                if (run.ceilingReached()) { run.stopReason = "RUN_CEILING_REACHED"; break; }
                if (row == Row.A0A) {
                    pending.remove(row);
                    if (!login(run)) break;
                    continue;
                }
                pending.remove(row);
                read(run, row);
                if (run.stopReason != null) break;
            }
            Abort sessionEndFailure = null;
            try {
                end(run);
            } catch (Abort abort) {
                sessionEndFailure = abort;
            }
            if (run.stopReason != null) recordNotIssued(run, pending, run.stopReason);
            if (sessionEndFailure != null) throw sessionEndFailure;
            if (run.stopReason != null) finish(jobId, epoch, JobState.FAILED, run.stopReason);
            else finish(jobId, epoch, JobState.COMPLETED, "APIC_MEASUREMENT_RECORDED");
        } catch (Abort abort) {
            try {
                if (abort.state == JobState.FAILED) recordNotIssued(run, pending, abort.code);
            } catch (RuntimeException notRecorded) {
                // the job ends with the abort code either way
            }
            finish(jobId, epoch, abort.state, abort.code);
        } catch (Exception failure) {
            com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime.rethrow(failure);
            finish(jobId, epoch, JobState.OUTCOME_UNKNOWN, "APIC_MEASUREMENT_OUTCOME_UNCERTAIN");
        } finally {
            run.wipe();
        }
    }

    /** A0a: true when a session started; otherwise the stop reason is set. */
    private boolean login(Run run) {
        long sent = beforeRequest(run, Row.A0A);
        ApicRestChannel.Exchange exchange = send(() -> channel.login(run.target, Row.A0A.pathAndQuery(), run.credentialRef,
                timeout(), ApicCommandMeasurement.RESPONSE_CAP_BYTES));
        ApicMeasurementProjection.Session session = projectSession(Row.A0A, exchange, run.elapsedMs(sent));
        try {
            afterRequest(run, session.projection());
            record(run, Row.A0A, session.projection());
        } catch (RuntimeException notRecorded) {
            if (session.token() != null) Arrays.fill(session.token(), '\0');
            throw notRecorded;
        }
        if (!session.started()) {
            run.stopReason = certificateChanged(session.projection()) ? CERTIFICATE_CHANGED
                    : "WITHDRAWN".equals(session.projection().get("rowState")) ? "SESSION_START_WITHDRAWN"
                    : String.valueOf(session.projection().get("outcome"));
            return false;
        }
        run.token = session.token();
        run.refreshTimeoutSeconds = session.refreshTimeoutSeconds();
        run.sessionStarted = nanoClock.getAsLong();
        run.opened = true;
        return true;
    }

    /** A0c before a request when due; false (stop reason set) when the refresh failed. */
    private boolean refreshIfDue(Run run) {
        if (!run.refreshDue()) return true;
        long sent = beforeRequest(run, Row.A0C);
        char[] current = run.token;
        ApicRestChannel.Exchange exchange = send(() -> channel.refresh(run.target, Row.A0C.pathAndQuery(), current, timeout(),
                ApicCommandMeasurement.RESPONSE_CAP_BYTES));
        ApicMeasurementProjection.Session session = projectSession(Row.A0C, exchange, run.elapsedMs(sent));
        try {
            afterRequest(run, session.projection());
        } catch (RuntimeException notRecorded) {
            if (session.token() != null) Arrays.fill(session.token(), '\0');
            throw notRecorded;
        }
        run.refreshCount++;
        run.lastRefresh = session.projection();
        if (!session.started()) {
            boolean changed = certificateChanged(session.projection());
            // A changed certificate: the token is dropped, so A0b opens no connection either.
            if (changed) run.wipe();
            run.stopReason = changed ? CERTIFICATE_CHANGED : "SESSION_EXPIRED";
            return false;
        }
        Arrays.fill(current, '\0');
        run.token = session.token();
        if (session.refreshTimeoutSeconds() != null) run.refreshTimeoutSeconds = session.refreshTimeoutSeconds();
        run.sessionStarted = nanoClock.getAsLong();
        return true;
    }

    /** One read row, page by page. */
    private void read(Run run, Row row) {
        ApicMeasurementProjection.Read read = new ApicMeasurementProjection.Read(row);
        for (int page = 0; page < ApicCommandMeasurement.MAX_PAGES; page++) {
            if (page > 0 && run.ceilingReached()) {
                read.stoppedBetweenPages("RUN_CEILING_REACHED");
                run.stopReason = "RUN_CEILING_REACHED";
                break;
            }
            if (!refreshIfDue(run)) {
                if (page > 0) read.stoppedBetweenPages("SESSION_EXPIRED");
                break;
            }
            long sent = beforeRequest(run, row);
            String requestTarget = row.requestTarget(page);
            char[] token = run.token;
            ApicRestChannel.Exchange exchange = send(() -> channel.get(run.target, requestTarget, token, timeout(),
                    ApicCommandMeasurement.RESPONSE_CAP_BYTES));
            if (exchange instanceof ApicRestChannel.Exchange.Failed failed
                    && failed.failure() == ApicRestChannel.Failure.CERTIFICATE_CHANGED) {
                run.stopReason = CERTIFICATE_CHANGED;
                run.wipe();
            }
            ApicMeasurementProjection.Read.Next next;
            try {
                next = read.page(page, exchange, run.elapsedMs(sent));
            } finally {
                wipe(exchange);
            }
            Map<String, Object> pageOutcome = new LinkedHashMap<>();
            pageOutcome.put("outcome", read.outcome() == null || next == ApicMeasurementProjection.Read.Next.MORE ? "OK"
                    : read.outcome().name());
            pageOutcome.put("rowState", read.withdrawn() ? "WITHDRAWN" : "MEASURED");
            afterRequest(run, pageOutcome);
            if (next == ApicMeasurementProjection.Read.Next.MORE) continue;
            if (next == ApicMeasurementProjection.Read.Next.STOP_RUN) run.stopReason = "UNEXPECTED_CONTENT";
            break;
        }
        if (read.pageCount() == 0) {
            record(run, row, ApicMeasurementProjection.notIssued(row, run.stopReason == null ? "NOT_ISSUED" : run.stopReason));
            return;
        }
        record(run, row, read.projection());
    }

    /** The session end: A0b while a session is held (when enabled), and the A0c summary (when enabled). */
    private void end(Run run) {
        if (settings.refreshEnabled()) {
            Map<String, Object> refresh = run.lastRefresh != null ? new LinkedHashMap<>(run.lastRefresh)
                    : ApicMeasurementProjection.notIssued(Row.A0C, !run.opened && run.stopReason != null ? run.stopReason : "NOT_DUE");
            refresh.put("refreshCount", run.refreshCount);
            record(run, Row.A0C, refresh);
        }
        if (!settings.enables(Row.A0B)) return;
        if (run.token == null) {
            record(run, Row.A0B, ApicMeasurementProjection.notIssued(Row.A0B,
                    run.stopReason == null ? "NO_SESSION" : run.stopReason));
            return;
        }
        long sent = beforeRequest(run, Row.A0B);
        char[] token = run.token;
        ApicRestChannel.Exchange exchange = send(() -> channel.logout(run.target, Row.A0B.pathAndQuery(), run.credentialRef, token,
                timeout(), ApicCommandMeasurement.RESPONSE_CAP_BYTES));
        Map<String, Object> projection;
        try {
            projection = ApicMeasurementProjection.sessionEnd(Row.A0B, exchange, run.elapsedMs(sent));
        } finally {
            wipe(exchange);
        }
        projection.put("refreshCount", run.refreshCount);
        projection.put("runWallMs", run.elapsedMs(run.started));
        // CT-A1: the outcome is recorded and ignored; the run's result does not depend on it -- a changed certificate apart.
        if (certificateChanged(projection) && run.stopReason == null) run.stopReason = CERTIFICATE_CHANGED;
        afterRequest(run, projection);
        record(run, Row.A0B, projection);
    }

    private static boolean certificateChanged(Map<String, Object> projection) {
        return CERTIFICATE_CHANGED.equals(projection.get("reason"));
    }

    private interface Request {
        ApicRestChannel.Exchange send();
    }

    private static ApicRestChannel.Exchange send(Request request) {
        try {
            ApicRestChannel.Exchange exchange = request.send();
            return exchange == null ? new ApicRestChannel.Exchange.Failed(ApicRestChannel.Failure.CHANNEL_FAILED) : exchange;
        } catch (RuntimeException channelFailure) {
            return new ApicRestChannel.Exchange.Failed(ApicRestChannel.Failure.CHANNEL_FAILED);
        }
    }

    private static ApicMeasurementProjection.Session projectSession(Row row, ApicRestChannel.Exchange exchange, long elapsedMs) {
        try {
            return ApicMeasurementProjection.session(row, exchange, elapsedMs);
        } finally {
            wipe(exchange);
        }
    }

    private static void wipe(ApicRestChannel.Exchange exchange) {
        if (exchange instanceof ApicRestChannel.Exchange.Answered answered) Arrays.fill(answered.body(), (byte) 0);
    }

    private static Duration timeout() {
        return Duration.ofSeconds(ApicCommandMeasurement.REQUEST_TIMEOUT_S);
    }

    /** Spacing, gate again, ledger before contact. Returns the request's start on the job's clock. */
    private long beforeRequest(Run run, Row row) {
        if (run.lastStart != Long.MIN_VALUE) {
            long waitMs = ApicCommandMeasurement.MIN_REQUEST_SPACING_MS
                    - Duration.ofNanos(Math.max(0L, nanoClock.getAsLong() - run.lastStart)).toMillis();
            if (waitMs > 0) pause(waitMs);
        }
        GateResolution.Known gate = ApicCommandMeasurement.issuable(row.literal(), settings, gates)
                .orElseThrow(() -> new Abort(JobState.FAILED, "GATE_NOT_KNOWN"));
        if (row != Row.A0A && run.token == null) throw new Abort(JobState.FAILED, "SESSION_NOT_STARTED");
        int step = run.step++;
        if (!attempts.findByJobAndStep(run.jobId, step).isEmpty()) throw new Abort(JobState.OUTCOME_UNKNOWN, "PRIOR_ATTEMPT_NOT_REPLAYED");
        String attempt = attempts.insertPreContact(run.jobId, run.epoch, step, gate.gateId(), "read", 1);
        if (attempt == null || !attempts.markBoundaryCrossed(attempt, run.epoch))
            throw new Abort(JobState.OUTCOME_UNKNOWN, "PRE_CONTACT_UNCERTAIN");
        run.pendingAttempt = attempt;
        run.lastStart = nanoClock.getAsLong();
        return run.lastStart;
    }

    /** The ledger outcome of the request {@link #beforeRequest} opened. */
    private void afterRequest(Run run, Map<String, Object> projection) {
        String outcome = String.valueOf(projection.get("outcome"));
        boolean ok = ApicMeasurementProjection.Outcome.OK.name().equals(outcome) && "MEASURED".equals(projection.get("rowState"));
        String attempt = run.pendingAttempt;
        run.pendingAttempt = null;
        if (attempt == null || !attempts.writeOutcome(attempt, run.epoch, ok ? "MATCHED" : "EXPECTATION_UNMET", ok ? null : outcome,
                ok, null, null, null))
            throw new Abort(JobState.OUTCOME_UNKNOWN, "ATTEMPT_RECORD_FAILED");
    }

    private void pause(long millis) {
        try {
            sleeper.sleepMs(millis);
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            throw new Abort(JobState.FAILED, "INTERRUPTED");
        }
    }

    private void recordNotIssued(Run run, List<Row> rows, String reason) {
        for (Row row : List.copyOf(rows)) record(run, row, ApicMeasurementProjection.notIssued(row, reason));
        rows.clear();
    }

    private void record(Run run, Row row, Map<String, Object> projection) {
        String text;
        try {
            text = json.writeValueAsString(new LinkedHashMap<>(projection));
        } catch (Exception unwritable) {
            throw new Abort(JobState.OUTCOME_UNKNOWN, "MEASUREMENT_NOT_RECORDED");
        }
        if (!measurements.record(run.jobId, run.epoch, run.deviceId, ApicCommandMeasurement.VENDOR, row.source(), text))
            throw new Abort(JobState.OUTCOME_UNKNOWN, "MEASUREMENT_NOT_RECORDED");
    }

    private void reject(String jobId, long epoch, String code) {
        leases.transitionState(jobId, epoch, JobState.CLAIMED, JobState.REJECTED, ACTOR, "apic_measurement_claim_check", code);
    }

    private void finish(String jobId, long epoch, JobState state, String reason) {
        leases.transitionState(jobId, epoch, JobState.EXECUTING, state, ACTOR, "apic_measurement_finished", reason);
    }
}
