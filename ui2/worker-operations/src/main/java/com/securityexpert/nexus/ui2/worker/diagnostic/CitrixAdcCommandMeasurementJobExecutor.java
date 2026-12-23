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
import com.securityexpert.nexus.ui2.jobs.JobState;
import com.securityexpert.nexus.ui2.jobs.admission.TopologyMeasurementTargets;
import com.securityexpert.nexus.ui2.jobs.diagnostic.CitrixAdcCommandMeasurement;
import com.securityexpert.nexus.ui2.jobs.diagnostic.CitrixAdcCommandMeasurement.Row;
import com.securityexpert.nexus.ui2.jobs.lease.JobLeaseRepository;
import com.securityexpert.nexus.ui2.jobs.stepattempt.JobStepAttemptRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRecord;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.diagnostic.SystemLogMeasurementRepository;
import com.securityexpert.nexus.ui2.worker.JobCancellationScope;
import com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime;

/**
 * The {@code citrix_adc_command_measurement} job (PO 2026-12-23; docs/design/CITRIX_ADC_COMMAND_GATE_PROPOSAL_2026_12_23.md
 * sections 2-4): one security_admin-started measurement of the enabled Citrix ADC rows on one unit, over the
 * {@link CitrixAdcRestChannel}.
 *
 * <ul>
 *   <li><b>Before any contact</b>: the device is an enabled {@code citrix_adc} gateway ({@code DRAFT} admitted) with an HTTPS
 *       endpoint, the server setting {@value CitrixAdcCommandMeasurement#ALLOWED_SETTING} enables at least one row (always with
 *       N0a and N0b), every enabled row resolves to its own MEASUREMENT_ONLY gate, and the channel is available. Otherwise the
 *       job is rejected and nothing is contacted.</li>
 *   <li>One N0a per run, first; its session cookie is sent on every later request and wiped when the run ends.</li>
 *   <li><b>Logout</b>: whenever N0a was answered with a session cookie, N0b is sent -- after success, a failed or aborted run, a
 *       cancellation or a lost lease alike, and even when the step ledger cannot record it (an open session is the worse
 *       outcome). The one exception: a changed certificate, after which nothing is sent to that endpoint.</li>
 *   <li>The reads in the approved issue order, strictly serial, at most 2 requests per second, each resolved again right before
 *       it is sent, ledgered, sent once. A failure ends that row with its outcome class; the run continues. The 15 minute run
 *       ceiling stops the reads; the rows not sent are recorded {@code NOT_SENT}.</li>
 *   <li>An answer is held in memory only (at most 16 MiB), turned into the {@link CitrixAdcMeasurementProjection} and wiped. Only
 *       the projection is stored ({@code system_log_measurement}, vendor {@code citrix_adc}, source = the row's gate id).</li>
 * </ul>
 */
public final class CitrixAdcCommandMeasurementJobExecutor {
    static final String ACTOR = "system:worker";
    static final String CERTIFICATE_CHANGED = CitrixAdcRestChannel.Failure.CERTIFICATE_CHANGED.name();

    /** Waits between two request starts (gate item 6, at most 2 requests per second). */
    @FunctionalInterface
    public interface Sleeper {
        void sleepMs(long millis) throws InterruptedException;
    }

    private final JobLeaseRepository leases;
    private final JobStepAttemptRepository attempts;
    private final DeviceRepository devices;
    private final CitrixAdcRestChannel channel;
    private final GateRegistryPort gates;
    private final SystemLogMeasurementRepository measurements;
    private final CitrixAdcCommandMeasurement.Settings settings;
    private final LongSupplier nanoClock;
    private final Sleeper sleeper;
    private final ObjectMapper json = new ObjectMapper();

    public CitrixAdcCommandMeasurementJobExecutor(JobLeaseRepository leases, JobStepAttemptRepository attempts,
            DeviceRepository devices, CitrixAdcRestChannel channel, GateRegistryPort gates,
            SystemLogMeasurementRepository measurements, CitrixAdcCommandMeasurement.Settings settings) {
        this(leases, attempts, devices, channel, gates, measurements, settings, System::nanoTime, Thread::sleep);
    }

    CitrixAdcCommandMeasurementJobExecutor(JobLeaseRepository leases, JobStepAttemptRepository attempts, DeviceRepository devices,
            CitrixAdcRestChannel channel, GateRegistryPort gates, SystemLogMeasurementRepository measurements,
            CitrixAdcCommandMeasurement.Settings settings, LongSupplier nanoClock, Sleeper sleeper) {
        this.leases = leases; this.attempts = attempts; this.devices = devices; this.channel = channel; this.gates = gates;
        this.measurements = measurements; this.settings = settings; this.nanoClock = nanoClock; this.sleeper = sleeper;
    }

    /** A step the job could not record, a withdrawn gate or a lost lease: the job stops; only the logout is still sent. */
    private static final class Abort extends RuntimeException {
        final JobState state; final String code;
        Abort(JobState state, String code) { super(code, null, false, false); this.state = state; this.code = code; }
    }

    /** What one run holds between its requests. */
    private static final class Run {
        char[] cookie;
        boolean certificateChanged;
        long lastStart = Long.MIN_VALUE;
    }

    public void execute(String jobId, long epoch, String deviceId, String host, int port, String credentialRef) {
        Optional<DeviceRecord> device = devices.find(deviceId);
        var endpoint = devices.findEndpointByDeviceId(deviceId)
                .filter(e -> deviceId.equals(e.deviceId()) && "https".equals(e.transportKind()));
        if (device.isEmpty() || !TopologyMeasurementTargets.permits(CitrixAdcCommandMeasurement.CAPABILITY,
                device.get().vendorHint(), device.get().enrollmentState(), device.get().disabled())
                || !CitrixAdcCommandMeasurement.VENDOR.equals(device.get().vendorHint()) || !"gateway".equals(device.get().role())
                || endpoint.isEmpty() || measurements == null || settings == null || host == null || credentialRef == null) {
            reject(jobId, epoch, "CITRIX_MEASUREMENT_UNAVAILABLE");
            return;
        }
        // The per-row server setting is checked before any contact: off (the default) means no contact at all.
        List<Row> rows = settings.allowedRows();
        if (rows.isEmpty()) {
            reject(jobId, epoch, settings.allowedSettingInvalid() ? "CITRIX_MEASUREMENT_SETTING_INVALID"
                    : "CITRIX_MEASUREMENT_NOT_ALLOWED");
            return;
        }
        for (Row row : rows) {
            if (CitrixAdcCommandMeasurement.issuable(row.literal(), settings, gates).isEmpty()) {
                reject(jobId, epoch, "CITRIX_MEASUREMENT_GATE_NOT_KNOWN");
                return;
            }
        }
        // The logout's gate is resolved before the session is opened and kept: a session this run opens can always be closed.
        Optional<GateResolution.Known> logoutGate = CitrixAdcCommandMeasurement.issuable(Row.N0B.literal(), settings, gates);
        if (logoutGate.isEmpty()) {
            reject(jobId, epoch, "CITRIX_MEASUREMENT_GATE_NOT_KNOWN");
            return;
        }
        // A channel that cannot prove the endpoint sends nothing (the certificate pin).
        if (channel == null || !channel.available()) {
            reject(jobId, epoch, "CITRIX_MEASUREMENT_TLS_TRUST_NOT_AVAILABLE");
            return;
        }
        if (!leases.transitionState(jobId, epoch, JobState.CLAIMED, JobState.EXECUTING, ACTOR, "citrix_measurement_start")) return;
        CitrixAdcRestChannel.Target target = new CitrixAdcRestChannel.Target(host, port);
        List<Row> pending = new ArrayList<>(rows);
        Run run = new Run();
        JobState state = JobState.COMPLETED;
        String reason = "CITRIX_MEASUREMENT_RECORDED";
        Map<String, Object> logout = null;
        try {
            if (!attempts.findByJobAndStep(jobId, 0).isEmpty()) throw new Abort(JobState.OUTCOME_UNKNOWN, "PRIOR_ATTEMPT_NOT_REPLAYED");
            String stopReason = sessionAndReads(jobId, epoch, deviceId, target, credentialRef, rows, pending, run);
            if (stopReason != null) {
                state = JobState.FAILED;
                reason = stopReason;
            }
        } catch (Abort abort) {
            state = abort.state;
            reason = abort.code;
        } catch (Exception failure) {
            EndpointRuntime.rethrow(failure);
            state = JobState.OUTCOME_UNKNOWN;
            reason = "CITRIX_MEASUREMENT_OUTCOME_UNCERTAIN";
        } finally {
            if (run.cookie != null) {
                if (!run.certificateChanged) {
                    logout = logout(jobId, epoch, target, logoutGate.get(), rows.indexOf(Row.N0B), run);
                }
                Arrays.fill(run.cookie, '\0');
            }
        }
        try {
            if (logout != null) {
                pending.remove(Row.N0B);
                record(jobId, epoch, deviceId, Row.N0B, logout);
            }
            if (state == JobState.FAILED) {
                for (Row row : pending) {
                    record(jobId, epoch, deviceId, row, CitrixAdcMeasurementProjection.notSent(row, reason));
                }
            }
        } catch (RuntimeException notRecorded) {
            if (state == JobState.COMPLETED) {
                state = JobState.OUTCOME_UNKNOWN;
                reason = "MEASUREMENT_NOT_RECORDED";
            }
        }
        finish(jobId, epoch, state, reason);
    }

    /** N0a and the enabled reads; {@code null} when they all ran, otherwise why the run stopped. */
    private String sessionAndReads(String jobId, long epoch, String deviceId, CitrixAdcRestChannel.Target target,
            String credentialRef, List<Row> rows, List<Row> pending, Run run) {
        long runStarted = nanoClock.getAsLong();
        int step = 0;
        for (Row row : rows) {
            if (row.logout()) continue;
            if (Duration.ofNanos(Math.max(0L, nanoClock.getAsLong() - runStarted)).toMillis()
                    >= CitrixAdcCommandMeasurement.RUN_CEILING_MS) {
                return "RUN_CEILING_REACHED";
            }
            try {
                space(run);
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
                throw new Abort(JobState.FAILED, "INTERRUPTED");
            }
            Map<String, Object> projection = measure(jobId, epoch, deviceId, target, credentialRef, row, step++, run);
            pending.remove(row);
            // A changed certificate ends the job: nothing further is sent to this endpoint, the logout included.
            if (run.certificateChanged) return CERTIFICATE_CHANGED;
            if (row.login() && !CitrixAdcMeasurementProjection.Outcome.OK.name().equals(projection.get("outcome"))) {
                return String.valueOf(projection.get("outcome"));
            }
        }
        return null;
    }

    private void space(Run run) throws InterruptedException {
        if (run.lastStart != Long.MIN_VALUE) {
            long waitMs = CitrixAdcCommandMeasurement.MIN_REQUEST_SPACING_MS
                    - Duration.ofNanos(Math.max(0L, nanoClock.getAsLong() - run.lastStart)).toMillis();
            if (waitMs > 0) sleeper.sleepMs(waitMs);
        }
        run.lastStart = nanoClock.getAsLong();
    }

    /** One row before the logout: gate again, ledger, one request, projection, wipe. */
    private Map<String, Object> measure(String jobId, long epoch, String deviceId, CitrixAdcRestChannel.Target target,
            String credentialRef, Row row, int step, Run run) {
        GateResolution.Known gate = CitrixAdcCommandMeasurement.issuable(row.literal(), settings, gates)
                .orElseThrow(() -> new Abort(JobState.FAILED, "GATE_NOT_KNOWN"));
        if (row.read() && run.cookie == null) throw new Abort(JobState.FAILED, "SESSION_NOT_STARTED");
        if (!attempts.findByJobAndStep(jobId, step).isEmpty()) throw new Abort(JobState.OUTCOME_UNKNOWN, "PRIOR_ATTEMPT_NOT_REPLAYED");
        String attempt = attempts.insertPreContact(jobId, epoch, step, gate.gateId(), "read", 1);
        if (attempt == null || !attempts.markBoundaryCrossed(attempt, epoch))
            throw new Abort(JobState.OUTCOME_UNKNOWN, "PRE_CONTACT_UNCERTAIN");
        Duration timeout = Duration.ofSeconds(gate.timeoutS());
        long started = nanoClock.getAsLong();
        CitrixAdcRestChannel.Exchange exchange;
        try {
            exchange = row.login()
                    ? channel.login(target, row.pathAndQuery(), credentialRef, timeout,
                            CitrixAdcCommandMeasurement.RESPONSE_CAP_BYTES)
                    : channel.get(target, row.pathAndQuery(), run.cookie, timeout, CitrixAdcCommandMeasurement.RESPONSE_CAP_BYTES);
        } catch (RuntimeException channelFailure) {
            exchange = new CitrixAdcRestChannel.Exchange.Failed(CitrixAdcRestChannel.Failure.CHANNEL_FAILED);
        }
        // Held before anything is recorded: whatever fails next, the session is logged out.
        if (row.login() && exchange instanceof CitrixAdcRestChannel.Exchange.Answered answered) {
            run.cookie = answered.sessionCookie();
        }
        if (exchange instanceof CitrixAdcRestChannel.Exchange.Failed failed
                && failed.failure() == CitrixAdcRestChannel.Failure.CERTIFICATE_CHANGED) {
            run.certificateChanged = true;
        }
        Map<String, Object> projection = projectAndWipe(row, exchange, started);
        if (!writeOutcome(attempt, epoch, exchange, projection))
            throw new Abort(JobState.OUTCOME_UNKNOWN, "ATTEMPT_RECORD_FAILED");
        record(jobId, epoch, deviceId, row, projection);
        return projection;
    }

    /**
     * N0b. Sent outside the job's cancellation and with the thread's interrupt held back, so a cancelled or interrupted run
     * still closes its session; the ledger is written when it can be, and its failure does not stop the request.
     */
    private Map<String, Object> logout(String jobId, long epoch, CitrixAdcRestChannel.Target target, GateResolution.Known gate,
            int step, Run run) {
        boolean interrupted = Thread.interrupted();
        try (JobCancellationScope notCancellable = new JobCancellationScope(() -> false)) {
            String attempt = null;
            try {
                attempt = attempts.insertPreContact(jobId, epoch, step, gate.gateId(), "read", 1);
                if (attempt != null && !attempts.markBoundaryCrossed(attempt, epoch)) attempt = null;
            } catch (RuntimeException notLedgered) {
                attempt = null;
            }
            try {
                space(run);
            } catch (InterruptedException again) {
                interrupted = true;
            }
            long started = nanoClock.getAsLong();
            CitrixAdcRestChannel.Exchange exchange;
            try {
                exchange = channel.logout(target, Row.N0B.pathAndQuery(), run.cookie, Duration.ofSeconds(gate.timeoutS()),
                        CitrixAdcCommandMeasurement.RESPONSE_CAP_BYTES);
            } catch (RuntimeException channelFailure) {
                exchange = new CitrixAdcRestChannel.Exchange.Failed(CitrixAdcRestChannel.Failure.CHANNEL_FAILED);
            }
            Map<String, Object> projection = projectAndWipe(Row.N0B, exchange, started);
            try {
                if (attempt != null) writeOutcome(attempt, epoch, exchange, projection);
            } catch (RuntimeException notRecorded) {
                // the session is closed either way
            }
            return projection;
        } finally {
            if (interrupted) Thread.currentThread().interrupt();
        }
    }

    private Map<String, Object> projectAndWipe(Row row, CitrixAdcRestChannel.Exchange exchange, long started) {
        long elapsedMs = Duration.ofNanos(Math.max(0L, nanoClock.getAsLong() - started)).toMillis();
        try {
            return CitrixAdcMeasurementProjection.project(row, exchange, elapsedMs);
        } finally {
            if (exchange instanceof CitrixAdcRestChannel.Exchange.Answered answered) Arrays.fill(answered.body(), (byte) 0);
        }
    }

    private boolean writeOutcome(String attempt, long epoch, CitrixAdcRestChannel.Exchange exchange,
            Map<String, Object> projection) {
        String outcome = String.valueOf(projection.get("outcome"));
        boolean ok = CitrixAdcMeasurementProjection.Outcome.OK.name().equals(outcome)
                && "MEASURED".equals(projection.get("rowState"));
        Long bytes = exchange instanceof CitrixAdcRestChannel.Exchange.Answered answered ? answered.bytes() : null;
        return attempts.writeOutcome(attempt, epoch, ok ? "MATCHED" : "EXPECTATION_UNMET", ok ? null : outcome, ok, bytes, null,
                null);
    }

    private void record(String jobId, long epoch, String deviceId, Row row, Map<String, Object> projection) {
        String text;
        try {
            text = json.writeValueAsString(new LinkedHashMap<>(projection));
        } catch (Exception unwritable) {
            throw new Abort(JobState.OUTCOME_UNKNOWN, "MEASUREMENT_NOT_RECORDED");
        }
        if (!measurements.record(jobId, epoch, deviceId, CitrixAdcCommandMeasurement.VENDOR, row.source(), text))
            throw new Abort(JobState.OUTCOME_UNKNOWN, "MEASUREMENT_NOT_RECORDED");
    }

    private void reject(String jobId, long epoch, String code) {
        leases.transitionState(jobId, epoch, JobState.CLAIMED, JobState.REJECTED, ACTOR, "citrix_measurement_claim_check", code);
    }

    private void finish(String jobId, long epoch, JobState state, String reason) {
        leases.transitionState(jobId, epoch, JobState.EXECUTING, state, ACTOR, "citrix_measurement_finished", reason);
    }
}
