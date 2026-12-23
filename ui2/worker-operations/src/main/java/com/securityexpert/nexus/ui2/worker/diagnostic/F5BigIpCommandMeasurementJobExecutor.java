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
import com.securityexpert.nexus.ui2.jobs.diagnostic.F5BigIpCommandMeasurement;
import com.securityexpert.nexus.ui2.jobs.diagnostic.F5BigIpCommandMeasurement.Row;
import com.securityexpert.nexus.ui2.jobs.lease.JobLeaseRepository;
import com.securityexpert.nexus.ui2.jobs.stepattempt.JobStepAttemptRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRecord;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.diagnostic.SystemLogMeasurementRepository;

/**
 * The {@code f5_bigip_command_measurement} job (PO 2026-12-17; docs/design/F5_BIGIP_COMMAND_GATE_PROPOSAL_2026_12_16.md sections
 * 2-4): one security_admin-started measurement of the enabled F5 BIG-IP rows on one unit, over the {@link F5RestChannel}.
 *
 * <ul>
 *   <li><b>Certificate</b>: the endpoint's pinned certificate (2026-12-23). A changed one is refused in the handshake, before
 *       the request; the job ends {@code CERTIFICATE_CHANGED} and sends nothing further.</li>
 *   <li><b>Before any contact</b>: the device is an enrolled, enabled {@code f5_bigip} gateway with an HTTPS endpoint, the
 *       server setting {@value F5BigIpCommandMeasurement#ALLOWED_SETTING} enables at least one row (always with F0a), every
 *       enabled row resolves to its own MEASUREMENT_ONLY gate, and the channel is available. Otherwise the job is rejected and
 *       nothing is contacted.</li>
 *   <li>One F0a per run, first; its one token is sent on every read row of the run and wiped when the run ends. A failed or
 *       withdrawn F0a ends the run: no read is sent and the rest is recorded {@code NOT_SENT}. No logout (F0b not proposed).</li>
 *   <li>The enabled rows in the approved issue order, strictly serial, at most 2 requests per second, each resolved again
 *       right before it is sent, ledgered like every device step, sent once (no retry, a recorded attempt is never replayed).
 *       A failure, timeout or refusal ends that row with its outcome class; the run continues with the next row. The run
 *       ceiling of 15 minutes stops the run; the rows not sent are recorded {@code NOT_SENT}.</li>
 *   <li>The answer is held in memory only (at most 16 MiB), turned into the {@link F5MeasurementProjection} and wiped. Only the
 *       projection is stored ({@code system_log_measurement}, vendor {@code f5_bigip}, source = the row's gate id). No parsing
 *       into inventory or topology.</li>
 * </ul>
 */
public final class F5BigIpCommandMeasurementJobExecutor {
    static final String ACTOR = "system:worker";
    static final String CERTIFICATE_CHANGED = F5RestChannel.Failure.CERTIFICATE_CHANGED.name();

    /** Waits between two request starts (gate item 6, at most 2 requests per second). */
    @FunctionalInterface
    public interface Sleeper {
        void sleepMs(long millis) throws InterruptedException;
    }

    private final JobLeaseRepository leases;
    private final JobStepAttemptRepository attempts;
    private final DeviceRepository devices;
    private final F5RestChannel channel;
    private final GateRegistryPort gates;
    private final SystemLogMeasurementRepository measurements;
    private final F5BigIpCommandMeasurement.Settings settings;
    private final LongSupplier nanoClock;
    private final Sleeper sleeper;
    private final ObjectMapper json = new ObjectMapper();

    public F5BigIpCommandMeasurementJobExecutor(JobLeaseRepository leases, JobStepAttemptRepository attempts, DeviceRepository devices,
            F5RestChannel channel, GateRegistryPort gates, SystemLogMeasurementRepository measurements,
            F5BigIpCommandMeasurement.Settings settings) {
        this(leases, attempts, devices, channel, gates, measurements, settings, System::nanoTime, Thread::sleep);
    }

    F5BigIpCommandMeasurementJobExecutor(JobLeaseRepository leases, JobStepAttemptRepository attempts, DeviceRepository devices,
            F5RestChannel channel, GateRegistryPort gates, SystemLogMeasurementRepository measurements,
            F5BigIpCommandMeasurement.Settings settings, LongSupplier nanoClock, Sleeper sleeper) {
        this.leases = leases; this.attempts = attempts; this.devices = devices; this.channel = channel; this.gates = gates;
        this.measurements = measurements; this.settings = settings; this.nanoClock = nanoClock; this.sleeper = sleeper;
    }

    /** A step the job could not record, a withdrawn gate or a lost lease: the job stops; nothing further is sent. */
    private static final class Abort extends RuntimeException {
        final JobState state; final String code;
        Abort(JobState state, String code) { super(code, null, false, false); this.state = state; this.code = code; }
    }

    public void execute(String jobId, long epoch, String deviceId, String host, int port, String credentialRef) {
        Optional<DeviceRecord> device = devices.find(deviceId);
        var endpoint = devices.findEndpointByDeviceId(deviceId)
                .filter(e -> deviceId.equals(e.deviceId()) && "https".equals(e.transportKind()));
        if (device.isEmpty() || !TopologyMeasurementTargets.permits(F5BigIpCommandMeasurement.CAPABILITY, device.get().vendorHint(),
                device.get().enrollmentState(), device.get().disabled())
                || !F5BigIpCommandMeasurement.VENDOR.equals(device.get().vendorHint()) || !"gateway".equals(device.get().role())
                || endpoint.isEmpty() || measurements == null || settings == null || host == null || credentialRef == null) {
            reject(jobId, epoch, "F5_MEASUREMENT_UNAVAILABLE");
            return;
        }
        // The per-row server setting is checked before any contact: off (the default) means no contact at all.
        List<Row> rows = settings.allowedRows();
        if (rows.isEmpty()) {
            reject(jobId, epoch, settings.allowedSettingInvalid() ? "F5_MEASUREMENT_SETTING_INVALID" : "F5_MEASUREMENT_NOT_ALLOWED");
            return;
        }
        for (Row row : rows) {
            if (F5BigIpCommandMeasurement.issuable(row.literal(), settings, gates).isEmpty()) {
                reject(jobId, epoch, "F5_MEASUREMENT_GATE_NOT_KNOWN");
                return;
            }
        }
        // A channel that cannot prove the endpoint sends nothing (2026-12-23: the certificate pin).
        if (channel == null || !channel.available()) {
            reject(jobId, epoch, "F5_MEASUREMENT_TLS_TRUST_NOT_AVAILABLE");
            return;
        }
        if (!leases.transitionState(jobId, epoch, JobState.CLAIMED, JobState.EXECUTING, ACTOR, "f5_measurement_start")) return;
        F5RestChannel.Target target = new F5RestChannel.Target(host, port);
        List<Row> pending = new ArrayList<>(rows);
        char[] token = null;
        try {
            if (!attempts.findByJobAndStep(jobId, 0).isEmpty()) throw new Abort(JobState.OUTCOME_UNKNOWN, "PRIOR_ATTEMPT_NOT_REPLAYED");
            long runStarted = nanoClock.getAsLong();
            long lastStart = Long.MIN_VALUE;
            String stopReason = null;
            int step = 0;
            for (Row row : rows) {
                long now = nanoClock.getAsLong();
                if (Duration.ofNanos(Math.max(0L, now - runStarted)).toMillis() >= F5BigIpCommandMeasurement.RUN_CEILING_MS) {
                    stopReason = "RUN_CEILING_REACHED";
                    break;
                }
                if (lastStart != Long.MIN_VALUE) {
                    long waitMs = F5BigIpCommandMeasurement.MIN_REQUEST_SPACING_MS
                            - Duration.ofNanos(Math.max(0L, now - lastStart)).toMillis();
                    if (waitMs > 0) pause(waitMs);
                }
                lastStart = nanoClock.getAsLong();
                F5MeasurementProjection.Projected projected = measure(jobId, epoch, deviceId, target, credentialRef, row, step++, token);
                pending.remove(row);
                // A changed certificate ends the job: nothing further is sent to this endpoint.
                if (CERTIFICATE_CHANGED.equals(projected.projection().get("reason"))) {
                    if (projected.token() != null) Arrays.fill(projected.token(), '\0');
                    stopReason = CERTIFICATE_CHANGED;
                    break;
                }
                if (row.session()) {
                    token = projected.token();
                    if (token == null) {
                        Object state = projected.projection().get("rowState");
                        stopReason = "WITHDRAWN".equals(state) ? "SESSION_START_WITHDRAWN"
                                : String.valueOf(projected.projection().get("outcome"));
                        break;
                    }
                }
            }
            if (stopReason != null) {
                recordNotSent(jobId, epoch, deviceId, pending, stopReason);
                finish(jobId, epoch, JobState.FAILED, stopReason);
            } else {
                finish(jobId, epoch, JobState.COMPLETED, "F5_MEASUREMENT_RECORDED");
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
            finish(jobId, epoch, JobState.OUTCOME_UNKNOWN, "F5_MEASUREMENT_OUTCOME_UNCERTAIN");
        } finally {
            if (token != null) Arrays.fill(token, '\0');
        }
    }

    private void pause(long millis) {
        try {
            sleeper.sleepMs(millis);
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            throw new Abort(JobState.FAILED, "INTERRUPTED");
        }
    }

    /** One row: gate again, ledger, one request, projection, wipe. */
    private F5MeasurementProjection.Projected measure(String jobId, long epoch, String deviceId, F5RestChannel.Target target,
            String credentialRef, Row row, int step, char[] token) {
        GateResolution.Known gate = F5BigIpCommandMeasurement.issuable(row.literal(), settings, gates)
                .orElseThrow(() -> new Abort(JobState.FAILED, "GATE_NOT_KNOWN"));
        if (!row.session() && token == null) throw new Abort(JobState.FAILED, "SESSION_NOT_STARTED");
        if (!attempts.findByJobAndStep(jobId, step).isEmpty()) throw new Abort(JobState.OUTCOME_UNKNOWN, "PRIOR_ATTEMPT_NOT_REPLAYED");
        String attempt = attempts.insertPreContact(jobId, epoch, step, gate.gateId(), "read", 1);
        if (attempt == null || !attempts.markBoundaryCrossed(attempt, epoch))
            throw new Abort(JobState.OUTCOME_UNKNOWN, "PRE_CONTACT_UNCERTAIN");
        Duration timeout = Duration.ofSeconds(gate.timeoutS());
        long started = nanoClock.getAsLong();
        F5RestChannel.Exchange exchange;
        try {
            exchange = row.session()
                    ? channel.login(target, row.pathAndQuery(), credentialRef, timeout, F5BigIpCommandMeasurement.RESPONSE_CAP_BYTES)
                    : channel.get(target, row.pathAndQuery(), token, timeout, F5BigIpCommandMeasurement.RESPONSE_CAP_BYTES);
        } catch (RuntimeException channelFailure) {
            exchange = new F5RestChannel.Exchange.Failed(F5RestChannel.Failure.CHANNEL_FAILED);
        }
        long elapsedMs = Duration.ofNanos(Math.max(0L, nanoClock.getAsLong() - started)).toMillis();
        F5MeasurementProjection.Projected projected;
        try {
            projected = F5MeasurementProjection.project(row, exchange, elapsedMs);
        } finally {
            if (exchange instanceof F5RestChannel.Exchange.Answered answered) Arrays.fill(answered.body(), (byte) 0);
        }
        Map<String, Object> projection = projected.projection();
        String outcome = String.valueOf(projection.get("outcome"));
        boolean ok = F5MeasurementProjection.Outcome.OK.name().equals(outcome) && "MEASURED".equals(projection.get("rowState"));
        Long bytes = exchange instanceof F5RestChannel.Exchange.Answered answered ? answered.bytes() : null;
        try {
            if (!attempts.writeOutcome(attempt, epoch, ok ? "MATCHED" : "EXPECTATION_UNMET", ok ? null : outcome, ok, bytes, null, null))
                throw new Abort(JobState.OUTCOME_UNKNOWN, "ATTEMPT_RECORD_FAILED");
            record(jobId, epoch, deviceId, row, projection);
        } catch (RuntimeException notRecorded) {
            if (projected.token() != null) Arrays.fill(projected.token(), '\0');
            throw notRecorded;
        }
        return projected;
    }

    private void recordNotSent(String jobId, long epoch, String deviceId, List<Row> rows, String reason) {
        for (Row row : List.copyOf(rows)) record(jobId, epoch, deviceId, row, F5MeasurementProjection.notSent(row, reason));
    }

    private void record(String jobId, long epoch, String deviceId, Row row, Map<String, Object> projection) {
        String text;
        try {
            text = json.writeValueAsString(new LinkedHashMap<>(projection));
        } catch (Exception unwritable) {
            throw new Abort(JobState.OUTCOME_UNKNOWN, "MEASUREMENT_NOT_RECORDED");
        }
        if (!measurements.record(jobId, epoch, deviceId, F5BigIpCommandMeasurement.VENDOR, row.source(), text))
            throw new Abort(JobState.OUTCOME_UNKNOWN, "MEASUREMENT_NOT_RECORDED");
    }

    private void reject(String jobId, long epoch, String code) {
        leases.transitionState(jobId, epoch, JobState.CLAIMED, JobState.REJECTED, ACTOR, "f5_measurement_claim_check", code);
    }

    private void finish(String jobId, long epoch, JobState state, String reason) {
        leases.transitionState(jobId, epoch, JobState.EXECUTING, state, ACTOR, "f5_measurement_finished", reason);
    }
}
