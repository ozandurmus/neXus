package com.securityexpert.nexus.ui2.worker.diagnostic;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.function.LongSupplier;

import com.securityexpert.nexus.ui2.capability.GateRegistryPort;
import com.securityexpert.nexus.ui2.capability.GateResolution;
import com.securityexpert.nexus.ui2.jobs.JobState;
import com.securityexpert.nexus.ui2.jobs.diagnostic.ApicCommandMeasurement;
import com.securityexpert.nexus.ui2.jobs.diagnostic.ApicCommandMeasurement.Row;
import com.securityexpert.nexus.ui2.jobs.diagnostic.ApicRead;
import com.securityexpert.nexus.ui2.jobs.lease.JobLeaseRepository;
import com.securityexpert.nexus.ui2.jobs.stepattempt.JobStepAttemptRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceConfirmFacts;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRecord;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.topology.TopologyRow;
import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository;
import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.Outcome;
import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.Request;
import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.RequestResult;
import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.RunState;
import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.SourceKind;
import com.securityexpert.nexus.ui2.platform.DeviceEnrollmentState;
import com.securityexpert.nexus.ui2.worker.inventory.aci.AciAnswer;
import com.securityexpert.nexus.ui2.worker.inventory.aci.AciParsers;
import com.securityexpert.nexus.ui2.worker.inventory.aci.AciRead;

/**
 * The two Cisco ACI APIC jobs of docs/design/SWITCH_AND_ACI_REGULAR_READ_CONTRACT_2026_12_24.md (lane A4), both started by
 * hand by a security_admin, both over the {@link ApicRestChannel}:
 *
 * <ul>
 *   <li>{@code device_confirm_cisco_apic} (4.2): a DRAFT unit becomes ENROLLED when its certificate is the pinned one, the
 *       login (A0a) succeeds, one page of A1 is answered and the session is ended (A0b). No fabric identity is recorded: it
 *       stays UNKNOWN.</li>
 *   <li>{@code apic_topology_read} (3.2): the sixteen requests in their order, parsed and stored (V439). Per request 30 s and
 *       16 MiB, at most 200 pages per read, 15 minutes per run, at most 2 requests per second, one login, no retry.</li>
 * </ul>
 *
 * <p><b>Failure behaviour (3.4).</b> A connection, login or trust failure fails the run; a changed pinned certificate stops
 * before the request and nothing further is sent, the session end included. A read that is refused, unreadable or timed out
 * fails its class only and the next one is read; over a limit or a changed total is TRUNCATED or INCONSISTENT and never used in
 * part. A lost or ending session (HTTP 401 or 403, or 60 s before the login answer's {@code refreshTimeoutSeconds}) leaves the
 * rest unsent and the run PARTIAL. An unexpected class or a secret-shaped property stops the run. A class that was not read
 * completely keeps its earlier rows. A0b is sent in every case in which a session is held, the changed certificate apart.</p>
 *
 * <p>A failed job raises the existing job failure notification; the job fails when the run stored nothing, and also on a trust
 * failure or unexpected content.</p>
 */
public final class ApicSourceJobExecutor {
    static final String ACTOR = "system:worker";
    static final String CERTIFICATE_CHANGED = ApicRestChannel.Failure.CERTIFICATE_CHANGED.name();

    /** Waits between two request starts (at most 2 requests per second). */
    @FunctionalInterface
    public interface Sleeper {
        void sleepMs(long millis) throws InterruptedException;
    }

    private final JobLeaseRepository leases;
    private final JobStepAttemptRepository attempts;
    private final DeviceRepository devices;
    private final ApicRestChannel channel;
    private final GateRegistryPort gates;
    private final TopologySourceRepository sources;
    private final ApicTopologyRows rows;
    private final LongSupplier nanoClock;
    private final Sleeper sleeper;
    private final Clock clock;

    /** {@code sealingKey}: the keyed-hash key for names and object ids, at least 16 bytes; the same on every run. */
    public ApicSourceJobExecutor(JobLeaseRepository leases, JobStepAttemptRepository attempts, DeviceRepository devices,
            ApicRestChannel channel, GateRegistryPort gates, TopologySourceRepository sources, byte[] sealingKey) {
        this(leases, attempts, devices, channel, gates, sources, sealingKey, System::nanoTime, Thread::sleep, Clock.systemUTC());
    }

    ApicSourceJobExecutor(JobLeaseRepository leases, JobStepAttemptRepository attempts, DeviceRepository devices,
            ApicRestChannel channel, GateRegistryPort gates, TopologySourceRepository sources, byte[] sealingKey,
            LongSupplier nanoClock, Sleeper sleeper, Clock clock) {
        this.leases = leases; this.attempts = attempts; this.devices = devices; this.channel = channel; this.gates = gates;
        this.sources = sources;
        this.rows = new ApicTopologyRows(new com.securityexpert.nexus.ui2.persistence.topology.TopologyNameSealer(sealingKey));
        this.nanoClock = nanoClock; this.sleeper = sleeper; this.clock = clock;
    }

    /** A step the job could not record, a withdrawn gate or a lost lease: nothing further is sent, A0b included. */
    private static final class Abort extends RuntimeException {
        final JobState state; final String code;
        Abort(JobState state, String code) { super(code, null, false, false); this.state = state; this.code = code; }
    }

    /** The one session of a run: its token (memory only), timing and request spacing. */
    private final class Session {
        final String jobId; final long epoch; final ApicRestChannel.Target target; final String credentialRef;
        final long started = nanoClock.getAsLong();
        long lastStart = Long.MIN_VALUE;
        long sessionStarted;
        int step;
        char[] token;
        Long refreshTimeoutSeconds;
        String pendingAttempt;
        /** Why nothing further is read; null while the run goes on. */
        String stopReason;
        /** True when the stop is one the job fails on, whatever was already stored. */
        boolean failsJob;

        Session(String jobId, long epoch, ApicRestChannel.Target target, String credentialRef) {
            this.jobId = jobId; this.epoch = epoch; this.target = target; this.credentialRef = credentialRef;
        }

        /** The reason no further request may start: the run ceiling, or the session about to end. */
        String limitReached() {
            long elapsed = millisSince(started);
            if (elapsed >= ApicCommandMeasurement.RUN_CEILING_MS) return "RUN_CEILING_REACHED";
            if (token != null && refreshTimeoutSeconds != null
                    && millisSince(sessionStarted) >= refreshTimeoutSeconds * 1000L - ApicCommandMeasurement.SESSION_MARGIN_MS) {
                return "SESSION_ENDING";
            }
            return null;
        }

        void stop(String reason, boolean fails) {
            if (stopReason == null) stopReason = reason;
            failsJob |= fails;
        }

        void certificateChanged() {
            stopReason = CERTIFICATE_CHANGED;
            failsJob = true;
            wipe();
        }

        void wipe() {
            if (token != null) Arrays.fill(token, '\0');
            token = null;
        }
    }

    // ------------------------------------------------------------------ confirm

    public void confirm(String jobId, long epoch, String deviceId, String host, int port, String credentialRef) {
        Optional<String> refusal = refusal(deviceId, host, credentialRef, ApicRead.CONFIRM_ROWS, true);
        if (refusal.isPresent()) {
            reject(jobId, epoch, "confirm_claim_time_device_check", refusal.get());
            return;
        }
        if (!leases.transitionState(jobId, epoch, JobState.CLAIMED, JobState.EXECUTING, ACTOR, "confirm_claim_to_executing")) return;
        Session session = new Session(jobId, epoch, new ApicRestChannel.Target(host, port), credentialRef);
        try {
            if (!attempts.findByJobAndStep(jobId, 0).isEmpty()) throw new Abort(JobState.OUTCOME_UNKNOWN, "PRIOR_ATTEMPT_NOT_REPLAYED");
            boolean answered = false;
            if (login(session)) {
                answered = onePage(session);
                logout(session);
            }
            if (!answered || session.stopReason != null) {
                finish(jobId, epoch, JobState.FAILED, "confirm_failed",
                        session.stopReason == null ? "APIC_READ_PAGE_NOT_ANSWERED" : session.stopReason);
                return;
            }
            // Contract 4.2: the fabric identity is not measured; every identity column stays empty (shown UNKNOWN).
            DeviceConfirmFacts facts = new DeviceConfirmFacts(Optional.empty(), Optional.empty(), Optional.empty(),
                    Optional.empty(), Optional.empty(), Optional.empty(), DeviceConfirmFacts.IDENTITY_MISMATCH_NONE,
                    Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty(),
                    DeviceConfirmFacts.PEER_FOLLOW_NONE, Optional.empty());
            if (!devices.recordConfirmSuccess(deviceId, facts, ACTOR, "confirm_completed")) {
                finish(jobId, epoch, JobState.FAILED, "confirm_failed", "device_confirm_write_conflict");
                return;
            }
            finish(jobId, epoch, JobState.COMPLETED, "confirm_completed", "APIC_CONFIRMED_IDENTITY_UNKNOWN");
        } catch (Abort abort) {
            finish(jobId, epoch, abort.state, "confirm_failed", abort.code);
        } catch (Exception failure) {
            com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime.rethrow(failure);
            finish(jobId, epoch, JobState.OUTCOME_UNKNOWN, "confirm_failed", "APIC_CONFIRM_OUTCOME_UNCERTAIN");
        } finally {
            session.wipe();
        }
    }

    /** One page of A1, answered as an APIC class read; nothing of it is kept. */
    private boolean onePage(Session session) {
        if (session.stopReason != null) return false;
        long sent = beforeRequest(session, Row.A1);
        ApicRestChannel.Exchange exchange = get(session, Row.A1, 0);
        String outcome = "OK";
        try {
            if (exchange instanceof ApicRestChannel.Exchange.Failed failed) {
                outcome = failed.failure().name();
                if (failed.failure() == ApicRestChannel.Failure.CERTIFICATE_CHANGED) session.certificateChanged();
            } else {
                ApicRestChannel.Exchange.Answered answered = (ApicRestChannel.Exchange.Answered) exchange;
                if (answered.status() != 200 || answered.overCap()) {
                    outcome = "HTTP_ERROR";
                } else {
                    AciAnswer answer = AciParsers.VRFS.answer();
                    // True: the page is good and the count says more follow.
                    if (!answer.page(answered.body()) && !AciParsers.VRFS.read(answer).usable()) outcome = "UNREADABLE";
                }
            }
        } finally {
            wipe(exchange);
        }
        afterRequest(session, sent, outcome);
        return "OK".equals(outcome);
    }

    // ------------------------------------------------------------------ read

    public void read(String jobId, long epoch, String deviceId, String host, int port, String credentialRef) {
        Optional<String> refusal = refusal(deviceId, host, credentialRef, ApicRead.ISSUE_ORDER, false);
        if (refusal.isPresent()) {
            reject(jobId, epoch, "apic_read_claim_check", refusal.get());
            return;
        }
        if (!leases.transitionState(jobId, epoch, JobState.CLAIMED, JobState.EXECUTING, ACTOR, "apic_read_start")) return;
        Session session = new Session(jobId, epoch, new ApicRestChannel.Target(host, port), credentialRef);
        List<RequestResult> results = new ArrayList<>();
        String runId = null;
        try {
            if (!attempts.findByJobAndStep(jobId, 0).isEmpty()) throw new Abort(JobState.OUTCOME_UNKNOWN, "PRIOR_ATTEMPT_NOT_REPLAYED");
            runId = sources.startRun(ACTOR, deviceId, SourceKind.ACI_APIC, now());
            boolean started = login(session);
            results.add(new RequestResult(Request.A0a, started ? Outcome.OK : Outcome.HTTP_ERROR, null, now(), List.of()));
            if (started) {
                for (Row row : ApicRead.ISSUE_ORDER) {
                    if (row.session()) continue;
                    String limit = session.limitReached();
                    if (limit != null) session.stop(limit, false);
                    if (session.stopReason != null) break;
                    results.add(readClass(session, row));
                }
                if (logout(session)) results.add(new RequestResult(Request.A0b, Outcome.OK, null, now(), List.of()));
            }
            end(session, runId, results);
        } catch (Abort abort) {
            store(runId, abort.code, results);
            finish(jobId, epoch, abort.state, "apic_read_finished", abort.code);
        } catch (Exception failure) {
            com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime.rethrow(failure);
            store(runId, "APIC_READ_OUTCOME_UNCERTAIN", List.of());
            finish(jobId, epoch, JobState.OUTCOME_UNKNOWN, "apic_read_finished", "APIC_READ_OUTCOME_UNCERTAIN");
        } finally {
            session.wipe();
        }
    }

    /** Stores what was read and ends the job. */
    private void end(Session session, String runId, List<RequestResult> results) {
        String failureCode = session.stopReason;
        if (failureCode == null && results.stream().anyMatch(r -> r.request().data() && r.outcome() != Outcome.OK)) {
            failureCode = "CLASS_NOT_READ";
        }
        RunState state = store(runId, failureCode, results);
        if (state == null) {
            finish(session.jobId, session.epoch, JobState.FAILED, "apic_read_finished", "APIC_READ_NOT_STORED");
        } else if (state == RunState.FAILED || session.failsJob) {
            finish(session.jobId, session.epoch, JobState.FAILED, "apic_read_finished",
                    failureCode == null ? "APIC_READ_FAILED" : failureCode);
        } else {
            finish(session.jobId, session.epoch, JobState.COMPLETED, "apic_read_finished",
                    state == RunState.COMPLETE ? "APIC_READ_COMPLETE" : "APIC_READ_PARTIAL");
        }
    }

    /**
     * Ends the run record; null when it could not be written. A request that is not named is {@code NOT_SENT} and keeps its
     * earlier rows, so a run whose rows were refused is ended without them.
     */
    private RunState store(String runId, String failureCode, List<RequestResult> results) {
        if (runId == null) return null;
        try {
            return sources.finishRun(ACTOR, runId, now(), failureCode, results);
        } catch (RuntimeException refused) {
            try {
                sources.finishRun(ACTOR, runId, now(), "APIC_READ_NOT_STORED", List.of());
            } catch (RuntimeException stillRunning) {
                // the job ends failed either way
            }
            return null;
        }
    }

    /** One read across its pages. */
    private RequestResult readClass(Session session, Row row) {
        AciParsers.Parser<?> parser = AciParsers.ALL.stream().filter(p -> p.row() == row).findFirst().orElseThrow();
        Request request = Request.valueOf(row.token());
        AciAnswer answer = parser.answer();
        for (int page = 0; page < ApicCommandMeasurement.MAX_PAGES; page++) {
            if (page > 0) {
                String limit = session.limitReached();
                if (limit != null) {
                    session.stop(limit, false);
                    return failed(request, Outcome.TRUNCATED);
                }
            }
            long sent = beforeRequest(session, row);
            ApicRestChannel.Exchange exchange = get(session, row, page);
            Outcome problem = null;
            String code = "OK";
            boolean more = false;
            try {
                if (exchange instanceof ApicRestChannel.Exchange.Failed failure) {
                    code = failure.failure().name();
                    switch (failure.failure()) {
                        case CERTIFICATE_CHANGED -> {
                            session.certificateChanged();
                            problem = Outcome.NOT_SENT;
                        }
                        case TLS_REFUSED -> {
                            session.stop(code, true);
                            problem = Outcome.HTTP_ERROR;
                        }
                        case TIMEOUT -> problem = Outcome.TIMEOUT;
                        case CHANNEL_FAILED -> problem = Outcome.UNREADABLE;
                    }
                } else {
                    ApicRestChannel.Exchange.Answered answered = (ApicRestChannel.Exchange.Answered) exchange;
                    if (answered.overCap()) {
                        problem = Outcome.TRUNCATED;
                        code = "OVER_CAP";
                    } else if (answered.status() == 401 || answered.status() == 403) {
                        session.stop("SESSION_LOST", false);
                        problem = Outcome.HTTP_ERROR;
                        code = "SESSION_LOST";
                    } else if (answered.status() != 200) {
                        problem = Outcome.HTTP_ERROR;
                        code = "HTTP_ERROR";
                    } else {
                        more = answer.page(answered.body());
                    }
                }
            } finally {
                wipe(exchange);
            }
            afterRequest(session, sent, code);
            if (problem != null) return failed(request, problem);
            if (!more) break;
        }
        return result(session, request, parser.read(answer));
    }

    private RequestResult result(Session session, Request request, AciRead<?> read) {
        Outcome outcome = switch (read.state()) {
            case COMPLETE, EMPTY -> Outcome.OK;
            case TRUNCATED, OVER_LIMIT -> Outcome.TRUNCATED;
            case INCOMPLETE, INCONSISTENT -> Outcome.INCONSISTENT;
            case ERROR_ANSWER -> Outcome.DEVICE_ERROR;
            case NOT_JSON, MALFORMED -> Outcome.UNREADABLE;
            case UNEXPECTED_CONTENT, SECRET_SHAPED -> Outcome.UNEXPECTED_CONTENT;
        };
        if (outcome == Outcome.UNEXPECTED_CONTENT) session.stop("UNEXPECTED_CONTENT", true);
        if (outcome != Outcome.OK) return failed(request, outcome);
        List<TopologyRow> stored = new ArrayList<>();
        try {
            for (Object object : read.objects()) stored.addAll(rows.of(object));
        } catch (ApicTopologyRows.Unreadable unreadable) {
            return failed(request, Outcome.UNREADABLE);
        }
        return new RequestResult(request, Outcome.OK, read.objects().size(), now(), stored);
    }

    private RequestResult failed(Request request, Outcome outcome) {
        return new RequestResult(request, outcome, null, now(), List.of());
    }

    // ------------------------------------------------------------------ session and requests

    /** A0a: true when a session started; otherwise the stop reason is set and the job fails. */
    private boolean login(Session session) {
        long sent = beforeRequest(session, Row.A0A);
        ApicRestChannel.Exchange exchange = send(() -> channel.login(session.target, Row.A0A.pathAndQuery(), session.credentialRef,
                timeout(), ApicCommandMeasurement.RESPONSE_CAP_BYTES));
        ApicMeasurementProjection.Session answer;
        try {
            answer = ApicMeasurementProjection.session(Row.A0A, exchange, millisSince(sent));
        } finally {
            wipe(exchange);
        }
        String reason = null;
        if (!answer.started()) {
            reason = CERTIFICATE_CHANGED.equals(answer.projection().get("reason")) ? CERTIFICATE_CHANGED
                    : "WITHDRAWN".equals(answer.projection().get("rowState")) ? "SESSION_START_WITHDRAWN"
                    : String.valueOf(answer.projection().get("outcome"));
        }
        try {
            afterRequest(session, sent, reason == null ? "OK" : reason);
        } catch (RuntimeException notRecorded) {
            if (answer.token() != null) Arrays.fill(answer.token(), '\0');
            throw notRecorded;
        }
        if (reason != null) {
            session.stop(reason, true);
            return false;
        }
        session.token = answer.token();
        session.refreshTimeoutSeconds = answer.refreshTimeoutSeconds();
        session.sessionStarted = nanoClock.getAsLong();
        return true;
    }

    /** A0b while a session is held; its outcome is recorded and ignored (CT-A1), a changed certificate apart. */
    private boolean logout(Session session) {
        if (session.token == null) return false;
        long sent = beforeRequest(session, Row.A0B);
        char[] token = session.token;
        ApicRestChannel.Exchange exchange = send(() -> channel.logout(session.target, Row.A0B.pathAndQuery(), session.credentialRef,
                token, timeout(), ApicCommandMeasurement.RESPONSE_CAP_BYTES));
        String code = "OK";
        try {
            if (exchange instanceof ApicRestChannel.Exchange.Failed failure) {
                code = failure.failure().name();
                if (failure.failure() == ApicRestChannel.Failure.CERTIFICATE_CHANGED) session.certificateChanged();
            } else if (((ApicRestChannel.Exchange.Answered) exchange).status() != 200) {
                code = "HTTP_ERROR";
            }
        } finally {
            wipe(exchange);
        }
        afterRequest(session, sent, code);
        session.wipe();
        return "OK".equals(code);
    }

    private ApicRestChannel.Exchange get(Session session, Row row, int page) {
        String requestTarget = row.requestTarget(page);
        char[] token = session.token;
        return send(() -> channel.get(session.target, requestTarget, token, timeout(), ApicCommandMeasurement.RESPONSE_CAP_BYTES));
    }

    private interface Call {
        ApicRestChannel.Exchange send();
    }

    private static ApicRestChannel.Exchange send(Call call) {
        try {
            ApicRestChannel.Exchange exchange = call.send();
            return exchange == null ? new ApicRestChannel.Exchange.Failed(ApicRestChannel.Failure.CHANNEL_FAILED) : exchange;
        } catch (RuntimeException channelFailure) {
            return new ApicRestChannel.Exchange.Failed(ApicRestChannel.Failure.CHANNEL_FAILED);
        }
    }

    /** Spacing, the gate again, the ledger before contact. Returns the request's start on the job's clock. */
    private long beforeRequest(Session session, Row row) {
        if (session.lastStart != Long.MIN_VALUE) {
            long waitMs = ApicCommandMeasurement.MIN_REQUEST_SPACING_MS - millisSince(session.lastStart);
            if (waitMs > 0) pause(waitMs);
        }
        GateResolution.Known gate = ApicRead.gate(row, gates).orElseThrow(() -> new Abort(JobState.FAILED, "GATE_NOT_KNOWN"));
        if (row != Row.A0A && session.token == null) throw new Abort(JobState.FAILED, "SESSION_NOT_STARTED");
        int step = session.step++;
        if (!attempts.findByJobAndStep(session.jobId, step).isEmpty()) {
            throw new Abort(JobState.OUTCOME_UNKNOWN, "PRIOR_ATTEMPT_NOT_REPLAYED");
        }
        String attempt = attempts.insertPreContact(session.jobId, session.epoch, step, gate.gateId(), "read", 1);
        if (attempt == null || !attempts.markBoundaryCrossed(attempt, session.epoch)) {
            throw new Abort(JobState.OUTCOME_UNKNOWN, "PRE_CONTACT_UNCERTAIN");
        }
        session.pendingAttempt = attempt;
        session.lastStart = nanoClock.getAsLong();
        return session.lastStart;
    }

    /** The ledger outcome of the request {@link #beforeRequest} opened: a closed code, never a text of the source. */
    private void afterRequest(Session session, long sent, String code) {
        boolean ok = "OK".equals(code);
        String attempt = session.pendingAttempt;
        session.pendingAttempt = null;
        if (attempt == null || !attempts.writeOutcome(attempt, session.epoch, ok ? "MATCHED" : "EXPECTATION_UNMET",
                ok ? null : code, ok, null, null, null)) {
            throw new Abort(JobState.OUTCOME_UNKNOWN, "ATTEMPT_RECORD_FAILED");
        }
    }

    /** Why the job may not contact the unit; empty when it may. */
    private Optional<String> refusal(String deviceId, String host, String credentialRef, List<Row> requests, boolean confirm) {
        Optional<DeviceRecord> device = devices.find(deviceId);
        var endpoint = devices.findEndpointByDeviceId(deviceId)
                .filter(e -> deviceId.equals(e.deviceId()) && "https".equals(e.transportKind()));
        boolean state = device.isPresent() && (confirm ? device.get().enrollmentState() == DeviceEnrollmentState.DRAFT
                : device.get().enrollmentState().permitsReadCollection());
        if (!state || device.get().disabled() || !ApicRead.VENDOR.equals(device.get().vendorHint())
                || !ApicRead.DEVICE_ROLE.equals(device.get().role()) || endpoint.isEmpty() || host == null
                || credentialRef == null || (!confirm && sources == null)) {
            return Optional.of("DEVICE_NOT_ELIGIBLE_AT_CLAIM_TIME");
        }
        for (Row row : requests) {
            if (ApicRead.gate(row, gates).isEmpty()) return Optional.of("APIC_READ_GATE_NOT_KNOWN");
        }
        // A channel that cannot prove the endpoint sends nothing (the certificate pin).
        if (channel == null || !channel.available()) return Optional.of("APIC_TLS_TRUST_NOT_AVAILABLE");
        return Optional.empty();
    }

    private void pause(long millis) {
        try {
            sleeper.sleepMs(millis);
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            throw new Abort(JobState.FAILED, "INTERRUPTED");
        }
    }

    private long millisSince(long since) {
        return Duration.ofNanos(Math.max(0L, nanoClock.getAsLong() - since)).toMillis();
    }

    private Instant now() {
        return clock.instant();
    }

    private static Duration timeout() {
        return Duration.ofSeconds(ApicCommandMeasurement.REQUEST_TIMEOUT_S);
    }

    private static void wipe(ApicRestChannel.Exchange exchange) {
        if (exchange instanceof ApicRestChannel.Exchange.Answered answered) Arrays.fill(answered.body(), (byte) 0);
    }

    private void reject(String jobId, long epoch, String actionId, String code) {
        leases.transitionState(jobId, epoch, JobState.CLAIMED, JobState.REJECTED, ACTOR, actionId, code);
    }

    private void finish(String jobId, long epoch, JobState state, String actionId, String reason) {
        leases.transitionState(jobId, epoch, JobState.EXECUTING, state, ACTOR, actionId, reason);
    }
}
