package com.securityexpert.nexus.ui2.worker.diagnostic;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.LongSupplier;
import java.util.function.Supplier;

import com.securityexpert.nexus.ui2.capability.GateRegistryPort;
import com.securityexpert.nexus.ui2.capability.GateResolution;
import com.securityexpert.nexus.ui2.jobs.JobState;
import com.securityexpert.nexus.ui2.jobs.diagnostic.CitrixAdcCommandMeasurement;
import com.securityexpert.nexus.ui2.jobs.diagnostic.CitrixAdcCommandMeasurement.Row;
import com.securityexpert.nexus.ui2.jobs.diagnostic.NetscalerRead;
import com.securityexpert.nexus.ui2.jobs.lease.JobLeaseRepository;
import com.securityexpert.nexus.ui2.jobs.stepattempt.JobStepAttemptRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceConfirmFacts;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRecord;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.topology.TopologyNameSealer;
import com.securityexpert.nexus.ui2.persistence.topology.TopologyRow;
import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository;
import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.Outcome;
import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.Request;
import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.RequestResult;
import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.RunState;
import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.SourceKind;
import com.securityexpert.nexus.ui2.platform.DeviceEnrollmentState;
import com.securityexpert.nexus.ui2.worker.JobCancellationScope;
import com.securityexpert.nexus.ui2.worker.inventory.netscaler.Named;
import com.securityexpert.nexus.ui2.worker.inventory.netscaler.NitroBackendParsers;
import com.securityexpert.nexus.ui2.worker.inventory.netscaler.NitroNetworkParsers;
import com.securityexpert.nexus.ui2.worker.inventory.netscaler.NitroRead;
import com.securityexpert.nexus.ui2.worker.inventory.netscaler.NitroVirtualServerParsers;
import com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime;

/**
 * The two NetScaler jobs of docs/design/NETSCALER_REGULAR_READ_CONTRACT_2026_12_24.md (lanes N5 and N6), both started by hand
 * by a security_admin, both over the {@link CitrixAdcRestChannel}:
 *
 * <ul>
 *   <li>{@code device_confirm_citrix_adc} (4.1): a DRAFT unit becomes ENROLLED when its certificate is the pinned one, the
 *       login (N0a) gives a session, one {@code nsmode} read (N15) is answered and the session is ended (N0b). No unit identity
 *       is recorded: it stays UNKNOWN.</li>
 *   <li>{@code netscaler_topology_read} (3.1): the fifteen requests in their order, parsed and stored (V439). Per request 30 s
 *       and 16 MiB, 15 minutes per run, at most 2 requests per second, one login, no retry.</li>
 * </ul>
 *
 * <p><b>Logout.</b> Whenever a session was issued, N0b is sent -- after success, a failed or aborted run, a cancellation or a
 * lost lease alike, and even when the step ledger cannot record it. The one exception: a changed certificate, after which
 * nothing is sent to that endpoint.</p>
 *
 * <p><b>Failure behaviour (3.4).</b> A connection, login or trust failure fails the run. A read that is refused, unreadable or
 * timed out fails its class only and the next one is read. {@code errorcode} 0 without the resource key is
 * {@code NO_OBJECTS_RETURNED}, never "none". HTTP 401 is a lost session: the rest is not sent and the run is PARTIAL. A
 * secret-shaped answer stops the run. A class that was not read completely keeps its earlier rows.</p>
 *
 * <p>A failed job raises the existing job failure notification; the job fails when the run stored nothing, and also on a trust
 * failure or unexpected content.</p>
 */
public final class NetscalerSourceJobExecutor {
    static final String ACTOR = "system:worker";
    static final String CERTIFICATE_CHANGED = CitrixAdcRestChannel.Failure.CERTIFICATE_CHANGED.name();

    /** Waits between two request starts (at most 2 requests per second). */
    @FunctionalInterface
    public interface Sleeper {
        void sleepMs(long millis) throws InterruptedException;
    }

    private final JobLeaseRepository leases;
    private final JobStepAttemptRepository attempts;
    private final DeviceRepository devices;
    private final CitrixAdcRestChannel channel;
    private final GateRegistryPort gates;
    private final TopologySourceRepository sources;
    private final NetscalerTopologyRows rows;
    private final LongSupplier nanoClock;
    private final Sleeper sleeper;
    private final Clock clock;

    /** {@code sealingKey}: the keyed-hash key for names, at least 16 bytes; the same on every run. */
    public NetscalerSourceJobExecutor(JobLeaseRepository leases, JobStepAttemptRepository attempts, DeviceRepository devices,
            CitrixAdcRestChannel channel, GateRegistryPort gates, TopologySourceRepository sources, byte[] sealingKey) {
        this(leases, attempts, devices, channel, gates, sources, sealingKey, System::nanoTime, Thread::sleep, Clock.systemUTC());
    }

    NetscalerSourceJobExecutor(JobLeaseRepository leases, JobStepAttemptRepository attempts, DeviceRepository devices,
            CitrixAdcRestChannel channel, GateRegistryPort gates, TopologySourceRepository sources, byte[] sealingKey,
            LongSupplier nanoClock, Sleeper sleeper, Clock clock) {
        this.leases = leases; this.attempts = attempts; this.devices = devices; this.channel = channel; this.gates = gates;
        this.sources = sources;
        this.rows = new NetscalerTopologyRows(new TopologyNameSealer(sealingKey));
        this.nanoClock = nanoClock; this.sleeper = sleeper; this.clock = clock;
    }

    /** A step the job could not record, a withdrawn gate or a lost lease: nothing further is sent, the logout apart. */
    private static final class Abort extends RuntimeException {
        final JobState state; final String code;
        Abort(JobState state, String code) { super(code, null, false, false); this.state = state; this.code = code; }
    }

    /** One answered (or failed) read: its outcome and, when the outcome is OK, the parsed answer (memory only). */
    private record Taken(Outcome outcome, Object value, Instant at) {
    }

    /** The one session of a run: its value (memory only), timing and request spacing. */
    private final class Session {
        final String jobId; final long epoch; final CitrixAdcRestChannel.Target target; final String credentialRef;
        /** Resolved before the session is opened: a session this run opens can always be closed. */
        final GateResolution.Known logoutGate;
        final long started = nanoClock.getAsLong();
        long lastStart = Long.MIN_VALUE;
        int step;
        char[] cookie;
        boolean certificateChanged;
        boolean loggedOut;
        String pendingAttempt;
        /** What became of N0a; {@code NOT_SENT} until the login request is sent. */
        Outcome loginOutcome = Outcome.NOT_SENT;
        /** Why nothing further is read; null while the run goes on. */
        String stopReason;
        /** True when the stop is one the job fails on, whatever was already stored. */
        boolean failsJob;

        Session(String jobId, long epoch, CitrixAdcRestChannel.Target target, String credentialRef,
                GateResolution.Known logoutGate) {
            this.jobId = jobId; this.epoch = epoch; this.target = target; this.credentialRef = credentialRef;
            this.logoutGate = logoutGate;
        }

        void stop(String reason, boolean fails) {
            if (stopReason == null) stopReason = reason;
            failsJob |= fails;
        }

        void certificateChanged() {
            certificateChanged = true;
            stopReason = CERTIFICATE_CHANGED;
            failsJob = true;
            wipe();
        }

        void wipe() {
            if (cookie != null) Arrays.fill(cookie, '\0');
            cookie = null;
        }
    }

    // ------------------------------------------------------------------ confirm

    public void confirm(String jobId, long epoch, String deviceId, String host, int port, String credentialRef) {
        Optional<String> refusal = refusal(deviceId, host, credentialRef, NetscalerRead.CONFIRM_ROWS, true);
        Optional<GateResolution.Known> logoutGate = NetscalerRead.gate(Row.N0B, gates);
        if (refusal.isPresent() || logoutGate.isEmpty()) {
            reject(jobId, epoch, "confirm_claim_time_device_check", refusal.orElse("NETSCALER_READ_GATE_NOT_KNOWN"));
            return;
        }
        if (!leases.transitionState(jobId, epoch, JobState.CLAIMED, JobState.EXECUTING, ACTOR, "confirm_claim_to_executing")) return;
        Session session = new Session(jobId, epoch, new CitrixAdcRestChannel.Target(host, port), credentialRef, logoutGate.get());
        try {
            if (!attempts.findByJobAndStep(jobId, 0).isEmpty()) throw new Abort(JobState.OUTCOME_UNKNOWN, "PRIOR_ATTEMPT_NOT_REPLAYED");
            boolean answered = false;
            try {
                if (login(session)) answered = readClass(session, Row.N15).outcome() == Outcome.OK;
            } finally {
                logout(session);
            }
            if (!answered || session.stopReason != null) {
                finish(jobId, epoch, JobState.FAILED, "confirm_failed",
                        session.stopReason == null ? "NETSCALER_NSMODE_NOT_ANSWERED" : session.stopReason);
                return;
            }
            // Contract 4.1: the unit identity is not measured; every identity column stays empty (shown UNKNOWN).
            DeviceConfirmFacts facts = new DeviceConfirmFacts(Optional.empty(), Optional.empty(), Optional.empty(),
                    Optional.empty(), Optional.empty(), Optional.empty(), DeviceConfirmFacts.IDENTITY_MISMATCH_NONE,
                    Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty(),
                    DeviceConfirmFacts.PEER_FOLLOW_NONE, Optional.empty());
            if (!devices.recordConfirmSuccess(deviceId, facts, ACTOR, "confirm_completed")) {
                finish(jobId, epoch, JobState.FAILED, "confirm_failed", "device_confirm_write_conflict");
                return;
            }
            finish(jobId, epoch, JobState.COMPLETED, "confirm_completed", "NETSCALER_CONFIRMED_IDENTITY_UNKNOWN");
        } catch (Abort abort) {
            finish(jobId, epoch, abort.state, "confirm_failed", abort.code);
        } catch (Exception failure) {
            EndpointRuntime.rethrow(failure);
            finish(jobId, epoch, JobState.OUTCOME_UNKNOWN, "confirm_failed", "NETSCALER_CONFIRM_OUTCOME_UNCERTAIN");
        } finally {
            session.wipe();
        }
    }

    // ------------------------------------------------------------------ read

    public void read(String jobId, long epoch, String deviceId, String host, int port, String credentialRef) {
        Optional<String> refusal = refusal(deviceId, host, credentialRef, NetscalerRead.ISSUE_ORDER, false);
        Optional<GateResolution.Known> logoutGate = NetscalerRead.gate(Row.N0B, gates);
        if (refusal.isPresent() || logoutGate.isEmpty()) {
            reject(jobId, epoch, "netscaler_read_claim_check", refusal.orElse("NETSCALER_READ_GATE_NOT_KNOWN"));
            return;
        }
        if (!leases.transitionState(jobId, epoch, JobState.CLAIMED, JobState.EXECUTING, ACTOR, "netscaler_read_start")) return;
        Session session = new Session(jobId, epoch, new CitrixAdcRestChannel.Target(host, port), credentialRef, logoutGate.get());
        Map<Row, Taken> taken = new EnumMap<>(Row.class);
        String runId = null;
        try {
            if (!attempts.findByJobAndStep(jobId, 0).isEmpty()) throw new Abort(JobState.OUTCOME_UNKNOWN, "PRIOR_ATTEMPT_NOT_REPLAYED");
            runId = sources.startRun(ACTOR, deviceId, SourceKind.CITRIX_ADC, now());
            try {
                if (login(session)) {
                    for (Row row : NetscalerRead.ISSUE_ORDER) {
                        if (!row.read()) continue;
                        if (millisSince(session.started) >= CitrixAdcCommandMeasurement.RUN_CEILING_MS) {
                            session.stop("RUN_CEILING_REACHED", false);
                        }
                        if (session.stopReason != null) break;
                        taken.put(row, readClass(session, row));
                    }
                }
            } finally {
                logout(session);
            }
            end(session, runId, results(session, taken));
        } catch (Abort abort) {
            store(runId, abort.code, results(session, taken));
            finish(jobId, epoch, abort.state, "netscaler_read_finished", abort.code);
        } catch (Exception failure) {
            EndpointRuntime.rethrow(failure);
            store(runId, "NETSCALER_READ_OUTCOME_UNCERTAIN", List.of());
            finish(jobId, epoch, JobState.OUTCOME_UNKNOWN, "netscaler_read_finished", "NETSCALER_READ_OUTCOME_UNCERTAIN");
        } finally {
            session.wipe();
        }
    }

    /** What the run ends with: the session rows and the rows of every read that was answered. */
    private List<RequestResult> results(Session session, Map<Row, Taken> taken) {
        List<RequestResult> results = new ArrayList<>();
        results.add(new RequestResult(Request.N0a, session.loginOutcome, null, now(), List.of()));
        taken.forEach((row, read) -> results.add(result(row, read, taken)));
        if (session.loggedOut) results.add(new RequestResult(Request.N0b, Outcome.OK, null, now(), List.of()));
        return results;
    }

    @SuppressWarnings("unchecked")
    private RequestResult result(Row row, Taken read, Map<Row, Taken> taken) {
        Request request = Request.valueOf(row.token());
        if (read.outcome() != Outcome.OK) {
            return new RequestResult(request, read.outcome(), null, read.at(), List.of());
        }
        try {
            Object value = read.value();
            List<TopologyRow> stored;
            int objects;
            switch (row) {
                case N15 -> {
                    stored = rows.modes((NitroNetworkParsers.Modes) value);
                    objects = 1;
                }
                case N5 -> {
                    var addresses = (List<NitroNetworkParsers.Nsip>) value;
                    stored = rows.ownAddresses(ownAddresses(addresses, taken.get(Row.N6)));
                    objects = addresses.size();
                }
                case N6 -> {
                    var bindings = (List<NitroNetworkParsers.VlanBinding>) value;
                    Taken own = taken.get(Row.N5);
                    // Without the address list a binding cannot be told from a management address: nothing is replaced.
                    if (own == null || own.outcome() != Outcome.OK) {
                        return new RequestResult(request, Outcome.INCONSISTENT, null, read.at(), List.of());
                    }
                    stored = rows.vlanBindings(bindings,
                            ownAddresses((List<NitroNetworkParsers.Nsip>) own.value(), read));
                    objects = bindings.size();
                }
                case N7 -> {
                    var routes = (List<NitroNetworkParsers.Route>) value;
                    stored = rows.routes(routes);
                    objects = routes.size();
                }
                case N9, N13A -> {
                    var servers = (Named<NitroVirtualServerParsers.VirtualServer>) value;
                    Taken content = taken.get(Row.N13B);
                    stored = rows.virtualServers(servers, content != null && content.outcome() == Outcome.OK
                            ? parsed((List<NitroVirtualServerParsers.ContentBinding>) content.value()) : notRead());
                    objects = servers.rows().size();
                }
                case N11A, N11B -> {
                    var bindings = (List<NitroVirtualServerParsers.Binding>) value;
                    boolean group = row == Row.N11A;
                    stored = rows.bindings(bindings, group ? "SERVICE_GROUP" : "SERVICE",
                            group ? TopologyNameSealer.Namespace.SERVICE_GROUP : TopologyNameSealer.Namespace.SERVICE);
                    objects = bindings.size();
                }
                case N12A -> {
                    var groups = (Named<NitroBackendParsers.ServiceGroup>) value;
                    stored = rows.serviceGroups(groups);
                    objects = groups.rows().size();
                }
                case N12B -> {
                    var members = (List<NitroBackendParsers.Member>) value;
                    stored = rows.members(members);
                    objects = members.size();
                }
                case N12C -> {
                    var services = (Named<NitroBackendParsers.Service>) value;
                    stored = rows.services(services);
                    objects = services.rows().size();
                }
                case N12D -> {
                    var servers = (Named<NitroBackendParsers.Server>) value;
                    stored = rows.servers(servers);
                    objects = servers.rows().size();
                }
                case N13B -> {
                    var bindings = (List<NitroVirtualServerParsers.ContentBinding>) value;
                    stored = rows.contentBindings(bindings);
                    objects = bindings.size();
                }
                default -> throw new IllegalStateException("not a read: " + row);
            }
            return new RequestResult(request, Outcome.OK, objects, read.at(), stored);
        } catch (NetscalerTopologyRows.Unreadable unreadable) {
            return new RequestResult(request, Outcome.UNREADABLE, null, read.at(), List.of());
        }
    }

    @SuppressWarnings("unchecked")
    private static NitroNetworkParsers.OwnAddresses ownAddresses(List<NitroNetworkParsers.Nsip> addresses, Taken bindings) {
        return NitroNetworkParsers.ownAddresses(parsed(addresses), bindings != null && bindings.outcome() == Outcome.OK
                ? parsed((List<NitroNetworkParsers.VlanBinding>) bindings.value()) : notRead()).value();
    }

    private static <T> NitroRead<T> parsed(T value) {
        return new NitroRead<>(NitroRead.State.READ, value);
    }

    private static <T> NitroRead<T> notRead() {
        return new NitroRead<>(NitroRead.State.NO_OBJECTS_RETURNED, null);
    }

    /** Stores what was read and ends the job. */
    private void end(Session session, String runId, List<RequestResult> results) {
        String failureCode = session.stopReason;
        if (failureCode == null && results.stream().anyMatch(r -> r.request().data() && r.outcome() != Outcome.OK
                && r.outcome() != Outcome.NO_OBJECTS_RETURNED)) {
            failureCode = "CLASS_NOT_READ";
        }
        RunState state = store(runId, failureCode, results);
        if (state == null) {
            finish(session.jobId, session.epoch, JobState.FAILED, "netscaler_read_finished", "NETSCALER_READ_NOT_STORED");
        } else if (state == RunState.FAILED || session.failsJob) {
            finish(session.jobId, session.epoch, JobState.FAILED, "netscaler_read_finished",
                    failureCode == null ? "NETSCALER_READ_FAILED" : failureCode);
        } else {
            finish(session.jobId, session.epoch, JobState.COMPLETED, "netscaler_read_finished",
                    state == RunState.COMPLETE ? "NETSCALER_READ_COMPLETE" : "NETSCALER_READ_PARTIAL");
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
                sources.finishRun(ACTOR, runId, now(), "NETSCALER_READ_NOT_STORED", List.of());
            } catch (RuntimeException stillRunning) {
                // the job ends failed either way
            }
            return null;
        }
    }

    // ------------------------------------------------------------------ session and requests

    /** N0a: true when a session started; otherwise the stop reason is set and the job fails. */
    private boolean login(Session session) {
        long sent = beforeRequest(session, Row.N0A);
        CitrixAdcRestChannel.Exchange exchange = send(() -> channel.login(session.target, Row.N0A.pathAndQuery(),
                session.credentialRef, timeout(), CitrixAdcCommandMeasurement.RESPONSE_CAP_BYTES));
        String reason = null;
        try {
            if (exchange instanceof CitrixAdcRestChannel.Exchange.Answered answered) {
                // Held before anything is judged or recorded: whatever fails next, an issued session is logged out.
                session.cookie = answered.sessionCookie();
                String outcome = String.valueOf(
                        CitrixAdcMeasurementProjection.project(Row.N0A, exchange, millisSince(sent)).get("outcome"));
                if (!CitrixAdcMeasurementProjection.Outcome.OK.name().equals(outcome)) reason = outcome;
            } else {
                CitrixAdcRestChannel.Failure failure = ((CitrixAdcRestChannel.Exchange.Failed) exchange).failure();
                reason = failure.name();
                if (failure == CitrixAdcRestChannel.Failure.CERTIFICATE_CHANGED) session.certificateChanged();
            }
        } finally {
            wipe(exchange);
        }
        session.loginOutcome = reason == null ? Outcome.OK
                : CERTIFICATE_CHANGED.equals(reason) ? Outcome.NOT_SENT
                : CitrixAdcRestChannel.Failure.TIMEOUT.name().equals(reason) ? Outcome.TIMEOUT : Outcome.HTTP_ERROR;
        afterRequest(session, sent, reason == null ? "OK" : reason);
        if (reason != null) {
            session.stop(reason, true);
            return false;
        }
        return true;
    }

    /** One read: sent once, judged, parsed. */
    private Taken readClass(Session session, Row row) {
        long sent = beforeRequest(session, row);
        char[] cookie = session.cookie;
        CitrixAdcRestChannel.Exchange exchange = send(() -> channel.get(session.target, row.pathAndQuery(), cookie, timeout(),
                CitrixAdcCommandMeasurement.RESPONSE_CAP_BYTES));
        Outcome outcome;
        String code = null;
        Object value = null;
        try {
            if (exchange instanceof CitrixAdcRestChannel.Exchange.Failed failed) {
                code = failed.failure().name();
                outcome = switch (failed.failure()) {
                    case CERTIFICATE_CHANGED -> {
                        session.certificateChanged();
                        yield Outcome.NOT_SENT;
                    }
                    case TLS_REFUSED -> {
                        session.stop(code, true);
                        yield Outcome.HTTP_ERROR;
                    }
                    case TIMEOUT -> Outcome.TIMEOUT;
                    case CHANNEL_FAILED -> Outcome.UNREADABLE;
                };
            } else {
                CitrixAdcRestChannel.Exchange.Answered answered = (CitrixAdcRestChannel.Exchange.Answered) exchange;
                if (answered.overCap()) {
                    outcome = Outcome.TRUNCATED;
                    code = "OVER_CAP";
                } else if (answered.status() == 401) {
                    session.stop("SESSION_LOST", false);
                    outcome = Outcome.HTTP_ERROR;
                    code = "SESSION_LOST";
                } else if (answered.status() < 200 || answered.status() >= 300) {
                    outcome = Outcome.HTTP_ERROR;
                } else {
                    NitroRead<?> read = parse(row, answered.body());
                    value = read.value();
                    outcome = switch (read.state()) {
                        case READ -> Outcome.OK;
                        case NO_OBJECTS_RETURNED -> Outcome.NO_OBJECTS_RETURNED;
                        case ERROR_CODE -> Outcome.DEVICE_ERROR;
                        case NOT_JSON, MALFORMED -> Outcome.UNREADABLE;
                        case OVER_LIMIT -> Outcome.TRUNCATED;
                        case SECRET_SHAPED -> {
                            session.stop("UNEXPECTED_CONTENT", true);
                            yield Outcome.UNEXPECTED_CONTENT;
                        }
                    };
                }
            }
        } finally {
            wipe(exchange);
        }
        // An answer without the resource key is an answered request, not a failed step.
        boolean answeredRequest = outcome == Outcome.OK || outcome == Outcome.NO_OBJECTS_RETURNED;
        afterRequest(session, sent, answeredRequest ? "OK" : code != null ? code : outcome.name());
        return new Taken(outcome, value, now());
    }

    private static NitroRead<?> parse(Row row, byte[] body) {
        return switch (row) {
            case N15 -> NitroNetworkParsers.modes(body);
            case N5 -> NitroNetworkParsers.addresses(body);
            case N6 -> NitroNetworkParsers.vlanBindings(body);
            case N7 -> NitroNetworkParsers.routes(body);
            case N9 -> NitroVirtualServerParsers.loadBalancing(body);
            case N11A -> NitroVirtualServerParsers.serviceGroupBindings(body);
            case N11B -> NitroVirtualServerParsers.serviceBindings(body);
            case N12A -> NitroBackendParsers.serviceGroups(body);
            case N12B -> NitroBackendParsers.members(body);
            case N12C -> NitroBackendParsers.services(body);
            case N12D -> NitroBackendParsers.servers(body);
            case N13A -> NitroVirtualServerParsers.contentSwitching(body);
            case N13B -> NitroVirtualServerParsers.contentSwitchingBindings(body);
            case N0A, N0B -> throw new IllegalStateException("not a read: " + row);
        };
    }

    /**
     * N0b while a session is held. Sent outside the job's cancellation and with the thread's interrupt held back, so a
     * cancelled or interrupted run still closes its session; the ledger is written when it can be, and its failure does not
     * stop the request. Its outcome is recorded and otherwise ignored, a changed certificate apart.
     */
    private void logout(Session session) {
        if (session.cookie == null || session.certificateChanged) {
            session.wipe();
            return;
        }
        boolean interrupted = Thread.interrupted();
        try (JobCancellationScope notCancellable = new JobCancellationScope(() -> false)) {
            String attempt = null;
            try {
                attempt = attempts.insertPreContact(session.jobId, session.epoch, session.step++, session.logoutGate.gateId(),
                        "read", 1);
                if (attempt != null && !attempts.markBoundaryCrossed(attempt, session.epoch)) attempt = null;
            } catch (RuntimeException notLedgered) {
                attempt = null;
            }
            long waitMs = session.lastStart == Long.MIN_VALUE ? 0
                    : CitrixAdcCommandMeasurement.MIN_REQUEST_SPACING_MS - millisSince(session.lastStart);
            if (waitMs > 0) {
                try {
                    sleeper.sleepMs(waitMs);
                } catch (InterruptedException again) {
                    interrupted = true;
                }
            }
            char[] cookie = session.cookie;
            CitrixAdcRestChannel.Exchange exchange;
            try {
                exchange = channel.logout(session.target, Row.N0B.pathAndQuery(), cookie,
                        Duration.ofSeconds(session.logoutGate.timeoutS()), CitrixAdcCommandMeasurement.RESPONSE_CAP_BYTES);
            } catch (RuntimeException channelFailure) {
                exchange = new CitrixAdcRestChannel.Exchange.Failed(CitrixAdcRestChannel.Failure.CHANNEL_FAILED);
            }
            String code = "OK";
            if (exchange instanceof CitrixAdcRestChannel.Exchange.Failed failed) {
                code = failed.failure().name();
                if (failed.failure() == CitrixAdcRestChannel.Failure.CERTIFICATE_CHANGED) session.certificateChanged();
            } else {
                int status = ((CitrixAdcRestChannel.Exchange.Answered) exchange).status();
                if (status < 200 || status >= 300) code = "HTTP_ERROR";
            }
            wipe(exchange);
            session.loggedOut = "OK".equals(code);
            try {
                if (attempt != null) {
                    attempts.writeOutcome(attempt, session.epoch, session.loggedOut ? "MATCHED" : "EXPECTATION_UNMET",
                            session.loggedOut ? null : code, session.loggedOut, null, null, null);
                }
            } catch (RuntimeException notRecorded) {
                // the session is closed either way
            }
        } finally {
            session.wipe();
            if (interrupted) Thread.currentThread().interrupt();
        }
    }

    private static CitrixAdcRestChannel.Exchange send(Supplier<CitrixAdcRestChannel.Exchange> call) {
        try {
            CitrixAdcRestChannel.Exchange exchange = call.get();
            return exchange == null ? new CitrixAdcRestChannel.Exchange.Failed(CitrixAdcRestChannel.Failure.CHANNEL_FAILED)
                    : exchange;
        } catch (RuntimeException channelFailure) {
            return new CitrixAdcRestChannel.Exchange.Failed(CitrixAdcRestChannel.Failure.CHANNEL_FAILED);
        }
    }

    /** Spacing, the gate again, the ledger before contact. Returns the request's start on the job's clock. */
    private long beforeRequest(Session session, Row row) {
        if (session.lastStart != Long.MIN_VALUE) {
            long waitMs = CitrixAdcCommandMeasurement.MIN_REQUEST_SPACING_MS - millisSince(session.lastStart);
            if (waitMs > 0) pause(waitMs);
        }
        GateResolution.Known gate = NetscalerRead.gate(row, gates).orElseThrow(() -> new Abort(JobState.FAILED, "GATE_NOT_KNOWN"));
        if (!row.login() && session.cookie == null) throw new Abort(JobState.FAILED, "SESSION_NOT_STARTED");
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
        if (!state || device.get().disabled() || !NetscalerRead.VENDOR.equals(device.get().vendorHint())
                || !NetscalerRead.DEVICE_ROLE.equals(device.get().role()) || endpoint.isEmpty() || host == null
                || credentialRef == null || (!confirm && sources == null)) {
            return Optional.of("DEVICE_NOT_ELIGIBLE_AT_CLAIM_TIME");
        }
        for (Row row : requests) {
            if (NetscalerRead.gate(row, gates).isEmpty()) return Optional.of("NETSCALER_READ_GATE_NOT_KNOWN");
        }
        // A channel that cannot prove the endpoint sends nothing (the certificate pin).
        if (channel == null || !channel.available()) return Optional.of("NETSCALER_TLS_TRUST_NOT_AVAILABLE");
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
        return Duration.ofSeconds(CitrixAdcCommandMeasurement.REQUEST_TIMEOUT_S);
    }

    private static void wipe(CitrixAdcRestChannel.Exchange exchange) {
        if (exchange instanceof CitrixAdcRestChannel.Exchange.Answered answered) Arrays.fill(answered.body(), (byte) 0);
    }

    private void reject(String jobId, long epoch, String actionId, String code) {
        leases.transitionState(jobId, epoch, JobState.CLAIMED, JobState.REJECTED, ACTOR, actionId, code);
    }

    private void finish(String jobId, long epoch, JobState state, String actionId, String reason) {
        leases.transitionState(jobId, epoch, JobState.EXECUTING, state, ACTOR, actionId, reason);
    }
}
