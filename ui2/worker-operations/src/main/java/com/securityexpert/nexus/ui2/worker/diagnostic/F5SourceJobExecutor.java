package com.securityexpert.nexus.ui2.worker.diagnostic;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.function.Function;
import java.util.function.Supplier;
import java.util.function.ToIntFunction;
import java.util.function.UnaryOperator;

import com.securityexpert.nexus.ui2.capability.GateRegistryPort;
import com.securityexpert.nexus.ui2.capability.GateResolution;
import com.securityexpert.nexus.ui2.jobs.JobState;
import com.securityexpert.nexus.ui2.jobs.diagnostic.F5BigIpRead;
import com.securityexpert.nexus.ui2.jobs.diagnostic.F5LoginQuestion;
import com.securityexpert.nexus.ui2.jobs.diagnostic.F5BigIpSshMeasurement;
import com.securityexpert.nexus.ui2.jobs.diagnostic.F5BigIpSshMeasurement.Row;
import com.securityexpert.nexus.ui2.jobs.lease.JobLeaseRepository;
import com.securityexpert.nexus.ui2.jobs.stepattempt.JobStepAttemptRepository;
import com.securityexpert.nexus.ui2.jobs.transport.ConnectResult;
import com.securityexpert.nexus.ui2.jobs.transport.ConnectSpec;
import com.securityexpert.nexus.ui2.jobs.transport.ConnectionTarget;
import com.securityexpert.nexus.ui2.jobs.transport.DeviceTransport;
import com.securityexpert.nexus.ui2.jobs.transport.TransportSession;
import com.securityexpert.nexus.ui2.persistence.artefact.CredentialFailureAlertRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceConfirmFacts;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRecord;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.topology.F5LoginHistory;
import com.securityexpert.nexus.ui2.persistence.topology.F5LoginRuns;
import com.securityexpert.nexus.ui2.persistence.topology.TopologyNameSealer;
import com.securityexpert.nexus.ui2.persistence.topology.TopologyRow;
import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository;
import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.Outcome;
import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.Request;
import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.RequestResult;
import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.RunState;
import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.SourceKind;
import com.securityexpert.nexus.ui2.platform.DeviceEnrollmentState;
import com.securityexpert.nexus.ui2.worker.inventory.f5.F5NetworkParsers;
import com.securityexpert.nexus.ui2.worker.inventory.f5.F5ObjectCounts;
import com.securityexpert.nexus.ui2.worker.inventory.f5.F5Read;
import com.securityexpert.nexus.ui2.worker.inventory.f5.F5Scope;
import com.securityexpert.nexus.ui2.worker.inventory.f5.F5SystemParsers;
import com.securityexpert.nexus.ui2.worker.inventory.f5.F5VirtualServerParsers;
import com.securityexpert.nexus.ui2.worker.transcript.JobTranscriptScope;
import com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime;
import com.securityexpert.nexus.ui2.worker.transport.ssh.PersistedManagementEndpointTrustResolver;
import com.securityexpert.nexus.ui2.worker.transport.ssh.SshExecTransport;

/**
 * The two F5 BIG-IP jobs of docs/design/F5_REGULAR_READ_CONTRACT_2026_12_25.md (lanes R5 and R6), both started by hand:
 *
 * <ul>
 *   <li>{@code device_confirm_f5_bigip} (3): a DRAFT unit becomes ENROLLED when its host key is the recorded one (or is
 *       recorded now, on first contact), the one login succeeds, S1 ({@code show sys version}) is answered and the session is
 *       closed. No unit identity is recorded: it stays UNKNOWN. Only the major.minor version is kept.</li>
 *   <li>{@code f5_bigip_topology_read} (4): S1 to S10 in their order on one session, each sent once, parsed and stored
 *       (V451). S8 to S10 with objects keep their count only ({@code PARSER_NOT_VALIDATED}). 16 MiB per answer, 15 minutes
 *       per run. After a timeout or an over-limit answer the next row gets a new shell on the same session.</li>
 *   <li>One SSH session and one login attempt per job: the login is ledgered as step 0 before it is made and is never made
 *       again, also when the job is claimed again. The transport given here sends the credential once and refuses a changed
 *       host key in either stored trust mode, before the credential is sent.</li>
 *   <li>A refused login opens the credential failure alert of the reference; a login that succeeds closes it, the hold
 *       included. The hold (contract 4.3) is set when the first login of a run (bulk action or schedule) is refused, or when a
 *       second unit is refused; a unit whose own last login was refused sets none. While it is set a job of a run is not
 *       run ({@code F5_CREDENTIAL_HOLD}), nor is one of a unit whose own last login was refused; a job a person started by
 *       itself is never refused for either. A read whose reference has another F5 login running is deferred, not ended.</li>
 *   <li>A login that ended on a question before the password was sent is not a refused login: the job's reason is
 *       {@code LOGIN_QUESTION_NOT_ANSWERED_<word>} ({@link F5LoginQuestion}) and no alert is opened.</li>
 *   <li>A login that cannot run tmsh is {@code TMSH_NOT_AVAILABLE}; no shell mode is switched.</li>
 *   <li>An answer is held in memory only and dropped; the job transcript gets the command and counts.</li>
 *   <li>The logout is the end of the session, after success and failure alike: no logout command exists.</li>
 * </ul>
 */
public final class F5SourceJobExecutor {
    static final String ACTOR = "system:worker";
    static final String CONFIRMED = "F5_CONFIRMED_IDENTITY_UNKNOWN";
    static final String AUTH_FAILED = "AUTH_FAILED";
    static final String VERSION_NOT_ANSWERED = "F5_VERSION_NOT_ANSWERED";
    static final String CREDENTIAL_HOLD = "F5_" + "CREDENTIAL_HOLD";
    static final String LOGIN_REFUSED_LAST_TIME = "F5_LOGIN_REFUSED_LAST_TIME";
    static final String POOLS_NOT_EVALUATED = "F5_READ_POOLS_NOT_EVALUATED";
    static final String SESSION_LOST = "SESSION_LOST";
    static final String READ_NOT_STORED = "F5_READ_NOT_STORED";

    private static final System.Logger LOG = System.getLogger(F5SourceJobExecutor.class.getName());

    private final JobLeaseRepository leases;
    private final JobStepAttemptRepository attempts;
    private final DeviceRepository devices;
    private final DeviceTransport ssh;
    private final GateRegistryPort gates;
    private final TopologySourceRepository sources;
    private final F5TopologyRows rows;
    private final CredentialFailureAlertRepository alerts;
    private final F5LoginRuns logins;
    private final F5LoginHistory history;
    private final F5TmshShell.Waits waits;
    private final Clock clock;
    private final UnaryOperator<Duration> answerWait;

    /**
     * {@code ssh} must send the credential once per connect, may answer the password question and must refuse a changed
     * host key ({@code SshExecTransport.refusingChangedHostKey().withPasswordQuestionAnswer()}). {@code sealingKey}: the
     * keyed-hash key for names, at least 16 bytes; the same on every run.
     */
    public F5SourceJobExecutor(JobLeaseRepository leases, JobStepAttemptRepository attempts, DeviceRepository devices,
            DeviceTransport ssh, GateRegistryPort gates, TopologySourceRepository sources, byte[] sealingKey,
            CredentialFailureAlertRepository alerts, F5LoginRuns logins, F5LoginHistory history) {
        this(leases, attempts, devices, ssh, gates, sources, sealingKey, alerts, logins, history, F5TmshShell.Waits.DEVICE,
                Clock.systemUTC(), UnaryOperator.identity());
    }

    F5SourceJobExecutor(JobLeaseRepository leases, JobStepAttemptRepository attempts, DeviceRepository devices,
            DeviceTransport ssh, GateRegistryPort gates, TopologySourceRepository sources, byte[] sealingKey,
            CredentialFailureAlertRepository alerts, F5LoginRuns logins, F5LoginHistory history, F5TmshShell.Waits waits,
            Clock clock, UnaryOperator<Duration> answerWait) {
        this.leases = leases; this.attempts = attempts; this.devices = devices; this.ssh = ssh; this.gates = gates;
        this.sources = sources;
        this.rows = new F5TopologyRows(new TopologyNameSealer(sealingKey));
        this.alerts = alerts; this.logins = logins; this.history = history; this.waits = waits; this.clock = clock;
        this.answerWait = answerWait;
    }

    /** A step the job could not record, a failed login or an unusable session: the job stops; nothing further is sent. */
    private static final class Abort extends RuntimeException {
        private static final long serialVersionUID = 1L;
        final JobState state; final String code;
        Abort(JobState state, String code) { super(code, null, false, false); this.state = state; this.code = code; }
    }

    // ------------------------------------------------------------------ confirm

    public void confirm(String jobId, long epoch, String deviceId, String host, int port, String credentialRef) {
        Optional<DeviceRecord> device = eligible(deviceId, host, credentialRef);
        if (device.isEmpty() || device.get().enrollmentState() != DeviceEnrollmentState.DRAFT) {
            reject(jobId, epoch, "confirm_claim_time_device_check", "DEVICE_NOT_ELIGIBLE_AT_CLAIM_TIME");
            return;
        }
        Row row = F5BigIpRead.CONFIRM_ROWS.get(0);
        Optional<GateResolution.Known> gate = F5BigIpRead.gate(row, gates);
        if (gate.isEmpty()) {
            reject(jobId, epoch, "confirm_claim_time_device_check", "F5_READ_GATE_NOT_KNOWN");
            return;
        }
        if (notRun(jobId, epoch, deviceId, "confirm_claim_time_device_check", credentialRef)) return;
        if (!leases.transitionState(jobId, epoch, JobState.CLAIMED, JobState.EXECUTING, ACTOR, "confirm_claim_to_executing")) return;
        try {
            if (!attempts.findByJobAndStep(jobId, 0).isEmpty()) throw new Abort(JobState.OUTCOME_UNKNOWN, "PRIOR_ATTEMPT_NOT_REPLAYED");
            String version = readVersion(jobId, epoch, deviceId, row, gate.get(), host, port, credentialRef);
            // Contract 3: the unit identity is not measured; every identity column stays empty (shown UNKNOWN).
            DeviceConfirmFacts facts = new DeviceConfirmFacts(Optional.empty(), Optional.empty(), Optional.of(version),
                    Optional.empty(), Optional.empty(), Optional.empty(), DeviceConfirmFacts.IDENTITY_MISMATCH_NONE,
                    Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty(),
                    DeviceConfirmFacts.PEER_FOLLOW_NONE, Optional.empty());
            if (!devices.recordConfirmSuccess(deviceId, facts, ACTOR, "confirm_completed")) {
                finish(jobId, epoch, JobState.FAILED, "confirm_failed", "device_confirm_write_conflict");
                return;
            }
            finish(jobId, epoch, JobState.COMPLETED, "confirm_completed", CONFIRMED);
        } catch (Abort abort) {
            finish(jobId, epoch, abort.state, "confirm_failed", abort.code);
        } catch (Exception failure) {
            EndpointRuntime.rethrow(failure);
            finish(jobId, epoch, JobState.OUTCOME_UNKNOWN, "confirm_failed", "F5_CONFIRM_OUTCOME_UNCERTAIN");
        }
    }

    /** The one session: login, one shell, S1 once, close. Returns the major.minor version or aborts. */
    private String readVersion(String jobId, long epoch, String deviceId, Row row, GateResolution.Known gate, String host,
            int port, String credentialRef) {
        TransportSession session = null;
        F5TmshShell shell = null;
        try {
            session = login(jobId, epoch, deviceId, gate, host, port, credentialRef);
            try {
                shell = F5TmshShell.open(ssh, session, waits);
            } catch (F5TmshShell.Unavailable unavailable) {
                throw new Abort(JobState.FAILED, unavailable.getMessage());
            }
            // The gate is resolved again right before the send.
            GateResolution.Known sent = F5BigIpRead.gate(row, gates)
                    .orElseThrow(() -> new Abort(JobState.FAILED, "F5_READ_GATE_NOT_KNOWN"));
            String attempt = preContact(jobId, epoch, 1, sent);
            F5TmshShell.Answer answer = send(shell, row, sent);
            String failure = null;
            Optional<String> version = Optional.empty();
            if (F5TmshShell.foreignShell(answer.text())) {
                failure = F5BigIpSshMeasurementJobExecutor.TMSH_NOT_AVAILABLE;
            } else if (answer.kind() == F5TmshShell.Kind.SESSION_LOST || answer.kind() == F5TmshShell.Kind.NOT_SENT) {
                failure = SESSION_LOST;
            } else {
                var read = F5SystemParsers.version(answer.text());
                if (answer.kind() == F5TmshShell.Kind.COMPLETED && read.read()) version = Optional.of(read.value());
                else failure = VERSION_NOT_ANSWERED;
            }
            outcome(attempt, epoch, failure == null, failure, answer.bytes(), answer.lines());
            if (failure != null) throw new Abort(JobState.FAILED, failure);
            return version.orElseThrow();
        } finally {
            if (shell != null) shell.close();
            if (session != null) ssh.disconnect(session);
        }
    }

    // ------------------------------------------------------------------ read

    /** What one run has read so far (memory only). */
    private static final class Reading {
        final Map<Row, RequestResult> results = new EnumMap<>(Row.class);
        F5Read<Integer> partitions = new F5Read<>(F5Read.State.NO_OBJECTS_RETURNED, null);
        F5Read<List<F5SystemParsers.RouteDomain>> routeDomains = new F5Read<>(F5Read.State.NO_OBJECTS_RETURNED, null);
        /** Why nothing further is sent; null while the run goes on. */
        String stopReason;
        /** True when the job fails on the stop, whatever was already stored. */
        boolean failsJob;

        void stop(String reason, boolean fails) {
            if (stopReason == null) stopReason = reason;
            failsJob |= fails;
        }

        /** S2 and S3 come before every row that needs them. */
        F5Scope scope() {
            return F5Scope.of(partitions, routeDomains);
        }
    }

    public void read(String jobId, long epoch, String deviceId, String host, int port, String credentialRef) {
        Optional<String> refusal = readRefusal(jobId, deviceId, host, credentialRef);
        if (refusal.isPresent()) {
            reject(jobId, epoch, "f5_read_claim_check", refusal.get());
            return;
        }
        if (notRun(jobId, epoch, deviceId, "f5_read_claim_check", credentialRef)) return;
        // One login per account at a time: the job waits its turn (the claim loop puts it back).
        if (logins.active(credentialRef, jobId, F5BigIpRead.LOGIN_JOB_TYPES,
                List.of(JobState.CLAIMED.name(), JobState.EXECUTING.name()))) {
            throw new EndpointRuntime.AdmissionWait();
        }
        if (!leases.transitionState(jobId, epoch, JobState.CLAIMED, JobState.EXECUTING, ACTOR, "f5_read_start")) return;
        Reading reading = new Reading();
        String runId = null;
        try {
            if (!attempts.findByJobAndStep(jobId, 0).isEmpty()) throw new Abort(JobState.OUTCOME_UNKNOWN, "PRIOR_ATTEMPT_NOT_REPLAYED");
            runId = sources.startRun(ACTOR, deviceId, SourceKind.F5_BIGIP, clock.instant());
            readRows(jobId, epoch, deviceId, host, port, credentialRef, reading);
            end(jobId, epoch, runId, reading);
        } catch (Abort abort) {
            // A failed login or an unusable session is the job's failure; a step that could not be recorded is uncertain.
            store(runId, abort.code, results(reading));
            finish(jobId, epoch, abort.state, "f5_read_finished", abort.code);
        } catch (Exception failure) {
            EndpointRuntime.rethrow(failure);
            store(runId, "F5_READ_OUTCOME_UNCERTAIN", results(reading));
            finish(jobId, epoch, JobState.OUTCOME_UNKNOWN, "f5_read_finished", "F5_READ_OUTCOME_UNCERTAIN");
        }
    }

    /** Every check made before any contact; the reason the job is refused with, else empty. */
    private Optional<String> readRefusal(String jobId, String deviceId, String host, String credentialRef) {
        Optional<DeviceRecord> device = eligible(deviceId, host, credentialRef);
        if (device.isEmpty() || !device.get().enrollmentState().permitsReadCollection()) {
            return Optional.of("DEVICE_NOT_ELIGIBLE_AT_CLAIM_TIME");
        }
        for (Row row : F5BigIpSshMeasurement.ISSUE_ORDER) {
            if (F5BigIpRead.gate(row, gates).isEmpty()) return Optional.of("F5_READ_GATE_NOT_KNOWN");
        }
        return Optional.empty();
    }

    /**
     * A job of a run (bulk action or schedule) is not run while its account is held, or when this unit's own last login was
     * refused; the job a person started by itself is never stopped here (contract 4.3). True when the job was ended.
     */
    private boolean notRun(String jobId, long epoch, String deviceId, String action, String credentialRef) {
        if (history.run(jobId, credentialRef).isEmpty()) return false;
        String code = alerts.isHeld(credentialRef) ? CREDENTIAL_HOLD
                : history.unit(deviceId).lastLoginRefused() ? LOGIN_REFUSED_LAST_TIME : null;
        if (code == null) return false;
        leases.transitionState(jobId, epoch, JobState.CLAIMED, JobState.CANCELLED, ACTOR, action, code);
        return true;
    }

    /** The one session: login, S1 to S10 in order, close. */
    private void readRows(String jobId, long epoch, String deviceId, String host, int port, String credentialRef,
            Reading reading) {
        GateResolution.Known loginGate = F5BigIpRead.gate(Row.S1, gates)
                .orElseThrow(() -> new Abort(JobState.FAILED, "F5_READ_GATE_NOT_KNOWN"));
        Instant deadline = clock.instant().plusMillis(F5BigIpSshMeasurement.RUN_CEILING_MS);
        TransportSession session = login(jobId, epoch, deviceId, loginGate, host, port, credentialRef);
        F5TmshShell shell = null;
        try {
            for (Row row : F5BigIpSshMeasurement.ISSUE_ORDER) {
                if (reading.stopReason != null) break;
                if (!clock.instant().isBefore(deadline)) {
                    reading.stop("RUN_CEILING_REACHED", false);
                    break;
                }
                if (shell == null) {
                    try {
                        shell = F5TmshShell.open(ssh, session, waits);
                    } catch (F5TmshShell.Unavailable unavailable) {
                        reading.stop(unavailable.getMessage(), unavailable.notTmsh);
                        break;
                    } catch (RuntimeException lost) {
                        EndpointRuntime.rethrow(lost);
                        reading.stop(SESSION_LOST, false);
                        break;
                    }
                }
                GateResolution.Known gate = F5BigIpRead.gate(row, gates)
                        .orElseThrow(() -> new Abort(JobState.FAILED, "F5_READ_GATE_NOT_KNOWN"));
                // Step 0 is the login; the rows are steps 1 to 10.
                String attempt = preContact(jobId, epoch, row.ordinal() + 1, gate);
                F5TmshShell.Answer answer = send(shell, row, gate);
                String word = take(row, answer, reading);
                boolean answered = Outcome.OK.name().equals(word) || Outcome.PARSER_NOT_VALIDATED.name().equals(word)
                        || Outcome.NO_OBJECTS_RETURNED.name().equals(word);
                outcome(attempt, epoch, answered, answered ? "OK" : word, answer.bytes(), answer.lines());
                if (answer.kind() == F5TmshShell.Kind.TIMED_OUT || answer.kind() == F5TmshShell.Kind.OVER_LIMIT) {
                    // The shell is in an unknown state: the next row gets a new one on the same session.
                    shell.close();
                    shell = null;
                }
            }
        } finally {
            if (shell != null) shell.close();
            ssh.disconnect(session);
        }
    }

    /**
     * Judges one answer, keeps its result and returns the word the step ledger gets. Only a complete answer is parsed; the
     * answer text does not outlive this call.
     */
    private String take(Row row, F5TmshShell.Answer answer, Reading reading) {
        Request request = Request.valueOf(row.name());
        Instant at = clock.instant();
        if (row == Row.S1 && F5TmshShell.foreignShell(answer.text())) {
            reading.stop(F5BigIpSshMeasurementJobExecutor.TMSH_NOT_AVAILABLE, true);
            return failed(reading, row, request, Outcome.DEVICE_ERROR, at, F5BigIpSshMeasurementJobExecutor.TMSH_NOT_AVAILABLE);
        }
        switch (answer.kind()) {
            case TIMED_OUT:
                return failed(reading, row, request, Outcome.TIMEOUT, at, "TIMEOUT");
            case OVER_LIMIT:
                return failed(reading, row, request, Outcome.TRUNCATED, at, "OVER_LIMIT");
            case SESSION_LOST:
                reading.stop(SESSION_LOST, false);
                return failed(reading, row, request, Outcome.UNREADABLE, at, SESSION_LOST);
            case NOT_SENT:
                reading.stop(SESSION_LOST, false);
                return failed(reading, row, request, Outcome.NOT_SENT, at, SESSION_LOST);
            case COMPLETED:
                break;
        }
        String text = answer.text();
        return switch (row) {
            case S1 -> keep(reading, row, request, at, F5SystemParsers.version(text), rows::version, version -> 1);
            case S2 -> {
                reading.partitions = F5SystemParsers.partitions(text);
                yield keep(reading, row, request, at, reading.partitions, count -> List.of(), count -> count);
            }
            case S3 -> {
                reading.routeDomains = F5SystemParsers.routeDomains(text);
                yield keep(reading, row, request, at, reading.routeDomains, rows::routeDomains, List::size);
            }
            case S4 -> keep(reading, row, request, at, F5NetworkParsers.selfAddresses(text, reading.scope()),
                    rows::selfAddresses, List::size);
            case S5 -> keep(reading, row, request, at, F5NetworkParsers.configuredRoutes(text, reading.scope()),
                    rows::configuredRoutes, List::size);
            case S6 -> keep(reading, row, request, at, F5NetworkParsers.deviceRoutes(text, reading.scope()),
                    rows::deviceRoutes, List::size);
            case S7 -> virtualServers(reading, row, request, at,
                    F5VirtualServerParsers.virtualServers(text, reading.scope()));
            case S8 -> countOnly(reading, row, request, at, F5ObjectCounts.pools(text));
            case S9 -> countOnly(reading, row, request, at, F5ObjectCounts.snatPools(text));
            case S10 -> countOnly(reading, row, request, at, F5ObjectCounts.snatTranslations(text));
        };
    }

    private static <T> String keep(Reading reading, Row row, Request request, Instant at, F5Read<T> read,
            Function<T, List<TopologyRow>> stored, ToIntFunction<T> objects) {
        if (!read.read()) return notRead(reading, row, request, at, read.state());
        reading.results.put(row, new RequestResult(request, Outcome.OK, objects.applyAsInt(read.value()), at,
                stored.apply(read.value())));
        return Outcome.OK.name();
    }

    /** S7 also leaves its numbers by kind and by absent setting with the run record. */
    private String virtualServers(Reading reading, Row row, Request request, Instant at,
            F5Read<List<F5VirtualServerParsers.VirtualServer>> read) {
        String word = keep(reading, row, request, at, read, rows::virtualServers, List::size);
        if (read.read()) {
            reading.results.computeIfPresent(row, (key, kept) -> new RequestResult(request, kept.outcome(),
                    kept.objectCount(), kept.readAt(), kept.rows(), F5TopologyRows.virtualServerCounts(read.value())));
        }
        return word;
    }

    /** Contract 7: objects before the parser is validated leave their count only. */
    private static String countOnly(Reading reading, Row row, Request request, Instant at, F5Read<Integer> read) {
        if (!read.read()) return notRead(reading, row, request, at, read.state());
        reading.results.put(row, new RequestResult(request, Outcome.PARSER_NOT_VALIDATED, read.value(), at, List.of()));
        return Outcome.PARSER_NOT_VALIDATED.name();
    }

    private static String notRead(Reading reading, Row row, Request request, Instant at, F5Read.State state) {
        Outcome outcome = switch (state) {
            case NO_OBJECTS_RETURNED -> Outcome.NO_OBJECTS_RETURNED;
            case REFUSED -> Outcome.DEVICE_ERROR;
            case NOT_COMPLETE, MALFORMED -> Outcome.UNREADABLE;
            case OVER_LIMIT -> Outcome.TRUNCATED;
            case SECRET_SHAPED -> Outcome.UNEXPECTED_CONTENT;
            case READ -> throw new IllegalStateException("a read answer");
        };
        return failed(reading, row, request, outcome, at,
                outcome == Outcome.NO_OBJECTS_RETURNED ? outcome.name() : state.name());
    }

    private static String failed(Reading reading, Row row, Request request, Outcome outcome, Instant at, String word) {
        reading.results.put(row, new RequestResult(request, outcome, null, at, List.of()));
        return word;
    }

    private static List<RequestResult> results(Reading reading) {
        return new ArrayList<>(reading.results.values());
    }

    /** Stores what was read and ends the job. A row that is not named is stored as {@code NOT_SENT}. */
    private void end(String jobId, long epoch, String runId, Reading reading) {
        List<RequestResult> results = results(reading);
        String failureCode = reading.stopReason;
        if (failureCode == null && results.stream()
                .anyMatch(r -> r.outcome() != Outcome.OK && r.outcome() != Outcome.NO_OBJECTS_RETURNED)) {
            failureCode = "CLASS_NOT_READ";
        }
        RunState state = store(runId, failureCode, results);
        boolean countsOnly = state == RunState.PARTIAL && reading.stopReason == null && results.stream()
                .allMatch(r -> r.outcome() == Outcome.OK || r.outcome() == Outcome.NO_OBJECTS_RETURNED
                        || r.outcome() == Outcome.PARSER_NOT_VALIDATED);
        if (state == null) {
            finish(jobId, epoch, JobState.FAILED, "f5_read_finished", READ_NOT_STORED);
        } else if (state == RunState.FAILED || reading.failsJob) {
            finish(jobId, epoch, JobState.FAILED, "f5_read_finished", failureCode == null ? "F5_READ_FAILED" : failureCode);
        } else {
            finish(jobId, epoch, JobState.COMPLETED, "f5_read_finished",
                    state == RunState.COMPLETE ? "F5_READ_COMPLETE" : countsOnly ? POOLS_NOT_EVALUATED : "F5_READ_PARTIAL");
        }
    }

    /** Ends the run record; null when it could not be written, and then it is ended without rows. */
    private RunState store(String runId, String failureCode, List<RequestResult> results) {
        if (runId == null) return null;
        String code = failureCode == null || failureCode.matches("[A-Z][A-Z0-9_]{0,59}") ? failureCode : "F5_READ_FAILED";
        try {
            return sources.finishRun(ACTOR, runId, clock.instant(), code, results);
        } catch (RuntimeException refused) {
            try {
                sources.finishRun(ACTOR, runId, clock.instant(), READ_NOT_STORED, List.of());
            } catch (RuntimeException stillRunning) {
                // the job ends failed either way
            }
            return null;
        }
    }

    // ------------------------------------------------------------------ shared

    /** A registered, enabled F5 unit with its endpoint and credential reference. */
    private Optional<DeviceRecord> eligible(String deviceId, String host, String credentialRef) {
        var endpoint = devices.findEndpointByDeviceId(deviceId)
                .filter(e -> deviceId.equals(e.deviceId()) && "https".equals(e.transportKind()));
        return devices.find(deviceId).filter(device -> !device.disabled() && F5BigIpRead.VENDOR.equals(device.vendorHint())
                && F5BigIpRead.DEVICE_ROLE.equals(device.role()) && endpoint.isPresent() && host != null
                && credentialRef != null);
    }

    /**
     * The one login of a job: step 0 is recorded before the contact, so a reclaimed job never logs in a second time. A
     * refused login opens the alert of the reference before anything else is recorded; a successful one closes it.
     */
    private TransportSession login(String jobId, long epoch, String deviceId, GateResolution.Known gate, String host, int port,
            String credentialRef) {
        String login = preContact(jobId, epoch, 0, gate);
        var connected = ssh.connect(new ConnectionTarget(UUID.randomUUID().toString(), host, port),
                new ConnectSpec(credentialRef, PersistedManagementEndpointTrustResolver.scopeRef(host, port), Optional.empty()),
                Duration.ofSeconds(30));
        if (!(connected instanceof ConnectResult.Authenticated authenticated)) {
            String detail = loginDetail(connected);
            String reason = terminalReason(connected, detail);
            if (AUTH_FAILED.equals(reason)) {
                alert(() -> refusedLogin(jobId, deviceId, credentialRef));
            }
            outcome(login, epoch, false, connected.withLedgerNote(detail), null, null);
            throw new Abort(JobState.FAILED, reason);
        }
        boolean recorded = false;
        try {
            alert(() -> alerts.closeOnSuccess(credentialRef));
            outcome(login, epoch, true, null, null, null);
            recorded = true;
            return authenticated.session();
        } finally {
            if (!recorded) ssh.disconnect(authenticated.session());
        }
    }

    /** Opens or updates the alert and sets the hold when contract 4.3 says so. */
    private boolean refusedLogin(String jobId, String deviceId, String credentialRef) {
        // A unit that was already refused last time says nothing new about the account.
        boolean known = history.unit(deviceId).lastLoginRefused();
        var recorded = alerts.recordAuthenticationFailure(credentialRef, F5BigIpRead.VENDOR, jobId, deviceId);
        if (known) return false;
        boolean runStops = history.run(jobId, credentialRef)
                .map(run -> run.loggedIn() == 0 || run.refusedOtherUnits() > 0).orElse(false);
        return (runStops || recorded.failedDeviceCount() >= CredentialFailureAlertRepository.HOLD_DEVICE_THRESHOLD)
                && alerts.hold(credentialRef, deviceId);
    }

    /** The alert never changes what happened on the device: a write that fails is logged without the reference. */
    private static void alert(Supplier<?> write) {
        try {
            write.get();
        } catch (RuntimeException failed) {
            LOG.log(System.Logger.Level.WARNING, "F5 credential failure alert not written: {0}",
                    failed.getClass().getSimpleName());
        }
    }

    private F5TmshShell.Answer send(F5TmshShell shell, Row row, GateResolution.Known gate) {
        JobTranscriptScope.add("ssh", "command", row.literal());
        F5TmshShell.Answer answer = shell.run(row.literal(), answerWait.apply(Duration.ofSeconds(gate.timeoutS())),
                F5BigIpSshMeasurement.RESPONSE_CAP_CHARS);
        JobTranscriptScope.add("ssh", "answer", "answer " + answer.kind() + ": lines=" + answer.lines() + " bytes="
                + answer.bytes() + " pages=" + answer.pages());
        return answer;
    }

    /** What the step ledger keeps of a failed login: the transport's safe refusal class, else the shared connect reason. */
    private static String loginDetail(ConnectResult result) {
        if (result instanceof ConnectResult.AuthenticationFailed failed && SshExecTransport.isLoginRefusalClass(failed.reason())) {
            return failed.reason();
        }
        return NexusCommandMeasurementJobExecutor.connectReason(result);
    }

    /**
     * The run's reason (contract section 7): a refused login is exactly {@code AUTH_FAILED}, the one code the hold on
     * refused logins counts; a failed key exchange is not a refused login, and neither is a login that sent no password.
     */
    static String terminalReason(ConnectResult result, String detail) {
        if (result instanceof ConnectResult.AuthenticationFailed && detail.startsWith(AUTH_FAILED)) return AUTH_FAILED;
        return "NEGOTIATION".equals(detail) ? "SSH_NEGOTIATION_FAILED" : F5LoginQuestion.jobReason(detail);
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

    private void reject(String jobId, long epoch, String action, String code) {
        leases.transitionState(jobId, epoch, JobState.CLAIMED, JobState.REJECTED, ACTOR, action, code);
    }

    private void finish(String jobId, long epoch, JobState state, String action, String reason) {
        leases.transitionState(jobId, epoch, JobState.EXECUTING, state, ACTOR, action, reason);
    }
}
