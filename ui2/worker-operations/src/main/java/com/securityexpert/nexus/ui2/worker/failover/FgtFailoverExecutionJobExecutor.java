package com.securityexpert.nexus.ui2.worker.failover;

import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;

import com.securityexpert.nexus.ui2.capability.AmbiguousGateResolutionException;
import com.securityexpert.nexus.ui2.capability.CanonicalCommandKey;
import com.securityexpert.nexus.ui2.capability.GateRegistryPort;
import com.securityexpert.nexus.ui2.capability.GateResolution;
import com.securityexpert.nexus.ui2.capability.GateResolver;
import com.securityexpert.nexus.ui2.capability.GateRow;
import com.securityexpert.nexus.ui2.jobs.JobState;
import com.securityexpert.nexus.ui2.jobs.failover.FailoverMutationSwitch;
import com.securityexpert.nexus.ui2.jobs.failover.FgtFailoverExecutionSwitch;
import com.securityexpert.nexus.ui2.jobs.lease.JobLeaseRepository;
import com.securityexpert.nexus.ui2.jobs.stepattempt.JobStepAttemptRepository;
import com.securityexpert.nexus.ui2.jobs.transport.DeviceTransport;
import com.securityexpert.nexus.ui2.jobs.transport.ExecResult;
import com.securityexpert.nexus.ui2.jobs.transport.ExecSpec;
import com.securityexpert.nexus.ui2.jobs.transport.TransportSession;
import com.securityexpert.nexus.ui2.persistence.failover.JooqCpFailoverRepository;
import com.securityexpert.nexus.ui2.persistence.device.DevicePlatformFactsRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.platform.ActionClass;
import com.securityexpert.nexus.ui2.platform.OverwatchEnv;
import com.securityexpert.nexus.ui2.worker.backup.fortinet.FortiGatePlan;
import com.securityexpert.nexus.ui2.worker.failover.FgtFailoverChecks.HaStatus;
import com.securityexpert.nexus.ui2.worker.failover.FgtFailoverChecks.Member;
import com.securityexpert.nexus.ui2.worker.failover.FgtFailoverChecks.Observation;
import com.securityexpert.nexus.ui2.worker.failover.FgtFailoverChecks.Result;
import com.securityexpert.nexus.ui2.worker.failover.FgtFailoverJobExecutor.Read;

/**
 * FortiGate (FGCP active-passive) failover execution, docs/design/FAILOVER_EXECUTION_FORTIGATE_CONTRACT_2026_12_02.md
 * (FROZEN -- PO APPROVED 2026-12-02 09:45). One run, four stages, the Palo Alto executor's ledger:
 *
 * <ol>
 * <li>PRECHECK: the readiness reads and checks on the enrolled cluster address (it answers from the primary), all blocking
 *     checks PASS, and the answering unit is the reported primary. Nothing has been sent; any refusal ends FAILED_PRECHECK.</li>
 * <li>FAILING_OVER: a fresh session, {@code get system status} names the pre-check primary again, the mutation fence,
 *     ledger-before ({@code prepareDispatch}), then the one write {@code diagnose sys ha reset-uptime} (global context
 *     when VDOMs are on). No prompt is ever answered. A timeout or a dropped session after the literal was written is SENT
 *     (delivery SESSION_DROPPED_AFTER_SEND), never a failure and never a success.</li>
 * <li>CONFIRM (step CONFIRMING): reconnect and poll {@code get system status} and {@code get system ha status} every
 *     poll interval until the former secondary answers as primary, the former primary is secondary, both in-sync, health OK
 *     (ledger-after: {@code confirmDispatch}). The budget ending first is SENT_NOT_CONFIRMED: OUTCOME_UNKNOWN, never success.</li>
 * <li>POSTCHECK: the same reads and checks again, plus the traffic and ARP information against the pre-check.</li>
 * </ol>
 *
 * Overwatch never fails back automatically and never sends a second write. Serials stay in memory for the comparisons;
 * a check row carries derived values only. The measured settle time and whether the session dropped are recorded as
 * information check 11 of the post phase (contract §9 UNKNOWNs).
 *
 * <p>Amendment A1 (FROZEN, PO 2026-12-03 00:11): a two-member pair on per-unit ({@code ha-mgmt}) addresses, reference
 * {@code fgt-ha|...}. PRECHECK reads BOTH members on their own addresses and resolves which one is primary right now
 * ({@link FgtPairChecks}); the write goes to the current primary's own address only, after {@code get system status} AND
 * {@code get system ha status} on the write's own session still name it primary; the mutation fence binds BOTH members;
 * CONFIRMING polls both members' own addresses until the former secondary itself answers as primary and the former primary
 * independently reports the same roles; POSTCHECK reads both again. Failback is the same run in the other direction: the
 * roles are resolved afresh on every run. The pair path needs the pair identity repository: an executor built without it
 * keeps the single-address unit only.
 */
public final class FgtFailoverExecutionJobExecutor {
    private static final System.Logger LOG = System.getLogger(FgtFailoverExecutionJobExecutor.class.getName());
    private static final String ACTOR = "system:fgt-failover-worker";
    static final String KIND = "FAILOVER";
    static final String VENDOR = "fortinet";
    static final String WRITE = GateRow.FGT_RESET_UPTIME_COMMAND;
    static final String WRITE_GATE = GateRow.FGT_RESET_UPTIME_GATE;
    static final String WRITE_SHELL = "top_or_global";
    /** Information check of the post phase: what the switch measured (settle time, session behaviour). */
    static final int MEASUREMENT = 11;
    /** Reads the run cannot do without; the information reads (performance, ARP, interfaces) may be refused. */
    private static final Set<Read> REQUIRED = Set.of(Read.STATUS, Read.HA_STATUS, Read.HA_CONFIG, Read.CHECKSUM, Read.DUMP, Read.FLAG);
    private static final Pattern DEVICE_ID = Pattern.compile("[A-Za-z0-9._-]{1,128}");
    private static final Pattern PROMPT_QUESTION = Pattern.compile("\\(y/n\\)", Pattern.CASE_INSENSITIVE);

    /** Poll interval and confirmation budget of the CONFIRM stage (contract §4; defaults 10 s / 300 s). */
    public record Settings(Duration pollInterval, Duration confirmBudget) {
        public static final String POLL_VARIABLE = "UI2_FGT_FAILOVER_POLL_SECONDS";
        public static final String BUDGET_VARIABLE = "UI2_FGT_FAILOVER_CONFIRM_BUDGET_SECONDS";
        public static final Settings DEFAULT = new Settings(Duration.ofSeconds(10), Duration.ofSeconds(300));
        public Settings {
            if (pollInterval == null || confirmBudget == null || pollInterval.isNegative() || pollInterval.isZero()
                    || confirmBudget.compareTo(pollInterval) < 0) throw new IllegalArgumentException("INVALID_FGT_POLL_SETTINGS");
        }
        /** Poll 3 to 60 s, budget 60 to 900 s; a value outside, or unparsable, keeps the default. */
        public static Settings fromEnvironment() {
            return of(OverwatchEnv.get(POLL_VARIABLE), OverwatchEnv.get(BUDGET_VARIABLE));
        }
        static Settings of(String poll, String budget) {
            long p = bounded(poll, 3, 60, DEFAULT.pollInterval.toSeconds());
            long b = bounded(budget, 60, 900, DEFAULT.confirmBudget.toSeconds());
            return new Settings(Duration.ofSeconds(p), Duration.ofSeconds(Math.max(b, p)));
        }
        private static long bounded(String value, long min, long max, long fallback) {
            try {
                long v = Long.parseLong(value == null ? "" : value.strip());
                return v < min || v > max ? fallback : v;
            } catch (NumberFormatException invalid) {
                return fallback;
            }
        }
    }

    /** A monotonic clock in nanoseconds (tests drive it with the pause). */
    @FunctionalInterface interface Nanos { long now(); }

    /** Why a run stopped: the code, the check it names (0 = none) and whether a check failed before the write. */
    private static final class Stop extends RuntimeException {
        final String code; final int check; final boolean checkFailed;
        /** The run message when it says more than the code (a window refusal's queue wait); null = the code. */
        String message;
        Stop(String code) { this(code, 0, false); }
        Stop(String code, int check, boolean checkFailed) { super(code); this.code = code; this.check = check; this.checkFailed = checkFailed; }
    }

    /** How the write was answered: the dispatch delivery plus what the contract's UNKNOWNs record. */
    enum WriteAnswer {
        REPLIED(JooqCpFailoverRepository.Delivery.REPLIED, "false"),
        REFUSED(JooqCpFailoverRepository.Delivery.REPLIED, "false"),
        PROMPT_NOT_ANSWERED(JooqCpFailoverRepository.Delivery.REPLIED, "false"),
        TIMED_OUT(JooqCpFailoverRepository.Delivery.SENT_AFTER_WRITE_SESSION_DROPPED, "UNKNOWN"),
        SESSION_DROPPED(JooqCpFailoverRepository.Delivery.SENT_AFTER_WRITE_SESSION_DROPPED, "true"),
        NOT_WRITTEN(JooqCpFailoverRepository.Delivery.NO_REPLY, "UNKNOWN");
        final JooqCpFailoverRepository.Delivery delivery; final String sessionDropped;
        WriteAnswer(JooqCpFailoverRepository.Delivery delivery, String sessionDropped) { this.delivery = delivery; this.sessionDropped = sessionDropped; }
    }

    /** The transport's answer to the write, classified; the answer text itself is never kept. */
    static WriteAnswer classify(ExecResult result) {
        if (result instanceof ExecResult.Completed completed) {
            String out = completed.output() == null ? "" : completed.output();
            if (FortiGatePlan.isCliError(out)) return WriteAnswer.REFUSED;
            if (PROMPT_QUESTION.matcher(out).find()) return WriteAnswer.PROMPT_NOT_ANSWERED;
            return WriteAnswer.REPLIED;
        }
        if (result instanceof ExecResult.ChannelFailed failed) {
            String reason = failed.reason() == null ? "" : failed.reason();
            // The real SSH transport: the prompt came back with no text / with a CLI error; or nothing was written at all.
            if ("empty output".equals(reason)) return WriteAnswer.REPLIED;
            if ("cli error".equals(reason)) return WriteAnswer.REFUSED;
            if ("command not sent".equals(reason) || "not an ssh_exec session".equals(reason)) return WriteAnswer.NOT_WRITTEN;
            return WriteAnswer.SESSION_DROPPED;
        }
        if (result instanceof ExecResult.TimedOut) return WriteAnswer.TIMED_OUT;
        return WriteAnswer.NOT_WRITTEN;
    }

    private final JooqCpFailoverRepository store;
    private final DeviceRepository devices;
    private final JobLeaseRepository leases;
    private final JobStepAttemptRepository attempts;
    private final DeviceTransport ssh;
    private final GateRegistryPort gates;
    private final DevicePlatformFactsRepository platformFacts;
    private final FailoverMutationSwitch mutationSwitch;
    private final FgtFailoverExecutionSwitch executionSwitch;
    private final Settings settings;
    private final FgtFailoverJobExecutor.Pause pause;
    private final Duration commandPause;
    private final Nanos nanos;
    /** V209 pair identities; null when this executor is built for the single-address unit only. */
    private final com.securityexpert.nexus.ui2.persistence.device.HaPairIdentityRepository identities;

    private String jobId, runId, clusterRef, deviceId;
    private long epoch;
    private boolean wrote;
    private Set<String> requestMembers = Set.of();
    private FgtReader reader;
    private JooqCpFailoverRepository.Dispatch dispatch;

    public FgtFailoverExecutionJobExecutor(JooqCpFailoverRepository store, DeviceRepository devices, JobLeaseRepository leases,
            JobStepAttemptRepository attempts, DeviceTransport ssh, GateRegistryPort gates, DevicePlatformFactsRepository platformFacts,
            FailoverMutationSwitch mutationSwitch, FgtFailoverExecutionSwitch executionSwitch, Settings settings, Duration commandPause) {
        this(store, devices, leases, attempts, ssh, gates, platformFacts, mutationSwitch, executionSwitch, settings,
            d -> Thread.sleep(d.toMillis()), commandPause, System::nanoTime);
    }

    /** Amendment A1: with the pair identities, the two-member pair unit is executed as well. */
    public FgtFailoverExecutionJobExecutor(JooqCpFailoverRepository store, DeviceRepository devices, JobLeaseRepository leases,
            JobStepAttemptRepository attempts, DeviceTransport ssh, GateRegistryPort gates, DevicePlatformFactsRepository platformFacts,
            FailoverMutationSwitch mutationSwitch, FgtFailoverExecutionSwitch executionSwitch, Settings settings, Duration commandPause,
            com.securityexpert.nexus.ui2.persistence.device.HaPairIdentityRepository identities) {
        this(store, devices, leases, attempts, ssh, gates, platformFacts, mutationSwitch, executionSwitch, settings,
            d -> Thread.sleep(d.toMillis()), commandPause, System::nanoTime, java.util.Objects.requireNonNull(identities));
    }

    FgtFailoverExecutionJobExecutor(JooqCpFailoverRepository store, DeviceRepository devices, JobLeaseRepository leases,
            JobStepAttemptRepository attempts, DeviceTransport ssh, GateRegistryPort gates, DevicePlatformFactsRepository platformFacts,
            FailoverMutationSwitch mutationSwitch, FgtFailoverExecutionSwitch executionSwitch, Settings settings,
            FgtFailoverJobExecutor.Pause pause, Duration commandPause, Nanos nanos) {
        this(store, devices, leases, attempts, ssh, gates, platformFacts, mutationSwitch, executionSwitch, settings, pause, commandPause,
            nanos, null);
    }

    FgtFailoverExecutionJobExecutor(JooqCpFailoverRepository store, DeviceRepository devices, JobLeaseRepository leases,
            JobStepAttemptRepository attempts, DeviceTransport ssh, GateRegistryPort gates, DevicePlatformFactsRepository platformFacts,
            FailoverMutationSwitch mutationSwitch, FgtFailoverExecutionSwitch executionSwitch, Settings settings,
            FgtFailoverJobExecutor.Pause pause, Duration commandPause, Nanos nanos,
            com.securityexpert.nexus.ui2.persistence.device.HaPairIdentityRepository identities) {
        this.identities = identities;
        this.store = store; this.devices = devices; this.leases = leases; this.attempts = attempts; this.ssh = ssh;
        this.gates = java.util.Objects.requireNonNull(gates);
        this.platformFacts = java.util.Objects.requireNonNull(platformFacts);
        this.mutationSwitch = java.util.Objects.requireNonNull(mutationSwitch);
        this.executionSwitch = java.util.Objects.requireNonNull(executionSwitch);
        this.settings = java.util.Objects.requireNonNull(settings);
        this.pause = pause; this.commandPause = commandPause; this.nanos = nanos;
    }

    public void execute(String jobId, long epoch) {
        var found = store.runByJob(jobId);
        if (found.isEmpty() || !VENDOR.equals(found.get().vendor()) || !KIND.equals(found.get().kind()) || found.get().vsId() != null) {
            leases.transitionState(jobId, epoch, JobState.CLAIMED, JobState.FAILED, ACTOR, "fgt_failover_missing_run", "RUN_NOT_FOUND");
            return;
        }
        var run = found.get();
        this.jobId = jobId; this.runId = run.id(); this.epoch = epoch; this.clusterRef = run.clusterRef();
        this.wrote = false; this.dispatch = null; this.reader = null; this.requestMembers = Set.of();
        if (!leases.transitionState(jobId, epoch, JobState.CLAIMED, JobState.EXECUTING, ACTOR, "fgt_failover_start")) return;
        try {
            run();
        } catch (JooqCpFailoverRepository.NotSent notSent) {
            stop(new Stop("MUTATION_DISABLED_BEFORE_SEND"));
        } catch (Stop stopped) {
            stop(stopped);
        } catch (FgtReader.Stop stopped) {
            stop(new Stop(stopped.code));
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            stop(new Stop("INTERRUPTED"));
        } catch (RuntimeException unexpected) {
            com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime.rethrow(unexpected);
            stop(new Stop(wrote ? "OUTCOME_UNCERTAIN" : "PRECHECK_UNAVAILABLE"));
        }
    }

    private void run() throws InterruptedException {
        if (!mutationSwitch.enabled()) throw new Stop(FailoverMutationSwitch.DISABLED);
        if (!executionSwitch.enabled()) throw new Stop(FgtFailoverExecutionSwitch.OFF_CODE);
        if (!store.windowValid(runId)) {
            Stop expired = new Stop("WINDOW_EXPIRED");
            try { expired.message = store.windowExpiredMessage(jobId); }
            catch (RuntimeException unread) { expired.message = null; }
            throw expired;
        }
        if (identities != null && clusterRef != null && clusterRef.startsWith(FgtFailoverJobExecutor.PAIR_PREFIX)) {
            runPair();
            return;
        }
        String prefix = FgtFailoverJobExecutor.SINGLE_PREFIX;
        if (clusterRef == null || !clusterRef.startsWith(prefix) || !DEVICE_ID.matcher(clusterRef.substring(prefix.length())).matches())
            throw new Stop("CLUSTER_NOT_ELIGIBLE");
        this.deviceId = clusterRef.substring(prefix.length());
        var device = devices.find(deviceId).filter(d -> d.permitsReadCollection() && VENDOR.equals(d.vendorHint()))
            .orElseThrow(() -> new Stop("DEVICE_NOT_ELIGIBLE"));
        this.requestMembers = Set.of(deviceId);
        requireMutationAdmission();
        if (!attempts.findByJobAndStep(jobId, 0).isEmpty()) throw new Stop("PRIOR_ATTEMPT_NOT_REPLAYED");
        this.reader = new FgtReader(store, devices, attempts, ssh, pause, commandPause, jobId, runId, deviceId, epoch);

        // Every command of the run resolves through its gate row before the first contact; nothing else is ever sent.
        Map<Read, GateResolution.Known> approved = new LinkedHashMap<>();
        Map<Read, String> refused = new LinkedHashMap<>();
        for (Read read : Read.values()) {
            String state = FgtFailoverJobExecutor.resolve(gates, new CanonicalCommandKey(VENDOR, "fortigate", read.shell, "SSH_EXEC", read.command),
                read.gateId, approved, read);
            if (state != null) refused.put(read, state);
        }
        if (!approved.keySet().containsAll(REQUIRED)) throw new Stop("COMMAND_GATE_UNAVAILABLE");
        boolean movesOk = FgtFailoverJobExecutor.resolveMoves(gates);
        GateResolution.Known writeGate = writeGate();
        Optional<String> recorded = platformFacts.find(deviceId).flatMap(f -> f.serialNumber()).map(String::strip).filter(s -> !s.isEmpty());
        String credential = device.credentialReferenceId();

        // ---- PRECHECK
        state("PRECHECK", "PRECHECK");
        Observation pre = reader.collect(credential, approved, movesOk);
        boolean multiVdom = reader.lastMultiVdom();
        List<Result> preResults = record("pre", pre, recorded, refused, previousReading(pre, true));
        Pair pair = precheck(pre, preResults);

        // ---- FAILING_OVER: identity again on the write's own session, the fence, ledger-before, the one write.
        state("FAILING_OVER", "FAILING_OVER");
        WriteAnswer answer;
        long sentAt;
        TransportSession session = reader.connect(credential);
        boolean inGlobal = false;
        try {
            if (multiVdom) {
                if (!movesOk) throw new Stop("CONTEXT_MOVES_NOT_APPROVED");
                // Checked (review 2026-12-02): a failed `config global` stops before the ledger and the write.
                if (!reader.moveChecked(session, FortiGatePlan.CONFIG_GLOBAL)) throw new Stop("CONTEXT_MOVE_FAILED_BEFORE_WRITE", 1, true);
                inGlobal = true;
            }
            Optional<String> serial = FortiGatePlan.parseStatus(reader.read(session, approved.get(Read.STATUS), Read.STATUS)
                .filter(o -> o.contains("Version:")).orElse(null)).serial();
            if (serial.isEmpty()) throw new Stop("PRIMARY_NOT_IDENTIFIED_BEFORE_WRITE", 1, true);
            if (!pair.primary().equals(serial.get())) throw new Stop("PRIMARY_CHANGED_BEFORE_WRITE", 1, true);
            requireMutationAdmission();
            if (!mutationSwitch.enabled()) throw new Stop(FailoverMutationSwitch.DISABLED);
            if (!executionSwitch.enabled()) throw new Stop(FgtFailoverExecutionSwitch.OFF_CODE);
            dispatch = store.prepareDispatch(runId, epoch, reader.nextIndex(), deviceId, writeGate.gateId(), writeGate.actionClass().id());
            wrote = true;
            WriteAnswer[] seen = {WriteAnswer.NOT_WRITTEN};
            long[] started = {nanos.now()};
            final TransportSession writeSession = session;
            var delivery = store.dispatchDelivery(dispatch, () -> {
                if (!mutationSwitch.enabled() || !executionSwitch.enabled()) throw new JooqCpFailoverRepository.NotSent();
                started[0] = nanos.now();
                ExecResult result;
                try {
                    result = com.securityexpert.nexus.ui2.worker.transcript.JobTranscriptScope.withoutRecording(
                        () -> ssh.execInteractive(writeSession, new ExecSpec(WRITE, true), Duration.ofSeconds(writeGate.timeoutS())));
                } catch (RuntimeException uncertain) {
                    // An exception after the call began: whether the literal left is not known, so it counts as sent and only
                    // the role poll can confirm it (fail closed: an unconfirmed send ends OUTCOME_UNKNOWN with an incident).
                    seen[0] = WriteAnswer.SESSION_DROPPED;
                    return seen[0].delivery;
                }
                seen[0] = classify(result);
                return seen[0].delivery;
            });
            answer = seen[0];
            sentAt = started[0];
            LOG.log(System.Logger.Level.INFO, "[FGT_FAILOVER_WRITE] run={0} answer={1} delivery={2}", runId, answer, delivery);
            if (delivery == JooqCpFailoverRepository.Delivery.NO_REPLY) throw new Stop("OUTCOME_UNCERTAIN");
            if (answer == WriteAnswer.REFUSED) throw new Stop("WRITE_REFUSED_BY_DEVICE");
            if (answer == WriteAnswer.PROMPT_NOT_ANSWERED) throw new Stop("UNEXPECTED_PROMPT_NOT_ANSWERED");
        } finally {
            try { if (inGlobal && !wrote) reader.move(session, FortiGatePlan.END); }
            catch (RuntimeException ignored) { /* the session is closed next either way */ }
            finally { safeDisconnect(session); }
        }

        // ---- CONFIRM: the former secondary answers as primary and both members are in sync.
        state("FAILING_OVER", "CONFIRMING");
        Confirmation confirmation = confirm(credential, approved, multiVdom && movesOk, pair, sentAt);
        if (!confirmation.settled()) {
            recordMeasurement(answer, null, confirmation, "NOT_CONFIRMED");
            throw new Stop("SENT_NOT_CONFIRMED");
        }
        if (dispatch == null || !store.confirmDispatch(dispatch)) throw new Stop("OUTCOME_UNCERTAIN");
        long settleSeconds = Math.max(0, (confirmation.settledAt() - sentAt) / 1_000_000_000L);
        state("SWITCHED", "SWITCHED");

        // ---- POSTCHECK
        state("POSTCHECK", "POSTCHECK");
        Observation post = reader.collect(credential, approved, movesOk);
        List<Result> postResults = record("post", post, recorded, refused, previousReading(pre, false));
        recordMeasurement(answer, settleSeconds, confirmation, "CONFIRMED");
        postcheck(post, postResults, pair);
        state("DONE", "DONE", "SUCCEEDED", null, "NO_PROBLEMS_FOUND");
    }

    // ---- stages ------------------------------------------------------------------------------------------------

    /** The two members as the pre-check saw them; serials in memory only. */
    record Pair(String primary, String secondary) {}

    /** Every blocking readiness check PASS, the answering unit is the reported primary, override disabled, in sync. */
    private Pair precheck(Observation pre, List<Result> results) {
        for (Result r : results) if (r.blocking() && !"PASS".equals(r.status())) throw new Stop(r.reason(), r.check(), true);
        Optional<Pair> pair = pair(pre.ha());
        if (pair.isEmpty()) throw new Stop("MEMBERS_NOT_RESOLVED", 1, true);
        if (pre.answeringSerial().isEmpty()) throw new Stop("ANSWERING_UNIT_NOT_IDENTIFIED", 1, true);
        if (!pair.get().primary().equals(pre.answeringSerial().get())) throw new Stop("ANSWERED_BY_SECONDARY", 1, true);
        // Check 8 PASS already means override disable and no latched flag; restated so the write's basis is explicit.
        String override = pre.config() == null ? null : pre.config().settings().get("override");
        if (!"disable".equals(override)) throw new Stop("OVERRIDE_NOT_DISABLED", 8, true);
        return pair.get();
    }

    /** After the switch: the roles stay swapped and every blocking check passes again. */
    private void postcheck(Observation post, List<Result> results, Pair before) {
        Optional<Pair> now = pair(post.ha());
        if (now.isEmpty() || !now.get().primary().equals(before.secondary()) || !now.get().secondary().equals(before.primary()))
            throw new Stop("UNEXPECTED_ROLES", 1, false);
        for (Result r : results) if (r.blocking() && !"PASS".equals(r.status())) throw new Stop("POSTCHECK_FAILED", r.check(), false);
    }

    /** One poll pass's verdict and the counts the run records, with what each unsettled pass lacked. */
    record Confirmation(boolean settled, long settledAt, int polls, int unreachable, UnsettledLog log) {}

    /**
     * Why one poll pass on one address did not settle: a condition name only, never a value (G2368). The order is the
     * contract §4 order with the roles before the answering unit, so the first entry names the leading reason and
     * {@link #ANSWERED_BY_FORMER_PRIMARY} as the leading reason always means the answering former primary itself reports
     * the swapped roles: the address does not follow the primary.
     */
    enum Unsettled {
        UNREACHABLE, HA_STATUS_NOT_RECOGNISED, ROLES_NOT_RESOLVED, ROLES_NOT_SWAPPED, ANSWERING_UNIT_NOT_IDENTIFIED,
        ANSWERED_BY_FORMER_PRIMARY, ANSWERING_UNIT_NOT_EXPECTED, MODE_NOT_ACTIVE_PASSIVE, HEALTH_NOT_OK, NOT_BOTH_IN_SYNC
    }

    /**
     * Every settle condition that does not hold for one address's read, in {@link Unsettled} order; empty when settled.
     * {@code expectedAnswering} is the serial that address must answer with: the former secondary for the single address
     * and for the pair's former secondary, the former primary for the pair's former primary. Exact string equality only.
     */
    static List<Unsettled> unsettled(HaStatus ha, Optional<String> answering, Pair before, String expectedAnswering) {
        List<Unsettled> out = new ArrayList<>();
        boolean read = ha != null && ha.recognised();
        Optional<Pair> now = pair(ha);
        if (!read) out.add(Unsettled.HA_STATUS_NOT_RECOGNISED);
        else if (now.isEmpty()) out.add(Unsettled.ROLES_NOT_RESOLVED);
        else if (!now.get().primary().equals(before.secondary()) || !now.get().secondary().equals(before.primary()))
            out.add(Unsettled.ROLES_NOT_SWAPPED);
        if (answering.isEmpty()) out.add(Unsettled.ANSWERING_UNIT_NOT_IDENTIFIED);
        else if (!answering.get().equals(expectedAnswering))
            out.add(answering.get().equals(before.primary()) ? Unsettled.ANSWERED_BY_FORMER_PRIMARY : Unsettled.ANSWERING_UNIT_NOT_EXPECTED);
        if (read) {
            if (!"A-P".equals(ha.mode())) out.add(Unsettled.MODE_NOT_ACTIVE_PASSIVE);
            if (ha.health() == null || !ha.health().equalsIgnoreCase("OK")) out.add(Unsettled.HEALTH_NOT_OK);
            if (!Boolean.TRUE.equals(ha.inSync().get(before.primary())) || !Boolean.TRUE.equals(ha.inSync().get(before.secondary())))
                out.add(Unsettled.NOT_BOTH_IN_SYNC);
        }
        return out;
    }

    /** One address's unsettled passes: the last pass's failing conditions and how many passes each condition led. */
    static final class UnsettledLog {
        private List<Unsettled> last = List.of();
        private final Map<String, Integer> leading = new LinkedHashMap<>();
        void pass(List<Unsettled> failing) {
            last = List.copyOf(failing);
            if (!failing.isEmpty()) leading.merge(failing.get(0).name(), 1, Integer::sum);
        }
        List<Unsettled> last() { return last; }
        /** Derived values only: enum names and counts. */
        void into(Map<String, Object> body, String suffix) {
            body.put("lastUnsettled" + suffix, last.isEmpty() ? "NONE" : last.get(0).name());
            body.put("lastUnsettledAll" + suffix, last.stream().map(Enum::name).toList());
            body.put("unsettledPolls" + suffix, new LinkedHashMap<>(leading));
        }
    }

    private Confirmation confirm(String credential, Map<Read, GateResolution.Known> approved, boolean global, Pair before, long sentAt)
            throws InterruptedException {
        long budget = settings.confirmBudget().toNanos();
        int polls = 0, unreachable = 0;
        UnsettledLog log = new UnsettledLog();
        while (true) {
            pause.sleep(settings.pollInterval());
            if (nanos.now() - sentAt > budget) {
                LOG.log(System.Logger.Level.INFO, "[FGT_FAILOVER_CONFIRM] run={0} settled=false polls={1} last={2}", runId, polls, log.last());
                return new Confirmation(false, 0, polls, unreachable, log);
            }
            polls++;
            TransportSession session;
            try {
                session = reader.connect(credential);
            } catch (FgtReader.Stop notYet) {
                unreachable++;
                log.pass(List.of(Unsettled.UNREACHABLE));
                continue;
            } catch (RuntimeException notYet) {
                // The cluster address may not answer while the roles move: counted, polled again (lease loss still stops).
                com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime.rethrow(notYet);
                unreachable++;
                log.pass(List.of(Unsettled.UNREACHABLE));
                continue;
            }
            Optional<String> answering;
            HaStatus ha;
            try {
                if (global) reader.move(session, FortiGatePlan.CONFIG_GLOBAL);
                answering = FortiGatePlan.parseStatus(reader.read(session, approved.get(Read.STATUS), Read.STATUS)
                    .filter(o -> o.contains("Version:")).orElse(null)).serial();
                Optional<String> text = reader.read(session, approved.get(Read.HA_STATUS), Read.HA_STATUS);
                ha = FgtFailoverChecks.parseHaStatus(text.orElse(null));
                reader.logShape(Read.HA_STATUS, text, text.isPresent() && !ha.recognised());
                if (global) reader.move(session, FortiGatePlan.END);
            } catch (RuntimeException dropped) {
                com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime.rethrow(dropped);
                unreachable++;
                log.pass(List.of(Unsettled.UNREACHABLE));
                continue;
            } finally {
                safeDisconnect(session);
            }
            // The unit answering on the cluster address must be one of the two the pre-check saw: anything else stops.
            if (answering.isPresent() && !answering.get().equals(before.primary()) && !answering.get().equals(before.secondary()))
                throw new Stop("IDENTITY_MISMATCH", 1, false);
            List<Unsettled> failing = unsettled(ha, answering, before, before.secondary());
            log.pass(failing);
            if (failing.isEmpty()) return new Confirmation(true, nanos.now(), polls, unreachable, log);
        }
    }

    /** The former secondary answers and is primary, the former primary is secondary, both in-sync, health OK, mode a-p. */
    static boolean settled(HaStatus ha, Optional<String> answering, Pair before) {
        return unsettled(ha, answering, before, before.secondary()).isEmpty();
    }

    /** Exactly one primary and one secondary with distinct serials, else empty. */
    static Optional<Pair> pair(HaStatus ha) {
        if (ha == null || !ha.recognised() || ha.memberConflict() || ha.members().size() != 2) return Optional.empty();
        String primary = null, secondary = null;
        for (Member m : ha.members()) {
            if ("PRIMARY".equals(m.role())) { if (primary != null) return Optional.empty(); primary = m.serial(); }
            else if ("SECONDARY".equals(m.role())) { if (secondary != null) return Optional.empty(); secondary = m.serial(); }
        }
        return primary == null || secondary == null || primary.equals(secondary) ? Optional.empty() : Optional.of(new Pair(primary, secondary));
    }

    // ---- the two-member pair (Amendment A1) ------------------------------------------------------------------------

    /** The pair run: the same four stages, each member on its own address, the roles resolved afresh (failback alike). */
    private void runPair() throws InterruptedException {
        List<FgtFailoverJobExecutor.PairMember> members = FgtFailoverJobExecutor.pairMembers(devices, platformFacts, clusterRef);
        Map<String, FgtFailoverJobExecutor.PairMember> byId = new LinkedHashMap<>();
        for (var m : members) byId.put(m.deviceId(), m);
        List<String> ids = List.copyOf(byId.keySet());
        this.deviceId = ids.get(0);
        this.requestMembers = Set.copyOf(ids);
        requireMutationAdmission();
        var recordedPair = identities.find(clusterRef);
        if (!attempts.findByJobAndStep(jobId, 0).isEmpty()) throw new Stop("PRIOR_ATTEMPT_NOT_REPLAYED");
        this.reader = new FgtReader(store, devices, attempts, ssh, pause, commandPause, jobId, runId, deviceId, epoch);

        Map<Read, GateResolution.Known> approved = new LinkedHashMap<>();
        Map<Read, String> refused = new LinkedHashMap<>();
        for (Read read : Read.values()) {
            String state = FgtFailoverJobExecutor.resolve(gates, new CanonicalCommandKey(VENDOR, "fortigate", read.shell, "SSH_EXEC", read.command),
                read.gateId, approved, read);
            if (state != null) refused.put(read, state);
        }
        if (!approved.keySet().containsAll(REQUIRED)) throw new Stop("COMMAND_GATE_UNAVAILABLE");
        boolean movesOk = FgtFailoverJobExecutor.resolveMoves(gates);
        GateResolution.Known writeGate = writeGate();

        // ---- PRECHECK: both members on their own addresses; the roles of this run come from their own views.
        state("PRECHECK", "PRECHECK");
        PairRead pre = readPair(members, approved, movesOk, recordedPair);
        List<Result> preResults = recordPair("pre", pre, refused, null);
        FgtPairChecks.Roles roles = precheckPair(pre, preResults);
        String primary = roles.primaryDeviceId(), secondary = roles.secondaryDeviceId();
        boolean primaryVdoms = Boolean.TRUE.equals(pre.multiVdom().get(primary));

        // ---- FAILING_OVER: the current primary's own address, the roles named again on the write's own session.
        state("FAILING_OVER", "FAILING_OVER");
        WriteAnswer answer;
        long sentAt;
        TransportSession session = reader.connect(primary, byId.get(primary).credentialRef());
        boolean inGlobal = false;
        try {
            if (primaryVdoms) {
                if (!movesOk) throw new Stop("CONTEXT_MOVES_NOT_APPROVED");
                if (!reader.moveChecked(session, FortiGatePlan.CONFIG_GLOBAL)) throw new Stop("CONTEXT_MOVE_FAILED_BEFORE_WRITE", 1, true);
                inGlobal = true;
            }
            Optional<String> serial = FortiGatePlan.parseStatus(reader.read(session, approved.get(Read.STATUS), Read.STATUS)
                .filter(o -> o.contains("Version:")).orElse(null)).serial();
            if (serial.isEmpty()) throw new Stop("PRIMARY_NOT_IDENTIFIED_BEFORE_WRITE", 1, true);
            if (!roles.primarySerial().equals(serial.get())) throw new Stop("PRIMARY_CHANGED_BEFORE_WRITE", 1, true);
            // A unit-pinned address answers get system status with its own serial whatever its role: its HA status on the
            // same session must still list it as Primary and the peer as Secondary (Carbon review 2026-12-03).
            Optional<String> haText = reader.read(session, approved.get(Read.HA_STATUS), Read.HA_STATUS);
            Optional<Pair> now = pair(FgtFailoverChecks.parseHaStatus(haText.orElse(null)));
            if (now.isEmpty()) throw new Stop("PRIMARY_NOT_IDENTIFIED_BEFORE_WRITE", 1, true);
            if (!now.get().primary().equals(roles.primarySerial()) || !now.get().secondary().equals(roles.secondarySerial()))
                throw new Stop("PRIMARY_CHANGED_BEFORE_WRITE", 1, true);
            requireMutationAdmission();
            if (!mutationSwitch.enabled()) throw new Stop(FailoverMutationSwitch.DISABLED);
            if (!executionSwitch.enabled()) throw new Stop(FgtFailoverExecutionSwitch.OFF_CODE);
            dispatch = store.prepareDispatch(runId, epoch, reader.nextIndex(), primary, writeGate.gateId(), writeGate.actionClass().id());
            wrote = true;
            WriteAnswer[] seen = {WriteAnswer.NOT_WRITTEN};
            long[] started = {nanos.now()};
            final TransportSession writeSession = session;
            var delivery = store.dispatchDelivery(dispatch, () -> {
                if (!mutationSwitch.enabled() || !executionSwitch.enabled()) throw new JooqCpFailoverRepository.NotSent();
                started[0] = nanos.now();
                ExecResult result;
                try {
                    result = com.securityexpert.nexus.ui2.worker.transcript.JobTranscriptScope.withoutRecording(
                        () -> ssh.execInteractive(writeSession, new ExecSpec(WRITE, true), Duration.ofSeconds(writeGate.timeoutS())));
                } catch (RuntimeException uncertain) {
                    seen[0] = WriteAnswer.SESSION_DROPPED;
                    return seen[0].delivery;
                }
                seen[0] = classify(result);
                return seen[0].delivery;
            });
            answer = seen[0];
            sentAt = started[0];
            LOG.log(System.Logger.Level.INFO, "[FGT_FAILOVER_WRITE] run={0} pair=true answer={1} delivery={2}", runId, answer, delivery);
            if (delivery == JooqCpFailoverRepository.Delivery.NO_REPLY) throw new Stop("OUTCOME_UNCERTAIN");
            if (answer == WriteAnswer.REFUSED) throw new Stop("WRITE_REFUSED_BY_DEVICE");
            if (answer == WriteAnswer.PROMPT_NOT_ANSWERED) throw new Stop("UNEXPECTED_PROMPT_NOT_ANSWERED");
        } finally {
            try { if (inGlobal && !wrote) reader.move(session, FortiGatePlan.END); }
            catch (RuntimeException ignored) { /* the session is closed next either way */ }
            finally { safeDisconnect(session); }
        }

        // ---- CONFIRM: the former secondary answers as primary on its own address, the former primary agrees on its own.
        state("FAILING_OVER", "CONFIRMING");
        PairConfirmation confirmation = confirmPair(byId, approved, movesOk, pre.multiVdom(), roles, sentAt);
        if (!confirmation.settled()) {
            recordPairMeasurement(answer, null, confirmation, "NOT_CONFIRMED", secondary);
            throw new Stop("SENT_NOT_CONFIRMED");
        }
        if (dispatch == null || !store.confirmDispatch(dispatch)) throw new Stop("OUTCOME_UNCERTAIN");
        long settleSeconds = Math.max(0, (confirmation.settledAt() - sentAt) / 1_000_000_000L);
        state("SWITCHED", "SWITCHED");

        // ---- POSTCHECK: both members again; the new primary's traffic against the old primary's pre-check reading.
        state("POSTCHECK", "POSTCHECK");
        PairRead post = readPair(members, approved, movesOk, recordedPair);
        List<Result> postResults = recordPair("post", post, refused, pre.views().get(ids.indexOf(primary)).observation());
        recordPairMeasurement(answer, settleSeconds, confirmation, "CONFIRMED", secondary);
        postcheckPair(post, postResults, roles);
        state("DONE", "DONE", "SUCCEEDED", null, "NO_PROBLEMS_FOUND");
    }

    /** Both members' own reads of one phase, in device-id order, with the identity verdict and each member's VDOM mode. */
    record PairRead(List<FgtPairChecks.MemberView> views, FgtPairChecks.Identity identity, Map<String, Boolean> multiVdom) {}

    private PairRead readPair(List<FgtFailoverJobExecutor.PairMember> members, Map<Read, GateResolution.Known> approved, boolean movesOk,
            Optional<com.securityexpert.nexus.ui2.persistence.device.HaPairIdentity> recordedPair) throws InterruptedException {
        List<FgtPairChecks.MemberView> views = new ArrayList<>();
        Map<String, Boolean> vdoms = new LinkedHashMap<>();
        for (var m : members) {
            Observation o;
            try {
                o = reader.collect(m.deviceId(), m.credentialRef(), approved, movesOk);
            } catch (FgtReader.Stop unreachable) {
                if (!"TRUSTED_CONNECTION_REQUIRED".equals(unreachable.code)) throw unreachable;
                throw new Stop("MEMBER_UNREACHABLE", 1, !wrote);
            }
            vdoms.put(m.deviceId(), reader.lastMultiVdom());
            views.add(new FgtPairChecks.MemberView(m.deviceId(), o, m.recordedSerial()));
        }
        return new PairRead(views, FgtPairChecks.identity(views.get(0), views.get(1), recordedPair), vdoms);
    }

    /** Evaluate and record one phase of the pair: one row per member; check 10 the primary's (post: against the old primary). */
    private List<Result> recordPair(String phase, PairRead read, Map<Read, String> refused, Observation formerPrimaryPre) {
        List<Result> evaluated = new ArrayList<>(FgtPairChecks.evaluate(read.views().get(0), read.views().get(1), read.identity()));
        List<String> ids = read.views().stream().map(FgtPairChecks.MemberView::deviceId).toList();
        if ("pre".equals(phase)) {
            evaluated.replaceAll(r -> r.check() == 8 ? FgtPairChecks.withMarginWarning(r, store.secondsSinceLastFgtSwitch(ids),
                FgtFailoverJobExecutor.margin(read.views())) : r);
        }
        Optional<FgtPairChecks.Roles> roles = read.identity().roles();
        int active = roles.isEmpty() ? -1 : ids.indexOf(roles.get().primaryDeviceId());
        TrafficArpCheck.Reading reading = active < 0 || read.views().get(active).observation().traffic() == null
            ? TrafficArpCheck.Reading.NONE : read.views().get(active).observation().traffic();
        TrafficArpCheck.Outcome traffic;
        if (active < 0) {
            traffic = TrafficArpCheck.notRead("ACTIVE_MEMBER_NOT_DETERMINED");
        } else {
            Optional<TrafficArpCheck.Previous> previous = formerPrimaryPre == null
                ? TrafficArpCheck.previous(store, runId, FgtFailoverChecks.TRAFFIC_ARP) : previousOf(formerPrimaryPre);
            traffic = TrafficArpCheck.evaluate(reading,
                reading.trafficBytesPerSecond() == null && reading.arpEntries() == null ? Optional.empty() : previous);
        }
        Map<String, Object> trafficEvidence = new LinkedHashMap<>(traffic.evidence());
        if (formerPrimaryPre != null && active >= 0) trafficEvidence.put("acrossMembers", true);
        evaluated.add(new Result(FgtFailoverChecks.TRAFFIC_ARP, traffic.status(), traffic.reason(), trafficEvidence));
        boolean multiVdom = read.multiVdom().values().stream().anyMatch(Boolean.TRUE::equals);
        List<Result> results = FgtFailoverJobExecutor.withGateReasons(evaluated, refused, multiVdom);
        FgtFailoverJobExecutor.writePairRows(store, runId, phase, ids, active, results);
        return results;
    }

    private static Optional<TrafficArpCheck.Previous> previousOf(Observation pre) {
        var r = pre.traffic();
        if (r == null || r.trafficBytesPerSecond() == null || r.arpEntries() == null) return Optional.empty();
        Map<String, Long> byVdom = null;
        if (r.arpByVdom() != null) {
            byVdom = new LinkedHashMap<>();
            for (var e : r.arpByVdom().entrySet()) if (e.getValue() != null) byVdom.put(e.getKey(), e.getValue().longValue());
        }
        return Optional.of(new TrafficArpCheck.Previous(r.trafficBytesPerSecond(), r.arpEntries(), byVdom));
    }

    /** G1-G5 PASS, every blocking combined check PASS, override disabled on both members: the roles of this run. */
    private FgtPairChecks.Roles precheckPair(PairRead pre, List<Result> results) {
        if (!pre.identity().pass()) throw new Stop(pre.identity().reason(), 1, true);
        for (Result r : results) if (r.blocking() && !"PASS".equals(r.status())) throw new Stop(r.reason(), r.check(), true);
        for (var view : pre.views()) {
            String override = view.observation().config() == null ? null : view.observation().config().settings().get("override");
            if (!"disable".equals(override)) throw new Stop("OVERRIDE_NOT_DISABLED", 8, true);
        }
        return pre.identity().roles().orElseThrow(() -> new Stop("MEMBERS_NOT_RESOLVED", 1, true));
    }

    /** After the switch: G1-G5 again, both views show the swapped roles, every blocking combined check PASS. */
    private void postcheckPair(PairRead post, List<Result> results, FgtPairChecks.Roles before) {
        var now = post.identity().roles();
        if (now.isEmpty() && !post.identity().pass()) throw new Stop("POSTCHECK_FAILED", 1, false);
        if (now.isEmpty() || !now.get().primaryDeviceId().equals(before.secondaryDeviceId())
                || !now.get().secondaryDeviceId().equals(before.primaryDeviceId()))
            throw new Stop("UNEXPECTED_ROLES", 1, false);
        for (Result r : results) if (r.blocking() && !"PASS".equals(r.status())) throw new Stop("POSTCHECK_FAILED", r.check(), false);
    }

    /** The counts of the pair's confirmation: per member, and whether each side was observed directly in the settled pass. */
    record PairConfirmation(boolean settled, long settledAt, int polls, int unreachableNewPrimary, int unreachableFormerPrimary,
            boolean newPrimaryDirect, boolean formerPrimaryDirect, UnsettledLog newPrimaryLog, UnsettledLog formerPrimaryLog) {}

    /** One member's read in a poll pass: its answering serial and its own HA status, or null when it could not be read. */
    private record PollRead(Optional<String> answering, HaStatus ha) {}

    private PairConfirmation confirmPair(Map<String, FgtFailoverJobExecutor.PairMember> byId, Map<Read, GateResolution.Known> approved,
            boolean movesOk, Map<String, Boolean> vdoms, FgtPairChecks.Roles before, long sentAt) throws InterruptedException {
        long budget = settings.confirmBudget().toNanos();
        int polls = 0, unreachableNew = 0, unreachableFormer = 0;
        boolean newSeen = false, formerSeen = false;
        UnsettledLog newLog = new UnsettledLog(), formerLog = new UnsettledLog();
        Pair pre = new Pair(before.primarySerial(), before.secondarySerial());
        while (true) {
            pause.sleep(settings.pollInterval());
            if (nanos.now() - sentAt > budget) {
                LOG.log(System.Logger.Level.INFO, "[FGT_FAILOVER_CONFIRM] run={0} pair=true settled=false polls={1} newPrimary={2} formerPrimary={3}",
                    runId, polls, newLog.last(), formerLog.last());
                return new PairConfirmation(false, 0, polls, unreachableNew, unreachableFormer, newSeen, formerSeen, newLog, formerLog);
            }
            polls++;
            // The former secondary first: it must itself answer as primary.
            PollRead formerSecondary = poll(byId.get(before.secondaryDeviceId()), approved,
                movesOk && Boolean.TRUE.equals(vdoms.get(before.secondaryDeviceId())));
            PollRead formerPrimary = poll(byId.get(before.primaryDeviceId()), approved,
                movesOk && Boolean.TRUE.equals(vdoms.get(before.primaryDeviceId())));
            if (formerSecondary == null) unreachableNew++;
            if (formerPrimary == null) unreachableFormer++;
            // Each address keeps its pinned unit: any other serial stops at once (also the floating-address hazard of §1).
            if (formerSecondary != null && formerSecondary.answering().isPresent()
                    && !formerSecondary.answering().get().equals(before.secondarySerial()))
                throw new Stop("MEMBER_IDENTITY_CHANGED", 1, false);
            if (formerPrimary != null && formerPrimary.answering().isPresent()
                    && !formerPrimary.answering().get().equals(before.primarySerial()))
                throw new Stop("MEMBER_IDENTITY_CHANGED", 1, false);
            // What each side showed on its own, for the measurement: never a confirmation by itself.
            newLog.pass(formerSecondary == null ? List.of(Unsettled.UNREACHABLE)
                : unsettled(formerSecondary.ha(), formerSecondary.answering(), pre, before.secondarySerial()));
            formerLog.pass(formerPrimary == null ? List.of(Unsettled.UNREACHABLE)
                : unsettled(formerPrimary.ha(), formerPrimary.answering(), pre, before.primarySerial()));
            if (formerSecondary != null)
                newSeen = newSeen || FgtFailoverExecutionJobExecutor.settled(formerSecondary.ha(), formerSecondary.answering(), pre);
            if (formerPrimary != null) formerSeen = formerSeen || FgtPairChecks.swappedView(formerPrimary.ha(), before);
            if (formerSecondary == null || formerPrimary == null) continue;
            boolean settled = FgtPairChecks.settled(formerSecondary.ha(), formerSecondary.answering(), formerPrimary.ha(),
                formerPrimary.answering(), before);
            if (settled)
                return new PairConfirmation(true, nanos.now(), polls, unreachableNew, unreachableFormer, true, true, newLog, formerLog);
        }
    }

    /** One fresh session to the member's own address: get system status and get system ha status; null when not read. */
    private PollRead poll(FgtFailoverJobExecutor.PairMember member, Map<Read, GateResolution.Known> approved, boolean global) {
        TransportSession session;
        try {
            session = reader.connect(member.deviceId(), member.credentialRef());
        } catch (FgtReader.Stop notYet) {
            return null;
        } catch (RuntimeException notYet) {
            com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime.rethrow(notYet);
            return null;
        }
        try {
            if (global) reader.move(session, FortiGatePlan.CONFIG_GLOBAL);
            Optional<String> answering = FortiGatePlan.parseStatus(reader.read(session, approved.get(Read.STATUS), Read.STATUS)
                .filter(o -> o.contains("Version:")).orElse(null)).serial();
            Optional<String> text = reader.read(session, approved.get(Read.HA_STATUS), Read.HA_STATUS);
            HaStatus ha = FgtFailoverChecks.parseHaStatus(text.orElse(null));
            reader.logShape(Read.HA_STATUS, text, text.isPresent() && !ha.recognised());
            if (global) reader.move(session, FortiGatePlan.END);
            return new PollRead(answering, ha);
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            throw new Stop("INTERRUPTED");
        } catch (RuntimeException dropped) {
            com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime.rethrow(dropped);
            return null;
        } finally {
            safeDisconnect(session);
        }
    }

    /** Check 11 of a pair: what the switch measured, observed directly on both members (derived values only). */
    private void recordPairMeasurement(WriteAnswer answer, Long settleSeconds, PairConfirmation confirmation, String verdict,
            String newPrimaryDeviceId) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("reason", "CONFIRMED".equals(verdict) ? "SWITCH_MEASURED" : "SWITCH_NOT_CONFIRMED");
        body.put("writeAnswer", answer.name());
        body.put("sessionDropped", answer.sessionDropped);
        body.put("settleSeconds", settleSeconds == null ? "UNKNOWN" : settleSeconds);
        body.put("polls", confirmation.polls());
        body.put("unreachablePolls", confirmation.unreachableNewPrimary() + confirmation.unreachableFormerPrimary());
        body.put("unreachablePollsNewPrimary", confirmation.unreachableNewPrimary());
        body.put("unreachablePollsFormerPrimary", confirmation.unreachableFormerPrimary());
        body.put("newPrimaryDirect", confirmation.newPrimaryDirect());
        body.put("formerPrimaryDirect", confirmation.formerPrimaryDirect());
        confirmation.newPrimaryLog().into(body, "NewPrimary");
        confirmation.formerPrimaryLog().into(body, "FormerPrimary");
        body.put("pollIntervalSeconds", settings.pollInterval().toSeconds());
        body.put("budgetSeconds", settings.confirmBudget().toSeconds());
        body.put("basis", FgtPairChecks.DIRECT_BASIS);
        String json;
        try { json = new com.fasterxml.jackson.databind.ObjectMapper().writeValueAsString(body); }
        catch (com.fasterxml.jackson.core.JsonProcessingException invalid) { throw new IllegalStateException("Derived projection unavailable"); }
        store.check(runId, "post", newPrimaryDeviceId, null, MEASUREMENT, "CONFIRMED".equals(verdict) ? "PASS" : "UNKNOWN", json);
        LOG.log(System.Logger.Level.INFO, "[FGT_FAILOVER_MEASURED] run={0} {1}", runId, json);
    }

    // ---- records ------------------------------------------------------------------------------------------------

    /** Evaluate and record one phase's checks (1-9 and the information check 10). */
    private List<Result> record(String phase, Observation o, Optional<String> recorded, Map<Read, String> refused,
            Optional<TrafficArpCheck.Previous> previous) {
        List<Result> evaluated = new ArrayList<>(FgtFailoverChecks.evaluate(o, recorded));
        TrafficArpCheck.Reading reading = o.traffic() == null ? TrafficArpCheck.Reading.NONE : o.traffic();
        TrafficArpCheck.Outcome traffic = TrafficArpCheck.evaluate(reading,
            reading.trafficBytesPerSecond() == null && reading.arpEntries() == null ? Optional.empty() : previous);
        evaluated.add(new Result(FgtFailoverChecks.TRAFFIC_ARP, traffic.status(), traffic.reason(), traffic.evidence()));
        List<Result> results = FgtFailoverJobExecutor.withGateReasons(evaluated, refused, reading.trafficScope() != null);
        for (Result result : results)
            store.check(runId, phase, deviceId, null, result.check(), result.status(),
                FgtFailoverJobExecutor.derived(FgtFailoverJobExecutor.withEnrolledRole(result)));
        return results;
    }

    /** The pre-check compares traffic with the unit's earlier readiness run; the post-check with this run's pre-check. */
    private Optional<TrafficArpCheck.Previous> previousReading(Observation pre, boolean prePhase) {
        if (prePhase) return TrafficArpCheck.previous(store, runId, FgtFailoverChecks.TRAFFIC_ARP);
        var r = pre.traffic();
        if (r == null || r.trafficBytesPerSecond() == null || r.arpEntries() == null) return Optional.empty();
        Map<String, Long> byVdom = null;
        if (r.arpByVdom() != null) {
            byVdom = new LinkedHashMap<>();
            for (var e : r.arpByVdom().entrySet()) if (e.getValue() != null) byVdom.put(e.getKey(), e.getValue().longValue());
        }
        return Optional.of(new TrafficArpCheck.Previous(r.trafficBytesPerSecond(), r.arpEntries(), byVdom));
    }

    /** Information check 11: the measured values the contract lists as UNKNOWN until the pilot (derived values only). */
    private void recordMeasurement(WriteAnswer answer, Long settleSeconds, Confirmation confirmation, String verdict) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("reason", "CONFIRMED".equals(verdict) ? "SWITCH_MEASURED" : "SWITCH_NOT_CONFIRMED");
        body.put("writeAnswer", answer.name());
        body.put("sessionDropped", answer.sessionDropped);
        body.put("settleSeconds", settleSeconds == null ? "UNKNOWN" : settleSeconds);
        body.put("polls", confirmation.polls());
        body.put("unreachablePolls", confirmation.unreachable());
        confirmation.log().into(body, "");
        body.put("pollIntervalSeconds", settings.pollInterval().toSeconds());
        body.put("budgetSeconds", settings.confirmBudget().toSeconds());
        body.put("basis", FgtFailoverChecks.BASIS);
        String json;
        try { json = new com.fasterxml.jackson.databind.ObjectMapper().writeValueAsString(body); }
        catch (com.fasterxml.jackson.core.JsonProcessingException invalid) { throw new IllegalStateException("Derived projection unavailable"); }
        store.check(runId, "post", deviceId, null, MEASUREMENT, "CONFIRMED".equals(verdict) ? "PASS" : "UNKNOWN", json);
        LOG.log(System.Logger.Level.INFO, "[FGT_FAILOVER_MEASURED] run={0} {1}", runId, json);
    }

    // ---- fences and state -----------------------------------------------------------------------------------------

    private GateResolution.Known writeGate() {
        try {
            var resolved = GateResolver.resolve(new CanonicalCommandKey(VENDOR, "fortigate", WRITE_SHELL, "SSH_EXEC", WRITE),
                Optional.of(ActionClass.CLASS_2_OPERATIONAL_STATE_CHANGE), gates);
            if (resolved instanceof GateResolution.Known known && WRITE_GATE.equals(known.gateId())
                    && known.actionClass() == ActionClass.CLASS_2_OPERATIONAL_STATE_CHANGE) return known;
        } catch (AmbiguousGateResolutionException ambiguous) {
            // falls through: an ambiguous write gate is no gate
        }
        throw new Stop("COMMAND_GATE_UNAVAILABLE");
    }

    private void requireMutationAdmission() {
        if (!mutationSwitch.enabled()) throw new Stop(FailoverMutationSwitch.DISABLED);
        String decision = store.mutationAdmission(runId, clusterRef, null, VENDOR, requestMembers, false, jobId, epoch);
        if (!"ADMITTED".equals(decision)) throw new Stop(decision == null ? "ADMISSION_UNAVAILABLE" : decision);
    }

    private void state(String state, String step) {
        state(state, step, null, null, null);
    }
    private void state(String state, String step, String outcome, String check, String message) {
        if (!store.workerState(runId, epoch, state, step, outcome, check, message)) throw new Stop("DISPATCH_OWNER_LOST");
    }

    /**
     * Before the write: FAILED_PRECHECK when a check refused, else FAILED, the code as the message. After the write the
     * repository records OUTCOME_UNKNOWN with an incident whatever is passed here (the code stays the message).
     */
    private void stop(Stop stopped) {
        String outcome = stopped.checkFailed ? "FAILED_PRECHECK" : "FAILED";
        String check = stopped.check == 0 ? null : FgtFailoverJobExecutor.checkName(stopped.check);
        store.workerState(runId, epoch, "STOPPED", "STOPPED", outcome, check, stopped.message == null ? stopped.code : stopped.message);
    }

    private void safeDisconnect(TransportSession session) {
        try { reader.disconnect(session); } catch (RuntimeException ignored) { /* a dropped session is already closed */ }
    }
}
