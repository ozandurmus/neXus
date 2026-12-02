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
import com.securityexpert.nexus.ui2.persistence.JooqCpFailoverRepository;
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

    FgtFailoverExecutionJobExecutor(JooqCpFailoverRepository store, DeviceRepository devices, JobLeaseRepository leases,
            JobStepAttemptRepository attempts, DeviceTransport ssh, GateRegistryPort gates, DevicePlatformFactsRepository platformFacts,
            FailoverMutationSwitch mutationSwitch, FgtFailoverExecutionSwitch executionSwitch, Settings settings,
            FgtFailoverJobExecutor.Pause pause, Duration commandPause, Nanos nanos) {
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
        if (!store.windowValid(runId)) throw new Stop("WINDOW_EXPIRED");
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

    /** One poll pass's verdict and the counts the run records. */
    record Confirmation(boolean settled, long settledAt, int polls, int unreachable) {}

    private Confirmation confirm(String credential, Map<Read, GateResolution.Known> approved, boolean global, Pair before, long sentAt)
            throws InterruptedException {
        long budget = settings.confirmBudget().toNanos();
        int polls = 0, unreachable = 0;
        while (true) {
            pause.sleep(settings.pollInterval());
            if (nanos.now() - sentAt > budget) return new Confirmation(false, 0, polls, unreachable);
            polls++;
            TransportSession session;
            try {
                session = reader.connect(credential);
            } catch (FgtReader.Stop notYet) {
                unreachable++;
                continue;
            } catch (RuntimeException notYet) {
                // The cluster address may not answer while the roles move: counted, polled again (lease loss still stops).
                com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime.rethrow(notYet);
                unreachable++;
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
                continue;
            } finally {
                safeDisconnect(session);
            }
            // The unit answering on the cluster address must be one of the two the pre-check saw: anything else stops.
            if (answering.isPresent() && !answering.get().equals(before.primary()) && !answering.get().equals(before.secondary()))
                throw new Stop("IDENTITY_MISMATCH", 1, false);
            if (settled(ha, answering, before)) return new Confirmation(true, nanos.now(), polls, unreachable);
        }
    }

    /** The former secondary answers and is primary, the former primary is secondary, both in-sync, health OK, mode a-p. */
    static boolean settled(HaStatus ha, Optional<String> answering, Pair before) {
        Optional<Pair> now = pair(ha);
        if (now.isEmpty() || answering.isEmpty() || !answering.get().equals(before.secondary())) return false;
        if (!now.get().primary().equals(before.secondary()) || !now.get().secondary().equals(before.primary())) return false;
        if (ha.health() == null || !ha.health().equalsIgnoreCase("OK") || !"A-P".equals(ha.mode())) return false;
        return Boolean.TRUE.equals(ha.inSync().get(before.primary())) && Boolean.TRUE.equals(ha.inSync().get(before.secondary()));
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
        store.workerState(runId, epoch, "STOPPED", "STOPPED", outcome, check, stopped.code);
    }

    private void safeDisconnect(TransportSession session) {
        try { reader.disconnect(session); } catch (RuntimeException ignored) { /* a dropped session is already closed */ }
    }
}
