package com.securityexpert.nexus.ui2.worker.inventory.nxosread;

import java.io.IOException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import com.securityexpert.nexus.ui2.capability.GateRegistryPort;
import com.securityexpert.nexus.ui2.capability.GateResolution;
import com.securityexpert.nexus.ui2.jobs.JobState;
import com.securityexpert.nexus.ui2.jobs.lease.JobLeaseRepository;
import com.securityexpert.nexus.ui2.jobs.stepattempt.JobStepAttemptRepository;
import com.securityexpert.nexus.ui2.jobs.switchread.NxosSwitchRead;
import com.securityexpert.nexus.ui2.jobs.switchread.NxosSwitchRead.Row;
import com.securityexpert.nexus.ui2.jobs.transport.ConnectResult;
import com.securityexpert.nexus.ui2.jobs.transport.ConnectSpec;
import com.securityexpert.nexus.ui2.jobs.transport.ConnectionTarget;
import com.securityexpert.nexus.ui2.jobs.transport.DeviceTransport;
import com.securityexpert.nexus.ui2.jobs.transport.ExecSpec;
import com.securityexpert.nexus.ui2.jobs.transport.LineSink;
import com.securityexpert.nexus.ui2.jobs.transport.StreamedInteractiveResult;
import com.securityexpert.nexus.ui2.jobs.transport.TransportSession;
import com.securityexpert.nexus.ui2.persistence.device.DeviceConfirmFacts;
import com.securityexpert.nexus.ui2.persistence.device.DeviceInventoryWriteRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRecord;
import com.securityexpert.nexus.ui2.persistence.device.inventory.DeviceInventoryRepository;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryContext;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryRun;
import com.securityexpert.nexus.ui2.persistence.device.switchread.SwitchReadRepository;
import com.securityexpert.nexus.ui2.platform.DeviceEnrollmentState;
import com.securityexpert.nexus.ui2.worker.confirm.IdentityMismatchEvaluator;
import com.securityexpert.nexus.ui2.worker.confirm.PresentedIdentity;
import com.securityexpert.nexus.ui2.worker.inventory.nxos.NxosAnswerText;
import com.securityexpert.nexus.ui2.worker.inventory.nxos.NxosDeviceParsers;
import com.securityexpert.nexus.ui2.worker.inventory.nxos.NxosHsrpBriefParser;
import com.securityexpert.nexus.ui2.worker.inventory.nxos.NxosRead;
import com.securityexpert.nexus.ui2.worker.inventory.nxos.NxosRoutingParsers;
import com.securityexpert.nexus.ui2.worker.transport.ssh.PersistedManagementEndpointTrustResolver;

/**
 * The two jobs of a Cisco NX-OS switch (PO 2026-12-24; docs/design/SWITCH_AND_ACI_REGULAR_READ_CONTRACT_2026_12_24.md sections
 * 3.1, 3.4 and 4.1), both started by hand:
 *
 * <ul>
 *   <li>the enrollment confirm ({@link #confirm}): N1 and N2; the chassis serial is the identity, the board id the second token.
 *       Without a readable chassis serial the device stays {@code DRAFT};</li>
 *   <li>the read ({@link #read}): the eight literals in issue order, one SSH session, each sent once, no enable, no terminal
 *       setting, no retry. N7 is not sent when N10 says HSRP is disabled: it is stored {@code NOT_APPLICABLE}. A row refused, empty, unreadable or timed out is "not read" and the next one is sent; a lost session
 *       leaves the rest {@code NOT_SENT}.</li>
 * </ul>
 *
 * <p>Each answer is held in memory only, parsed and dropped: no raw text reaches a table, a transcript or a log line. A later
 * contact with another serial or board id warns ({@code identity_mismatch_state OPEN}) and continues; the recorded baseline is
 * never replaced. Under the strict posture it stops.</p>
 */
public final class NxosSwitchJobExecutor {
    private static final java.util.logging.Logger LOG = java.util.logging.Logger.getLogger(NxosSwitchJobExecutor.class.getName());
    static final String ACTOR = "system:worker";

    private final JobLeaseRepository leases;
    private final JobStepAttemptRepository attempts;
    private final DeviceInventoryWriteRepository devices;
    private final DeviceTransport ssh;
    private final GateRegistryPort gates;
    private final DeviceInventoryRepository inventory;
    private final SwitchReadRepository reads;
    private final boolean strictIdentity;
    private final Clock clock;

    public NxosSwitchJobExecutor(JobLeaseRepository leases, JobStepAttemptRepository attempts, DeviceInventoryWriteRepository devices,
            DeviceTransport ssh, GateRegistryPort gates, DeviceInventoryRepository inventory, SwitchReadRepository reads,
            boolean strictIdentity, Clock clock) {
        this.leases = leases; this.attempts = attempts; this.devices = devices; this.ssh = ssh; this.gates = gates;
        this.inventory = inventory; this.reads = reads; this.strictIdentity = strictIdentity; this.clock = clock;
    }

    /** The job stops; nothing further is sent. */
    private static final class Abort extends RuntimeException {
        final JobState state; final String code;
        Abort(JobState state, String code) { super(code, null, false, false); this.state = state; this.code = code; }
    }

    /** The bounded in-memory holder of one answer; never logged, never stored. */
    private static final class Held implements LineSink {
        private final StringBuilder text = new StringBuilder();

        @Override public void line(String line) throws IOException {
            if (text.length() + line.length() + 1 > NxosAnswerText.MAX_CHARS) throw new IOException("OUTPUT_OVER_BOUND");
            if (text.length() > 0) text.append('\n');
            text.append(line);
        }

        String text() { return text.toString(); }
        void discard() { text.setLength(0); text.trimToSize(); }
    }

    /** How one command ended: the text when it completed, else a closed reason; {@code lost} ends the session. */
    private record Answer(String text, String reason, boolean sent, boolean lost) {}

    public void confirm(String jobId, long epoch, String deviceId, String host, int port, String credentialRef) {
        if (!eligible(deviceId, DeviceEnrollmentState.DRAFT, host, credentialRef)) {
            reject(jobId, epoch, "DEVICE_NOT_ELIGIBLE_AT_CLAIM_TIME");
            return;
        }
        if (NxosSwitchRead.CONFIRM_ROWS.stream().anyMatch(row -> NxosSwitchRead.gate(row, gates).isEmpty())) {
            reject(jobId, epoch, "NXOS_READ_GATE_NOT_KNOWN");
            return;
        }
        if (!leases.transitionState(jobId, epoch, JobState.CLAIMED, JobState.EXECUTING, ACTOR, "confirm_claim_to_executing")) return;
        TransportSession session = null;
        try {
            if (!attempts.findByJobAndStep(jobId, 0).isEmpty()) throw new Abort(JobState.OUTCOME_UNKNOWN, "PRIOR_ATTEMPT_NOT_REPLAYED");
            session = connect(host, port, credentialRef);
            NxosRead<NxosDeviceParsers.Version> version = null;
            NxosRead<NxosDeviceParsers.Chassis> chassis = null;
            int step = 0;
            for (Row row : NxosSwitchRead.CONFIRM_ROWS) {
                Answer answer = send(jobId, epoch, session, row, step++);
                if (answer.lost()) throw new Abort(JobState.FAILED, "SESSION_LOST");
                if (answer.text() == null) continue;
                if (row == Row.N1) version = NxosDeviceParsers.version(answer.text());
                else chassis = NxosDeviceParsers.inventory(answer.text());
            }
            if (chassis == null || !chassis.read()) {
                LOG.info("[NXOS_CONFIRM] inventory answer not understood: " + (chassis == null ? "NO_ANSWER" : chassis.notRead()));
                throw new Abort(JobState.FAILED, "CHASSIS_SERIAL_NOT_READ");
            }
            enroll(deviceId, chassis.value(), version != null && version.read() ? version.value() : null);
            finish(jobId, epoch, JobState.COMPLETED, "NXOS_SWITCH_CONFIRMED");
        } catch (Abort abort) {
            finish(jobId, epoch, abort.state, abort.code);
        } catch (Exception failure) {
            com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime.rethrow(failure);
            finish(jobId, epoch, JobState.OUTCOME_UNKNOWN, "NXOS_CONFIRM_OUTCOME_UNCERTAIN");
        } finally {
            if (session != null) ssh.disconnect(session);
        }
    }

    /** The observed tokens become the baseline when none exists; an existing one is kept and a difference is a warning. */
    private void enroll(String deviceId, NxosDeviceParsers.Chassis chassis, NxosDeviceParsers.Version version) {
        Optional<String> boardId = Optional.ofNullable(version).map(NxosDeviceParsers.Version::boardId);
        Optional<DeviceConfirmFacts> known = devices.findConfirmFacts(deviceId);
        Optional<String> recorded = known.flatMap(DeviceConfirmFacts::recordedIdentityPrimary);
        Optional<String> recordedSecondary = known.flatMap(DeviceConfirmFacts::recordedIdentitySecondary);
        boolean mismatch = false;
        if (recorded.isPresent()) {
            IdentityMismatchEvaluator.Decision decision = compare(recorded, recordedSecondary,
                    Optional.of(chassis.serial()), boardId);
            if (decision == IdentityMismatchEvaluator.Decision.REFUSE) throw new Abort(JobState.FAILED, "IDENTITY_MISMATCH");
            mismatch = decision == IdentityMismatchEvaluator.Decision.WARN_AND_CONTINUE;
        }
        Optional<String> model = chassis.model().known() ? Optional.of(chassis.model().value()) : Optional.empty();
        Optional<String> software = version != null && version.nxosVersion().known()
                ? Optional.of(version.nxosVersion().value()) : Optional.empty();
        // The host name is not stored (contract 6.1).
        DeviceConfirmFacts facts = new DeviceConfirmFacts(Optional.empty(), model, software, Optional.empty(),
                recorded.or(() -> Optional.of(chassis.serial())), recorded.isPresent() ? recordedSecondary : boardId,
                mismatch ? DeviceConfirmFacts.IDENTITY_MISMATCH_OPEN : DeviceConfirmFacts.IDENTITY_MISMATCH_NONE,
                mismatch ? Optional.of(chassis.serial()) : Optional.empty(), mismatch ? boardId : Optional.empty(),
                Optional.empty(), Optional.empty(), DeviceConfirmFacts.PEER_FOLLOW_NONE, Optional.empty());
        if (!devices.recordConfirmSuccess(deviceId, facts, ACTOR, "confirm_completed")) {
            throw new Abort(JobState.FAILED, "DEVICE_CONFIRM_WRITE_CONFLICT");
        }
    }

    /** A token that was not read is not compared; a board id recorded as absent is not compared either. */
    private IdentityMismatchEvaluator.Decision compare(Optional<String> recorded, Optional<String> recordedSecondary,
            Optional<String> serial, Optional<String> boardId) {
        boolean boardDiffers = recordedSecondary.isPresent() && boardId.isPresent() && !recordedSecondary.equals(boardId);
        if (boardDiffers) {
            return strictIdentity ? IdentityMismatchEvaluator.Decision.REFUSE
                    : IdentityMismatchEvaluator.Decision.WARN_AND_CONTINUE;
        }
        if (serial.isEmpty()) return IdentityMismatchEvaluator.evaluateWithoutPresentedIdentity(strictIdentity);
        return IdentityMismatchEvaluator.evaluate(recorded.map(value -> new PresentedIdentity(value, recordedSecondary)),
                new PresentedIdentity(serial.get(), boardId), strictIdentity);
    }

    public void read(String jobId, long epoch, String deviceId, String host, int port, String credentialRef) {
        if (!eligible(deviceId, DeviceEnrollmentState.ENROLLED, host, credentialRef)) {
            reject(jobId, epoch, "DEVICE_NOT_ELIGIBLE_AT_CLAIM_TIME");
            return;
        }
        // All eight gates before any session: a partly approved set is not a shorter read.
        for (Row row : Row.values()) {
            if (NxosSwitchRead.gate(row, gates).isEmpty()) {
                reject(jobId, epoch, "NXOS_READ_GATE_NOT_KNOWN");
                return;
            }
        }
        if (!leases.transitionState(jobId, epoch, JobState.CLAIMED, JobState.EXECUTING, ACTOR, "nxos_switch_read_start")) return;
        ReadState state = new ReadState(clock.instant());
        TransportSession session = null;
        JobState end = JobState.COMPLETED;
        String reason = null;
        try {
            if (!attempts.findByJobAndStep(jobId, 0).isEmpty()) throw new Abort(JobState.OUTCOME_UNKNOWN, "PRIOR_ATTEMPT_NOT_REPLAYED");
            session = connect(host, port, credentialRef);
            sendRows(jobId, epoch, deviceId, session, state);
        } catch (Abort abort) {
            end = abort.state;
            reason = abort.code;
        } catch (Exception failure) {
            com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime.rethrow(failure);
            end = JobState.OUTCOME_UNKNOWN;
            reason = "NXOS_READ_OUTCOME_UNCERTAIN";
        } finally {
            if (session != null) ssh.disconnect(session);
        }
        // A replayed claim sends nothing and knows nothing about the earlier attempt: no run is written for it.
        if ("PRIOR_ATTEMPT_NOT_REPLAYED".equals(reason)) {
            finish(jobId, epoch, end, reason);
            return;
        }
        try {
            String runState = store(jobId, deviceId, state, reason);
            if (reason == null) {
                end = SwitchReadRepository.STATE_FAILED.equals(runState) ? JobState.FAILED : JobState.COMPLETED;
                reason = switch (runState) {
                    case SwitchReadRepository.STATE_COMPLETE -> "NXOS_READ_COMPLETE";
                    case SwitchReadRepository.STATE_PARTIAL -> "NXOS_READ_PARTIAL";
                    default -> "NXOS_READ_NOTHING_READ";
                };
            }
        } catch (RuntimeException notStored) {
            com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime.rethrow(notStored);
            end = JobState.FAILED;
            reason = "NXOS_READ_NOT_RECORDED";
        }
        finish(jobId, epoch, end, reason);
    }

    /** What one read has collected so far. */
    private static final class ReadState {
        final Instant startedAt;
        final NxosSwitchFacts facts = new NxosSwitchFacts();
        final List<SwitchReadRepository.RowOutcome> rows = new ArrayList<>();
        ReadState(Instant startedAt) { this.startedAt = startedAt; }
    }

    private void sendRows(String jobId, long epoch, String deviceId, TransportSession session, ReadState state) {
        Optional<String> boardId = Optional.empty();
        Optional<String> model = Optional.empty();
        Optional<String> software = Optional.empty();
        int step = 0;
        for (Row row : Row.values()) {
            // N10 is sent before N7: a switch whose answer says HSRP is disabled refuses the HSRP command.
            if (row == Row.N7 && state.facts.hsrpDisabled()) {
                state.rows.add(NxosSwitchFacts.outcome(row.name(), SwitchReadRepository.ROW_NOT_APPLICABLE, "FEATURE_DISABLED",
                        null, clock.instant()));
                continue;
            }
            Answer answer = send(jobId, epoch, session, row, step++);
            if (!answer.sent()) throw new Abort(JobState.FAILED, "SESSION_LOST");
            NxosSwitchFacts.Counted counted = null;
            String notRead = answer.reason();
            Optional<String> serial = Optional.empty();
            if (answer.text() != null) {
                NxosRead<?> read = switch (row) {
                    case N1 -> NxosDeviceParsers.version(answer.text());
                    case N2 -> NxosDeviceParsers.inventory(answer.text());
                    case N10 -> NxosDeviceParsers.features(answer.text());
                    case N3 -> NxosDeviceParsers.vdcs(answer.text());
                    case N4 -> NxosRoutingParsers.vrfs(answer.text());
                    case N5 -> NxosRoutingParsers.interfaces(answer.text());
                    case N6 -> NxosRoutingParsers.routes(answer.text());
                    case N7 -> NxosHsrpBriefParser.parse(answer.text());
                };
                if (!read.read()) {
                    notRead = read.notRead().name();
                } else if (read.value() instanceof NxosDeviceParsers.Version version) {
                    boardId = Optional.of(version.boardId());
                    if (version.nxosVersion().known()) software = Optional.of(version.nxosVersion().value());
                    counted = new NxosSwitchFacts.Counted(1, 0);
                } else if (read.value() instanceof NxosDeviceParsers.Chassis chassis) {
                    serial = Optional.of(chassis.serial());
                    if (chassis.model().known()) model = Optional.of(chassis.model().value());
                    counted = new NxosSwitchFacts.Counted(1, 0);
                } else if (read.value() instanceof NxosDeviceParsers.Features features) {
                    counted = state.facts.features(features);
                } else if (read.value() instanceof NxosDeviceParsers.Vdcs vdcs) {
                    counted = state.facts.vdcs(vdcs);
                } else if (read.value() instanceof NxosRoutingParsers.Vrfs vrfs) {
                    counted = state.facts.vrfs(vrfs);
                } else if (read.value() instanceof NxosRoutingParsers.Interfaces interfaces) {
                    counted = state.facts.interfaces(interfaces);
                } else if (read.value() instanceof NxosRoutingParsers.Routes routes) {
                    counted = state.facts.routes(routes);
                } else if (read.value() instanceof NxosHsrpBriefParser.Groups groups) {
                    counted = state.facts.hsrp(groups);
                }
            }
            state.rows.add(NxosSwitchFacts.outcome(row.name(), counted == null ? SwitchReadRepository.ROW_NOT_READ
                    : SwitchReadRepository.ROW_OK, counted == null ? notRead : counted.reason(), counted, clock.instant()));
            if (answer.lost()) throw new Abort(JobState.FAILED, "SESSION_LOST");
            // Identity is read first: judged right after N2, before anything else is read.
            if (row == Row.N2) {
                checkIdentity(deviceId, serial, boardId);
                devices.refreshObservedFacts(deviceId, Optional.empty(), model, software, ACTOR, "nxos_switch_read");
            }
        }
    }

    private void checkIdentity(String deviceId, Optional<String> serial, Optional<String> boardId) {
        Optional<DeviceConfirmFacts> known = devices.findConfirmFacts(deviceId);
        Optional<String> recorded = known.flatMap(DeviceConfirmFacts::recordedIdentityPrimary);
        if (recorded.isEmpty()) return;
        IdentityMismatchEvaluator.Decision decision = compare(recorded,
                known.flatMap(DeviceConfirmFacts::recordedIdentitySecondary), serial, boardId);
        boolean differs = decision == IdentityMismatchEvaluator.Decision.WARN_AND_CONTINUE
                || (decision == IdentityMismatchEvaluator.Decision.REFUSE && serial.isPresent());
        if (differs) devices.recordIdentityMismatch(deviceId, serial, boardId, ACTOR, "nxos_switch_identity_mismatch");
        if (decision == IdentityMismatchEvaluator.Decision.REFUSE) {
            throw new Abort(JobState.FAILED, differs ? "IDENTITY_MISMATCH" : "IDENTITY_NOT_VERIFIED");
        }
    }

    /** Writes the run, every row's outcome and what was read; returns the run state. */
    private String store(String jobId, String deviceId, ReadState state, String stopReason) {
        Instant now = clock.instant();
        // Under the strict posture nothing read from an unverified switch is kept.
        boolean refused = "IDENTITY_MISMATCH".equals(stopReason) || "IDENTITY_NOT_VERIFIED".equals(stopReason);
        List<SwitchReadRepository.RowOutcome> rows = new ArrayList<>();
        for (Row row : Row.values()) {
            Optional<SwitchReadRepository.RowOutcome> done = state.rows.stream().filter(o -> o.rowId().equals(row.name())).findFirst();
            if (done.isPresent() && !refused) rows.add(done.get());
            else if (done.isPresent()) rows.add(NxosSwitchFacts.outcome(row.name(), SwitchReadRepository.ROW_NOT_READ, stopReason,
                    null, now));
            else rows.add(NxosSwitchFacts.outcome(row.name(), SwitchReadRepository.ROW_NOT_SENT,
                    stopReason == null ? "NOT_SENT" : stopReason, null, now));
        }
        long ok = rows.stream().filter(o -> SwitchReadRepository.ROW_OK.equals(o.outcome())
                || SwitchReadRepository.ROW_NOT_APPLICABLE.equals(o.outcome())).count();
        String runState = ok == rows.size() ? SwitchReadRepository.STATE_COMPLETE
                : ok == 0 ? SwitchReadRepository.STATE_FAILED : SwitchReadRepository.STATE_PARTIAL;
        NxosSwitchFacts facts = refused ? new NxosSwitchFacts() : state.facts;
        List<InventoryContext> contexts = facts.contexts();
        Optional<String> inventoryRunId = Optional.empty();
        if (!contexts.isEmpty()) {
            String runId = UUID.randomUUID().toString();
            inventory.recordRun(new InventoryRun(runId, deviceId, jobId, now, contexts.size(), contexts, List.of()), ACTOR,
                    "nxos_switch_read");
            inventoryRunId = Optional.of(runId);
        }
        reads.save(new SwitchReadRepository.Run(UUID.randomUUID().toString(), deviceId, jobId, inventoryRunId, state.startedAt, now,
                runState, rows, facts.vrfs, facts.features, facts.vdcs, facts.hsrpGroups, facts.routeDetails), ACTOR,
                "nxos_switch_read");
        return runState;
    }

    private boolean eligible(String deviceId, DeviceEnrollmentState required, String host, String credentialRef) {
        Optional<DeviceRecord> device = devices.find(deviceId);
        return host != null && credentialRef != null && device.isPresent() && !device.get().disabled()
                && NxosSwitchRead.VENDOR.equals(device.get().vendorHint()) && device.get().enrollmentState() == required
                && devices.findEndpointByDeviceId(deviceId).filter(e -> "ssh_exec".equals(e.transportKind())).isPresent();
    }

    private TransportSession connect(String host, int port, String credentialRef) {
        ConnectResult connected = ssh.connect(new ConnectionTarget(UUID.randomUUID().toString(), host, port),
                new ConnectSpec(credentialRef, PersistedManagementEndpointTrustResolver.scopeRef(host, port), Optional.empty()),
                Duration.ofSeconds(30));
        if (connected instanceof ConnectResult.Authenticated authenticated) return authenticated.session();
        throw new Abort(JobState.FAILED, connectReason(connected));
    }

    /** One closed code; the transport's own text is never passed on, so no address or user reaches the job. */
    public static String connectReason(ConnectResult result) {
        return switch (result) {
            case ConnectResult.HostKeyRejected rejected -> switch (rejected.reason()) {
                case "TRUST_ENTRY_MISSING" -> "TRUST_ENTRY_MISSING";
                case "TRUST_ENROLLMENT_FAILED" -> "HOST_KEY_NOT_RECORDED";
                default -> rejected.reason().toLowerCase(java.util.Locale.ROOT).startsWith("host_key_mismatch")
                        ? "HOST_KEY_MISMATCH" : "HOST_KEY_REJECTED";
            };
            case ConnectResult.AuthenticationFailed failed ->
                    "AUTH_FAILED".equals(failed.reason()) ? "AUTH_FAILED" : "CONNECTION_FAILED";
            case ConnectResult.TimedOut timedOut ->
                    "TCP_CONNECT_FAILED".equals(timedOut.reason()) ? "TCP_CONNECT_FAILED" : "SSH_CONNECT_TIMEOUT";
            case ConnectResult.ConnectionClosed closed -> closed.reason();
            case ConnectResult.Authenticated ignored -> "CONNECTION_FAILED";
        };
    }

    /** One command: gate again, ledger, one send. The answer is returned in memory only. */
    private Answer send(String jobId, long epoch, TransportSession session, Row row, int step) {
        GateResolution.Known gate = NxosSwitchRead.gate(row, gates)
                .orElseThrow(() -> new Abort(JobState.FAILED, "NXOS_READ_GATE_NOT_KNOWN"));
        if (!attempts.findByJobAndStep(jobId, step).isEmpty()) throw new Abort(JobState.OUTCOME_UNKNOWN, "PRIOR_ATTEMPT_NOT_REPLAYED");
        String attempt = attempts.insertPreContact(jobId, epoch, step, gate.gateId(), "read", 1);
        if (attempt == null || !attempts.markBoundaryCrossed(attempt, epoch)) {
            throw new Abort(JobState.OUTCOME_UNKNOWN, "PRE_CONTACT_UNCERTAIN");
        }
        Held held = new Held();
        try {
            StreamedInteractiveResult result = ssh.execInteractiveStreaming(session, new ExecSpec(row.literal()),
                    Duration.ofSeconds(gate.timeoutS()), NxosSwitchRead.PAGER_MARKER, held);
            if (result == null) result = new StreamedInteractiveResult(StreamedInteractiveResult.Kind.NOT_SENT, 0, 0, 0);
            Answer answer = switch (result.kind()) {
                case COMPLETED -> new Answer(held.text(), null, true, false);
                case CLI_ERROR -> new Answer(null, "COMMAND_REFUSED", true, false);
                case TIMED_OUT -> new Answer(null, "TIMED_OUT", true, false);
                case SINK_ABORTED -> new Answer(null, "OVER_LIMIT", true, false);
                case SESSION_LOST -> new Answer(null, "SESSION_LOST", true, true);
                case NOT_SENT -> new Answer(null, "NOT_SENT", false, true);
            };
            boolean completed = answer.text() != null;
            if (!attempts.writeOutcome(attempt, epoch, completed ? "MATCHED" : "EXPECTATION_UNMET",
                    completed ? null : answer.reason(), completed, result.bytes(), result.lines(), null)) {
                throw new Abort(JobState.OUTCOME_UNKNOWN, "ATTEMPT_RECORD_FAILED");
            }
            return answer;
        } finally {
            held.discard();
        }
    }

    private void reject(String jobId, long epoch, String code) {
        leases.transitionState(jobId, epoch, JobState.CLAIMED, JobState.REJECTED, ACTOR, "nxos_switch_claim_check", code);
    }

    private void finish(String jobId, long epoch, JobState state, String reason) {
        leases.transitionState(jobId, epoch, JobState.EXECUTING, state, ACTOR, "nxos_switch_finished", reason);
    }
}
