package com.securityexpert.nexus.ui2.worker.inventory.routerread;

import java.io.IOException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.function.Consumer;

import com.securityexpert.nexus.ui2.capability.GateRegistryPort;
import com.securityexpert.nexus.ui2.capability.GateResolution;
import com.securityexpert.nexus.ui2.jobs.JobState;
import com.securityexpert.nexus.ui2.jobs.diagnostic.ClosedConnection;
import com.securityexpert.nexus.ui2.jobs.diagnostic.F5LoginQuestion;
import com.securityexpert.nexus.ui2.jobs.diagnostic.RouterCommandTrial;
import com.securityexpert.nexus.ui2.jobs.diagnostic.RouterCommandTrial.Row;
import com.securityexpert.nexus.ui2.jobs.lease.JobLeaseRepository;
import com.securityexpert.nexus.ui2.jobs.routerread.CiscoRouterRead;
import com.securityexpert.nexus.ui2.jobs.stepattempt.JobStepAttemptRepository;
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
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryRun;
import com.securityexpert.nexus.ui2.persistence.device.switchread.RouterLoginHold;
import com.securityexpert.nexus.ui2.persistence.device.switchread.SwitchReadRepository;
import com.securityexpert.nexus.ui2.platform.DeviceEnrollmentState;
import com.securityexpert.nexus.ui2.worker.confirm.IdentityMismatchEvaluator;
import com.securityexpert.nexus.ui2.worker.confirm.PresentedIdentity;
import com.securityexpert.nexus.ui2.worker.inventory.ciscorouter.RouterAnswer;
import com.securityexpert.nexus.ui2.worker.inventory.ciscorouter.RouterGatewayParsers;
import com.securityexpert.nexus.ui2.worker.inventory.ciscorouter.RouterIdentityParsers;
import com.securityexpert.nexus.ui2.worker.inventory.ciscorouter.RouterInterfaceParser;
import com.securityexpert.nexus.ui2.worker.inventory.ciscorouter.RouterKind;
import com.securityexpert.nexus.ui2.worker.inventory.ciscorouter.RouterRouteParser;
import com.securityexpert.nexus.ui2.worker.inventory.ciscorouter.RouterSizeCounts;
import com.securityexpert.nexus.ui2.worker.inventory.nxosread.NxosSwitchJobExecutor;
import com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime;
import com.securityexpert.nexus.ui2.worker.transport.ssh.PersistedManagementEndpointTrustResolver;
import com.securityexpert.nexus.ui2.worker.transport.ssh.SshExecTransport;

/**
 * The read of one Cisco IOS XR or IOS router (PO_DECISION_RECORD_2026_12_26_ROUTER_READ_COMMANDS.md), started by hand or
 * by the daily schedule:
 *
 * <ul>
 *   <li>one SSH session and one login attempt per job, ledgered as step 0; the transport given here sends the credential once
 *       and refuses a changed host key before it. A job queued before another router of the kind was refused does not log
 *       in. A connection the router closes before the password was sent is opened once more after 10 seconds, ledgered as
 *       attempt 2 of step 0 (decision addendum);</li>
 *   <li>a {@code show version} answer that names the other kind ends the job with nothing further sent; a {@code DRAFT}
 *       router's kind is corrected to it, an {@code ENROLLED} one never changes;</li>
 *   <li>the approved literals of the kind in order, each sent once: no {@code enable}, no terminal setting, no retry. The
 *       guarded route literals are sent only under the size guard of contract section 5;</li>
 *   <li>identity is judged right after the inventory answer. On a {@code DRAFT} router (the confirm job) the chassis serial
 *       becomes the baseline; without exactly one it stays {@code DRAFT} and nothing else is asked. A later difference opens
 *       the identity warning and, unless the posture is strict, continues;</li>
 *   <li>a route answer that is not complete, or differs from its size row by more than 2%, is not read.</li>
 * </ul>
 *
 * <p>Each answer is held in memory only, parsed and dropped: no raw text reaches a table, a transcript or a log line.</p>
 */
public final class CiscoRouterReadJobExecutor {
    static final String ACTOR = "system:worker";
    static final String HOLD = "ROUTER_LOGIN_HOLD";
    private static final String AUTH_FAILED = "AUTH_FAILED";
    private static final String GATE_NOT_KNOWN = "CISCO_ROUTER_READ_GATE_NOT_KNOWN";
    private static final String SERIAL_NOT_READ = "CHASSIS_SERIAL_NOT_READ";
    private static final String NOT_READABLE = "ANSWER_NOT_READABLE";
    private static final String ACTION = "cisco_router_read";
    static final String KIND_CORRECTED = "ROUTER_KIND_CORRECTED";
    static final String KIND_DIFFERS = "ROUTER_KIND_DIFFERS";
    static final Duration RECONNECT_PAUSE = Duration.ofSeconds(10);

    private final JobLeaseRepository leases;
    private final JobStepAttemptRepository attempts;
    private final DeviceInventoryWriteRepository devices;
    private final DeviceTransport ssh;
    private final GateRegistryPort gates;
    private final DeviceInventoryRepository inventory;
    private final SwitchReadRepository reads;
    private final RouterLoginHold hold;
    private final boolean strictIdentity;
    private final Clock clock;
    private final Consumer<Duration> pause;

    /** {@code ssh} must send the credential once per connect and must refuse a changed host key. */
    public CiscoRouterReadJobExecutor(JobLeaseRepository leases, JobStepAttemptRepository attempts,
            DeviceInventoryWriteRepository devices, DeviceTransport ssh, GateRegistryPort gates,
            DeviceInventoryRepository inventory, SwitchReadRepository reads, RouterLoginHold hold, boolean strictIdentity,
            Clock clock) {
        this(leases, attempts, devices, ssh, gates, inventory, reads, hold, strictIdentity, clock,
                CiscoRouterReadJobExecutor::sleep);
    }

    CiscoRouterReadJobExecutor(JobLeaseRepository leases, JobStepAttemptRepository attempts,
            DeviceInventoryWriteRepository devices, DeviceTransport ssh, GateRegistryPort gates,
            DeviceInventoryRepository inventory, SwitchReadRepository reads, RouterLoginHold hold, boolean strictIdentity,
            Clock clock, Consumer<Duration> pause) {
        this.pause = pause;
        this.leases = leases; this.attempts = attempts; this.devices = devices; this.ssh = ssh; this.gates = gates;
        this.inventory = inventory; this.reads = reads; this.hold = hold; this.strictIdentity = strictIdentity;
        this.clock = clock;
    }

    private static void sleep(Duration duration) {
        try {
            Thread.sleep(duration.toMillis());
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            throw new Abort(JobState.FAILED, "RECONNECT_INTERRUPTED");
        }
    }

    /** The job stops; nothing further is sent. */
    private static final class Abort extends RuntimeException {
        private static final long serialVersionUID = 1L;
        final JobState state; final String code;
        Abort(JobState state, String code) { super(code, null, false, false); this.state = state; this.code = code; }
    }

    /** The bounded in-memory holder of one answer; never logged, never stored. */
    private static final class Held implements LineSink {
        private final StringBuilder text = new StringBuilder();

        @Override public void line(String line) throws IOException {
            if (text.length() + line.length() + 1 > RouterCommandTrial.RESPONSE_CAP_CHARS) {
                throw new IOException("OUTPUT_OVER_BOUND");
            }
            if (text.length() > 0) text.append('\n');
            text.append(line);
        }

        String text() { return text.toString(); }
        void discard() { text.setLength(0); text.trimToSize(); }
    }

    /** What one run has done so far. */
    private static final class Run {
        final Instant startedAt;
        final CiscoRouterFacts facts;
        boolean enrolled;
        /** The other vendor kind the first answer named, else null. */
        String namedOtherVendor;
        Run(Instant startedAt, CiscoRouterFacts facts) { this.startedAt = startedAt; this.facts = facts; }
    }

    /** The confirm of a {@code DRAFT} router: the whole read, whose chassis serial becomes the baseline. */
    public void confirm(String jobId, long epoch, String deviceId, String host, int port, String credentialRef) {
        execute(jobId, epoch, deviceId, host, port, credentialRef, true);
    }

    /** The read of an enrolled router. */
    public void read(String jobId, long epoch, String deviceId, String host, int port, String credentialRef) {
        execute(jobId, epoch, deviceId, host, port, credentialRef, false);
    }

    private void execute(String jobId, long epoch, String deviceId, String host, int port, String credentialRef,
            boolean confirm) {
        DeviceEnrollmentState required = confirm ? DeviceEnrollmentState.DRAFT : DeviceEnrollmentState.ENROLLED;
        Optional<DeviceRecord> device = devices.find(deviceId);
        if (host == null || credentialRef == null || device.isEmpty() || device.get().disabled()
                || !CiscoRouterRead.VENDORS.contains(device.get().vendorHint()) || device.get().enrollmentState() != required
                || devices.findEndpointByDeviceId(deviceId).filter(e -> "ssh_exec".equals(e.transportKind())).isEmpty()) {
            reject(jobId, epoch, "DEVICE_NOT_ELIGIBLE_AT_CLAIM_TIME");
            return;
        }
        String vendor = device.get().vendorHint();
        List<Row> rows = RouterCommandTrial.rows(vendor);
        // Every gate of the kind before any session: a partly approved set is not a shorter read.
        if (rows.isEmpty() || rows.stream().anyMatch(row -> CiscoRouterRead.gate(row, gates).isEmpty())) {
            reject(jobId, epoch, GATE_NOT_KNOWN);
            return;
        }
        if (hold.refusedSinceSubmitted(jobId)) {
            reject(jobId, epoch, HOLD);
            return;
        }
        if (!leases.transitionState(jobId, epoch, JobState.CLAIMED, JobState.EXECUTING, ACTOR, "cisco_router_read_start")) return;
        Run run = new Run(clock.instant(), new CiscoRouterFacts(vendor));
        TransportSession session = null;
        JobState end = JobState.COMPLETED;
        String reason = null;
        try {
            if (!attempts.findByJobAndStep(jobId, 0).isEmpty()) throw new Abort(JobState.OUTCOME_UNKNOWN, "PRIOR_ATTEMPT_NOT_REPLAYED");
            session = login(jobId, epoch, rows.get(0), host, port, credentialRef);
            sendRows(jobId, epoch, deviceId, session, rows, run, confirm);
        } catch (Abort abort) {
            end = abort.state;
            reason = abort.code;
        } catch (Exception failure) {
            EndpointRuntime.rethrow(failure);
            end = JobState.OUTCOME_UNKNOWN;
            reason = "CISCO_ROUTER_READ_OUTCOME_UNCERTAIN";
        } finally {
            if (session != null) ssh.disconnect(session);
        }
        // A replayed claim sends nothing and knows nothing about the earlier attempt; a router that stays DRAFT has no read.
        if ("PRIOR_ATTEMPT_NOT_REPLAYED".equals(reason) || (confirm && !run.enrolled)) {
            finish(jobId, epoch, end, reason == null ? SERIAL_NOT_READ : reason);
            return;
        }
        try {
            String runState = store(jobId, deviceId, run, reason);
            if (reason == null) {
                end = SwitchReadRepository.STATE_FAILED.equals(runState) ? JobState.FAILED : JobState.COMPLETED;
                reason = switch (runState) {
                    case SwitchReadRepository.STATE_COMPLETE -> "CISCO_ROUTER_READ_COMPLETE";
                    case SwitchReadRepository.STATE_PARTIAL -> "CISCO_ROUTER_READ_PARTIAL";
                    default -> "CISCO_ROUTER_READ_NOTHING_READ";
                };
            }
        } catch (RuntimeException notStored) {
            EndpointRuntime.rethrow(notStored);
            end = JobState.FAILED;
            reason = "CISCO_ROUTER_READ_NOT_RECORDED";
        }
        finish(jobId, epoch, end, reason);
    }

    /**
     * Step 0 is the login: recorded before the contact, so a reclaimed job never logs in a second time. Only a connection
     * closed before the password was sent is opened once more, as its own ledgered attempt of the step.
     */
    private TransportSession login(String jobId, long epoch, Row first, String host, int port, String credentialRef) {
        String attempt = preContact(jobId, epoch, 0, 1, resolve(first));
        ConnectResult connected = connect(host, port, credentialRef);
        if (closedBeforePassword(connected)) {
            writeOutcome(attempt, epoch, false, connected.withLedgerNote(NxosSwitchJobExecutor.connectReason(connected)),
                    null, null);
            pause.accept(RECONNECT_PAUSE);
            if (hold.refusedSinceSubmitted(jobId)) throw new Abort(JobState.FAILED, HOLD);
            attempt = preContact(jobId, epoch, 0, 2, resolve(first));
            connected = connect(host, port, credentialRef);
        }
        if (!(connected instanceof ConnectResult.Authenticated authenticated)) {
            boolean classed = connected instanceof ConnectResult.AuthenticationFailed failed
                    && SshExecTransport.isLoginRefusalClass(failed.reason());
            String reason = classed ? ((ConnectResult.AuthenticationFailed) connected).reason()
                    : NxosSwitchJobExecutor.connectReason(connected);
            writeOutcome(attempt, epoch, false, connected.withLedgerNote(reason), null, null);
            // AUTH_FAILED is the one code that holds the kind; a question before the password was sent is not a refusal.
            if (classed && reason.startsWith(AUTH_FAILED)) throw new Abort(JobState.FAILED, AUTH_FAILED);
            throw new Abort(JobState.FAILED,
                    reason.startsWith("NEGOTIATION") ? "SSH_NEGOTIATION_FAILED" : F5LoginQuestion.jobReason(reason));
        }
        try {
            writeOutcome(attempt, epoch, true, null, null, null);
        } catch (Abort notRecorded) {
            ssh.disconnect(authenticated.session());
            throw notRecorded;
        }
        return authenticated.session();
    }

    private ConnectResult connect(String host, int port, String credentialRef) {
        return ssh.connect(new ConnectionTarget(UUID.randomUUID().toString(), host, port),
                new ConnectSpec(credentialRef, PersistedManagementEndpointTrustResolver.scopeRef(host, port), Optional.empty()),
                Duration.ofSeconds(30));
    }

    private static boolean closedBeforePassword(ConnectResult connected) {
        if (!(connected instanceof ConnectResult.ConnectionClosed)) return false;
        String reason = NxosSwitchJobExecutor.connectReason(connected);
        return ClosedConnection.BEFORE_LOGIN.equals(reason) || ClosedConnection.BEFORE_PASSWORD.equals(reason);
    }

    private void sendRows(String jobId, long epoch, String deviceId, TransportSession session, List<Row> rows, Run run,
            boolean confirm) {
        long started = clock.millis();
        int step = 1;
        for (Row row : rows) {
            long left = RouterCommandTrial.RUN_CEILING_MS - (clock.millis() - started);
            if (left < 1000L) throw new Abort(JobState.FAILED, "RUN_CEILING_REACHED");
            Optional<String> guarded = sizeGuard(row, run.facts);
            if (guarded.isPresent()) {
                run.facts.failed(row, guarded.get());
                continue;
            }
            send(jobId, epoch, session, row, step++, left, run);
            if (run.namedOtherVendor != null) otherKind(deviceId, row.vendor(), run.namedOtherVendor, confirm);
            // Identity is read first: judged right after the inventory answer, before anything else is asked.
            if (row == run.facts.identityRow()) identity(deviceId, run, confirm);
        }
    }

    /** The first answer named the other kind: nothing further is sent. Only a {@code DRAFT} router changes its kind. */
    private void otherKind(String deviceId, String vendor, String named, boolean confirm) {
        boolean corrected = confirm
                && devices.correctDraftRouterKind(deviceId, vendor, named, ACTOR, "cisco_router_kind_corrected");
        throw new Abort(JobState.FAILED, corrected ? KIND_CORRECTED : KIND_DIFFERS);
    }

    /** Contract section 5: a size not known or not readable, or above the limit, and the route literal is not sent. */
    private static Optional<String> sizeGuard(Row row, CiscoRouterFacts facts) {
        Optional<Row> sizeRow = row.sizeRow();
        if (sizeRow.isEmpty()) return Optional.empty();
        Long count = facts.sizeOf(sizeRow.get()).map(c -> row == Row.IO7 ? c.tables() : c.routes()).orElse(null);
        if (count == null) return Optional.of("SIZE_UNKNOWN");
        return count > row.sizeLimit() ? Optional.of("TABLE_TOO_LARGE") : Optional.empty();
    }

    /** One command: gate again, ledger, one send, parse, discard. A lost session ends the job. */
    private void send(String jobId, long epoch, TransportSession session, Row row, int step, long leftMs, Run run) {
        CiscoRouterFacts facts = run.facts;
        GateResolution.Known gate = resolve(row);
        if (!attempts.findByJobAndStep(jobId, step).isEmpty()) throw new Abort(JobState.OUTCOME_UNKNOWN, "PRIOR_ATTEMPT_NOT_REPLAYED");
        String attempt = preContact(jobId, epoch, step, 1, gate);
        Held held = new Held();
        try {
            StreamedInteractiveResult result = ssh.execInteractiveStreaming(session, new ExecSpec(row.literal()),
                    Duration.ofMillis(Math.min(gate.timeoutS() * 1000L, leftMs)), RouterCommandTrial.PAGER_MARKER, held);
            if (result == null) result = new StreamedInteractiveResult(StreamedInteractiveResult.Kind.NOT_SENT, 0, 0, 0);
            String notSent = switch (result.kind()) {
                case COMPLETED -> null;
                case CLI_ERROR -> "COMMAND_REFUSED";
                case TIMED_OUT -> "TIMED_OUT";
                case SINK_ABORTED -> "OVER_LIMIT";
                case SESSION_LOST, NOT_SENT -> "SESSION_LOST";
            };
            writeOutcome(attempt, epoch, notSent == null, notSent, result.bytes(), result.lines());
            if (notSent != null) {
                facts.failed(row, notSent);
            } else {
                if (row == Row.XR1 || row == Row.IO1) run.namedOtherVendor = otherVendor(row, held.text());
                parse(row, held.text(), facts);
            }
            if (result.kind() == StreamedInteractiveResult.Kind.SESSION_LOST
                    || result.kind() == StreamedInteractiveResult.Kind.NOT_SENT) {
                throw new Abort(JobState.FAILED, "SESSION_LOST");
            }
        } finally {
            held.discard();
        }
    }

    private static String otherVendor(Row row, String text) {
        return RouterIdentityParsers.namedKind(text)
                .map(kind -> kind == RouterKind.IOS_XR ? RouterCommandTrial.VENDOR_IOSXR : RouterCommandTrial.VENDOR_IOS)
                .filter(named -> !named.equals(row.vendor()))
                .orElse(null);
    }

    private static void parse(Row row, String text, CiscoRouterFacts facts) {
        RouterKind kind = RouterCommandTrial.VENDOR_IOSXR.equals(row.vendor()) ? RouterKind.IOS_XR : RouterKind.IOS;
        switch (row) {
            case XR1, IO1 -> {
                RouterAnswer<RouterIdentityParsers.Version> read = RouterIdentityParsers.version(kind, text);
                if (read.value() != null) facts.version(row, read.value());
                else facts.failed(row, NOT_READABLE);
            }
            case XR2, IO2 -> {
                RouterAnswer<RouterIdentityParsers.Inventory> read = RouterIdentityParsers.inventory(kind, text);
                Optional<String> serial = read.value() == null ? Optional.empty() : read.value().chassisSerial();
                if (serial.isPresent()) facts.serial(row, serial.get());
                else facts.failed(row, SERIAL_NOT_READ);
            }
            // The table names come from the route answers; the IOS XR list itself has no consumer.
            case XR3 -> facts.ok(row);
            case IO3, XR6, XR7, IO5 -> {
                RouterAnswer<RouterSizeCounts.Counts> read = RouterSizeCounts.answer(row, text);
                if (read.value() != null) facts.size(row, read.value());
                else facts.failed(row, NOT_READABLE);
            }
            case XR4, XR5, IO4 -> {
                RouterAnswer<RouterInterfaceParser.Interfaces> read = RouterInterfaceParser.parse(kind, text);
                if (read.value() != null) facts.interfaces(row, read.value(), read.unreadableLines());
                else facts.failed(row, read.outcome() == RouterAnswer.Outcome.EMPTY ? "EMPTY_ANSWER" : NOT_READABLE);
            }
            case XR8, XR9, IO6, IO7 -> routes(row, RouterRouteParser.parse(text), facts);
            case XR10, IO8 -> groups(row, RouterGatewayParsers.hsrp(text), facts);
            case XR11, IO9 -> groups(row, RouterGatewayParsers.vrrp(text), facts);
        }
    }

    /** No group printed (the headers only, or nothing) is a router without groups. */
    private static void groups(Row row, RouterAnswer<RouterGatewayParsers.Groups> read, CiscoRouterFacts facts) {
        switch (read.outcome()) {
            case READ -> facts.groups(row, read.value().groups(), read.unreadableLines());
            case EMPTY -> facts.groups(row, List.of(), 0);
            case NOT_READABLE -> facts.failed(row, NOT_READABLE);
        }
    }

    /**
     * A route answer is stored only whole: not complete, or more than 2% away from its size row, and it is not read. On IOS
     * the measured total counts the printed prefixes plus the {@code subnetted} header lines. IOS's other tables have no size
     * row ({@code show vrf} counts tables).
     */
    private static void routes(Row row, RouterAnswer<RouterRouteParser.Routes> read, CiscoRouterFacts facts) {
        Long size = row == Row.IO7 ? null
                : row.sizeRow().flatMap(facts::sizeOf).map(RouterSizeCounts.Counts::routes).orElse(null);
        switch (read.outcome()) {
            case NOT_READABLE -> facts.failed(row, NOT_READABLE);
            case EMPTY -> {
                // A blank answer says nothing unless the size row says there is nothing; the printed "no routes" line does.
                boolean stated = read.readLines() > 0;
                if (size != null && size != 0) facts.failed(row, CiscoRouterFacts.COUNT_MISMATCH);
                else if (size == null && !stated) facts.failed(row, "EMPTY_ANSWER");
                else facts.routes(row, List.of());
            }
            case READ -> {
                RouterRouteParser.Routes routes = read.value();
                boolean whole = routes.complete() && routes.tables().stream()
                        .allMatch(table -> table.routes().stream().allMatch(RouterRouteParser.Route::complete));
                long printed = routes.routeCount() + (RouterCommandTrial.VENDOR_IOS.equals(row.vendor())
                        ? routes.networkHeaders() : 0);
                if (!whole) facts.failed(row, "TABLE_INCOMPLETE");
                else if (size != null && Math.abs(printed - size) * 100 > size * 2) {
                    facts.failed(row, CiscoRouterFacts.COUNT_MISMATCH);
                } else facts.routes(row, routes.tables());
            }
        }
    }

    private void identity(String deviceId, Run run, boolean confirm) {
        if (confirm) {
            enroll(deviceId, run.facts);
            run.enrolled = true;
            return;
        }
        checkIdentity(deviceId, run.facts.serial());
        devices.refreshObservedFacts(deviceId, Optional.empty(), run.facts.model(), run.facts.softwareVersion(), ACTOR, ACTION);
    }

    /** The chassis serial becomes the baseline when none exists; an existing one is kept and a difference is a warning. */
    private void enroll(String deviceId, CiscoRouterFacts facts) {
        String serial = facts.serial().orElseThrow(() -> new Abort(JobState.FAILED, SERIAL_NOT_READ));
        Optional<String> recorded = devices.findConfirmFacts(deviceId).flatMap(DeviceConfirmFacts::recordedIdentityPrimary);
        boolean mismatch = false;
        if (recorded.isPresent()) {
            IdentityMismatchEvaluator.Decision decision = compare(recorded.get(), serial);
            if (decision == IdentityMismatchEvaluator.Decision.REFUSE) throw new Abort(JobState.FAILED, "IDENTITY_MISMATCH");
            mismatch = decision == IdentityMismatchEvaluator.Decision.WARN_AND_CONTINUE;
        }
        // The host name is not stored.
        DeviceConfirmFacts confirmed = new DeviceConfirmFacts(Optional.empty(), facts.model(), facts.softwareVersion(),
                Optional.empty(), recorded.or(() -> Optional.of(serial)), Optional.empty(),
                mismatch ? DeviceConfirmFacts.IDENTITY_MISMATCH_OPEN : DeviceConfirmFacts.IDENTITY_MISMATCH_NONE,
                mismatch ? Optional.of(serial) : Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty(),
                DeviceConfirmFacts.PEER_FOLLOW_NONE, Optional.empty());
        if (!devices.recordConfirmSuccess(deviceId, confirmed, ACTOR, "confirm_completed")) {
            throw new Abort(JobState.FAILED, "DEVICE_CONFIRM_WRITE_CONFLICT");
        }
    }

    private IdentityMismatchEvaluator.Decision compare(String recorded, String presented) {
        return IdentityMismatchEvaluator.evaluate(Optional.of(new PresentedIdentity(recorded, Optional.empty())),
                new PresentedIdentity(presented, Optional.empty()), strictIdentity);
    }

    private void checkIdentity(String deviceId, Optional<String> serial) {
        Optional<String> recorded = devices.findConfirmFacts(deviceId).flatMap(DeviceConfirmFacts::recordedIdentityPrimary);
        if (recorded.isEmpty()) return;
        IdentityMismatchEvaluator.Decision decision = serial.isEmpty()
                ? IdentityMismatchEvaluator.evaluateWithoutPresentedIdentity(strictIdentity)
                : compare(recorded.get(), serial.get());
        boolean differs = serial.isPresent() && !recorded.get().equals(serial.get());
        if (differs) devices.recordIdentityMismatch(deviceId, serial, Optional.empty(), ACTOR, "cisco_router_identity_mismatch");
        if (decision == IdentityMismatchEvaluator.Decision.REFUSE) {
            throw new Abort(JobState.FAILED, differs ? "IDENTITY_MISMATCH" : "IDENTITY_NOT_VERIFIED");
        }
    }

    /** Writes the run, every class's outcome and what was read; returns the run state. */
    private String store(String jobId, String deviceId, Run run, String stopReason) {
        Instant now = clock.instant();
        // Under the strict posture nothing read from an unverified router is kept.
        boolean refused = "IDENTITY_MISMATCH".equals(stopReason) || "IDENTITY_NOT_VERIFIED".equals(stopReason);
        CiscoRouterFacts.Stored stored = run.facts.store(stopReason, refused, now);
        long ok = stored.rows().stream().filter(o -> SwitchReadRepository.ROW_OK.equals(o.outcome())).count();
        String runState = ok == stored.rows().size() ? SwitchReadRepository.STATE_COMPLETE
                : ok == 0 ? SwitchReadRepository.STATE_FAILED : SwitchReadRepository.STATE_PARTIAL;
        Optional<String> inventoryRunId = Optional.empty();
        if (!stored.contexts().isEmpty()) {
            String runId = UUID.randomUUID().toString();
            inventory.recordRun(new InventoryRun(runId, deviceId, jobId, now, stored.contexts().size(), stored.contexts(),
                    List.of()), ACTOR, ACTION);
            inventoryRunId = Optional.of(runId);
        }
        reads.save(new SwitchReadRepository.Run(UUID.randomUUID().toString(), deviceId, jobId, inventoryRunId, run.startedAt,
                now, runState, stored.rows(), stored.tables(), List.of(), List.of(), stored.groups(), stored.routeDetails()),
                ACTOR, ACTION);
        return runState;
    }

    private GateResolution.Known resolve(Row row) {
        return CiscoRouterRead.gate(row, gates).orElseThrow(() -> new Abort(JobState.FAILED, GATE_NOT_KNOWN));
    }

    private String preContact(String jobId, long epoch, int step, int number, GateResolution.Known gate) {
        String attempt = attempts.insertPreContact(jobId, epoch, step, gate.gateId(), "read", number);
        if (attempt == null || !attempts.markBoundaryCrossed(attempt, epoch)) {
            throw new Abort(JobState.OUTCOME_UNKNOWN, "PRE_CONTACT_UNCERTAIN");
        }
        return attempt;
    }

    private void writeOutcome(String attempt, long epoch, boolean ok, String result, Long bytes, Long lines) {
        if (!attempts.writeOutcome(attempt, epoch, ok ? "MATCHED" : "EXPECTATION_UNMET", result, ok, bytes, lines, null)) {
            throw new Abort(JobState.OUTCOME_UNKNOWN, "ATTEMPT_RECORD_FAILED");
        }
    }

    private void reject(String jobId, long epoch, String code) {
        leases.transitionState(jobId, epoch, JobState.CLAIMED, JobState.REJECTED, ACTOR, "cisco_router_claim_check", code);
    }

    private void finish(String jobId, long epoch, JobState state, String reason) {
        leases.transitionState(jobId, epoch, JobState.EXECUTING, state, ACTOR, "cisco_router_read_finished", reason);
    }
}
