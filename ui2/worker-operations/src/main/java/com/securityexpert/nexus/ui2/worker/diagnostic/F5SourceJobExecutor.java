package com.securityexpert.nexus.ui2.worker.diagnostic;

import java.time.Duration;
import java.util.Optional;
import java.util.UUID;

import com.securityexpert.nexus.ui2.capability.GateRegistryPort;
import com.securityexpert.nexus.ui2.capability.GateResolution;
import com.securityexpert.nexus.ui2.jobs.JobState;
import com.securityexpert.nexus.ui2.jobs.diagnostic.F5BigIpRead;
import com.securityexpert.nexus.ui2.jobs.diagnostic.F5BigIpSshMeasurement;
import com.securityexpert.nexus.ui2.jobs.diagnostic.F5BigIpSshMeasurement.Row;
import com.securityexpert.nexus.ui2.jobs.lease.JobLeaseRepository;
import com.securityexpert.nexus.ui2.jobs.stepattempt.JobStepAttemptRepository;
import com.securityexpert.nexus.ui2.jobs.transport.ConnectResult;
import com.securityexpert.nexus.ui2.jobs.transport.ConnectSpec;
import com.securityexpert.nexus.ui2.jobs.transport.ConnectionTarget;
import com.securityexpert.nexus.ui2.jobs.transport.DeviceTransport;
import com.securityexpert.nexus.ui2.jobs.transport.TransportSession;
import com.securityexpert.nexus.ui2.persistence.device.DeviceConfirmFacts;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRecord;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.platform.DeviceEnrollmentState;
import com.securityexpert.nexus.ui2.worker.inventory.f5.F5SystemParsers;
import com.securityexpert.nexus.ui2.worker.transcript.JobTranscriptScope;
import com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime;
import com.securityexpert.nexus.ui2.worker.transport.ssh.PersistedManagementEndpointTrustResolver;
import com.securityexpert.nexus.ui2.worker.transport.ssh.SshExecTransport;

/**
 * The {@code device_confirm_f5_bigip} job (docs/design/F5_REGULAR_READ_CONTRACT_2026_12_25.md sections 3 and 4.2, lane R5),
 * started by hand: a DRAFT unit becomes ENROLLED when its host key is the recorded one (or is recorded now, on first
 * contact), the one login succeeds, S1 ({@code show sys version}) is answered and the session is closed. No unit identity
 * is recorded: it stays UNKNOWN. Only the major.minor version is kept.
 *
 * <ul>
 *   <li>One SSH session and one login attempt per job: the login is ledgered as step 0 before it is made and is never made
 *       again, also when the job is claimed again. The transport given here sends the credential once and refuses a changed
 *       host key in either stored trust mode, before the credential is sent.</li>
 *   <li>A login that cannot run tmsh is {@code TMSH_NOT_AVAILABLE}; no shell mode is switched.</li>
 *   <li>The answer is held in memory only and dropped; the job transcript gets the command and counts.</li>
 *   <li>The logout is the end of the session: no logout command exists.</li>
 * </ul>
 */
public final class F5SourceJobExecutor {
    static final String ACTOR = "system:worker";
    static final String CONFIRMED = "F5_CONFIRMED_IDENTITY_UNKNOWN";
    static final String AUTH_FAILED = "AUTH_FAILED";
    static final String VERSION_NOT_ANSWERED = "F5_VERSION_NOT_ANSWERED";

    private final JobLeaseRepository leases;
    private final JobStepAttemptRepository attempts;
    private final DeviceRepository devices;
    private final DeviceTransport ssh;
    private final GateRegistryPort gates;
    private final F5TmshShell.Waits waits;

    /**
     * {@code ssh} must send the credential once per connect, may answer the password question and must refuse a changed
     * host key ({@code SshExecTransport.refusingChangedHostKey().withPasswordQuestionAnswer()}).
     */
    public F5SourceJobExecutor(JobLeaseRepository leases, JobStepAttemptRepository attempts, DeviceRepository devices,
            DeviceTransport ssh, GateRegistryPort gates) {
        this(leases, attempts, devices, ssh, gates, F5TmshShell.Waits.DEVICE);
    }

    F5SourceJobExecutor(JobLeaseRepository leases, JobStepAttemptRepository attempts, DeviceRepository devices,
            DeviceTransport ssh, GateRegistryPort gates, F5TmshShell.Waits waits) {
        this.leases = leases; this.attempts = attempts; this.devices = devices; this.ssh = ssh; this.gates = gates;
        this.waits = waits;
    }

    /** A step the job could not record, a failed login or an unusable session: the job stops; nothing further is sent. */
    private static final class Abort extends RuntimeException {
        private static final long serialVersionUID = 1L;
        final JobState state; final String code;
        Abort(JobState state, String code) { super(code, null, false, false); this.state = state; this.code = code; }
    }

    public void confirm(String jobId, long epoch, String deviceId, String host, int port, String credentialRef) {
        Optional<DeviceRecord> device = devices.find(deviceId);
        var endpoint = devices.findEndpointByDeviceId(deviceId)
                .filter(e -> deviceId.equals(e.deviceId()) && "https".equals(e.transportKind()));
        if (device.isEmpty() || device.get().disabled() || device.get().enrollmentState() != DeviceEnrollmentState.DRAFT
                || !F5BigIpRead.VENDOR.equals(device.get().vendorHint())
                || !F5BigIpRead.DEVICE_ROLE.equals(device.get().role()) || endpoint.isEmpty() || host == null
                || credentialRef == null) {
            reject(jobId, epoch, "DEVICE_NOT_ELIGIBLE_AT_CLAIM_TIME");
            return;
        }
        Row row = F5BigIpRead.CONFIRM_ROWS.get(0);
        Optional<GateResolution.Known> gate = F5BigIpRead.gate(row, gates);
        if (gate.isEmpty()) {
            reject(jobId, epoch, "F5_READ_GATE_NOT_KNOWN");
            return;
        }
        if (!leases.transitionState(jobId, epoch, JobState.CLAIMED, JobState.EXECUTING, ACTOR, "confirm_claim_to_executing")) return;
        try {
            if (!attempts.findByJobAndStep(jobId, 0).isEmpty()) throw new Abort(JobState.OUTCOME_UNKNOWN, "PRIOR_ATTEMPT_NOT_REPLAYED");
            String version = readVersion(jobId, epoch, row, gate.get(), host, port, credentialRef);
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
    private String readVersion(String jobId, long epoch, Row row, GateResolution.Known gate, String host, int port,
            String credentialRef) {
        TransportSession session = null;
        F5TmshShell shell = null;
        try {
            // Step 0 is the login: recorded before the contact, so a reclaimed job never logs in a second time.
            String login = preContact(jobId, epoch, 0, gate);
            var connected = ssh.connect(new ConnectionTarget(UUID.randomUUID().toString(), host, port),
                    new ConnectSpec(credentialRef, PersistedManagementEndpointTrustResolver.scopeRef(host, port), Optional.empty()),
                    Duration.ofSeconds(30));
            if (!(connected instanceof ConnectResult.Authenticated authenticated)) {
                String detail = loginDetail(connected);
                outcome(login, epoch, false, detail, null, null);
                throw new Abort(JobState.FAILED, terminalReason(connected, detail));
            }
            session = authenticated.session();
            outcome(login, epoch, true, null, null, null);
            try {
                shell = F5TmshShell.open(ssh, session, waits);
            } catch (F5TmshShell.Unavailable unavailable) {
                throw new Abort(JobState.FAILED, unavailable.getMessage());
            }
            // The gate is resolved again right before the send.
            GateResolution.Known sent = F5BigIpRead.gate(row, gates)
                    .orElseThrow(() -> new Abort(JobState.FAILED, "F5_READ_GATE_NOT_KNOWN"));
            String attempt = preContact(jobId, epoch, 1, sent);
            JobTranscriptScope.add("ssh", "command", row.literal());
            F5TmshShell.Answer answer = shell.run(row.literal(), Duration.ofSeconds(sent.timeoutS()),
                    F5BigIpSshMeasurement.RESPONSE_CAP_CHARS);
            JobTranscriptScope.add("ssh", "answer", "answer " + answer.kind() + ": lines=" + answer.lines() + " bytes="
                    + answer.bytes() + " pages=" + answer.pages());
            String failure = null;
            Optional<String> version = Optional.empty();
            if (F5TmshShell.foreignShell(answer.text())) {
                failure = F5BigIpSshMeasurementJobExecutor.TMSH_NOT_AVAILABLE;
            } else if (answer.kind() == F5TmshShell.Kind.SESSION_LOST || answer.kind() == F5TmshShell.Kind.NOT_SENT) {
                failure = "SESSION_LOST";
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

    /** What the step ledger keeps of a failed login: the transport's safe refusal class, else the shared connect reason. */
    private static String loginDetail(ConnectResult result) {
        if (result instanceof ConnectResult.AuthenticationFailed failed && SshExecTransport.isLoginRefusalClass(failed.reason())) {
            return failed.reason();
        }
        return NexusCommandMeasurementJobExecutor.connectReason(result);
    }

    /**
     * The run's reason (contract section 7): a refused login is exactly {@code AUTH_FAILED}, the one code the hold on
     * refused logins counts; a failed key exchange is not a refused login.
     */
    private static String terminalReason(ConnectResult result, String detail) {
        if (result instanceof ConnectResult.AuthenticationFailed && detail.startsWith(AUTH_FAILED)) return AUTH_FAILED;
        return "NEGOTIATION".equals(detail) ? "SSH_NEGOTIATION_FAILED" : detail;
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

    private void reject(String jobId, long epoch, String code) {
        leases.transitionState(jobId, epoch, JobState.CLAIMED, JobState.REJECTED, ACTOR, "confirm_claim_time_device_check", code);
    }

    private void finish(String jobId, long epoch, JobState state, String action, String reason) {
        leases.transitionState(jobId, epoch, JobState.EXECUTING, state, ACTOR, action, reason);
    }
}
