package com.securityexpert.nexus.ui2.worker.diagnostic;

import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.function.LongSupplier;
import java.util.function.Supplier;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.capability.GateRegistryPort;
import com.securityexpert.nexus.ui2.capability.GateResolution;
import com.securityexpert.nexus.ui2.jobs.JobState;
import com.securityexpert.nexus.ui2.jobs.admission.TopologyMeasurementTargets;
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
import com.securityexpert.nexus.ui2.persistence.artefact.CredentialFailureAlertRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRecord;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.diagnostic.SystemLogMeasurementRepository;
import com.securityexpert.nexus.ui2.persistence.topology.F5LoginRuns;
import com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime;
import com.securityexpert.nexus.ui2.worker.transcript.JobTranscriptScope;
import com.securityexpert.nexus.ui2.worker.transport.ssh.PersistedManagementEndpointTrustResolver;
import com.securityexpert.nexus.ui2.worker.transport.ssh.SshExecTransport;

/**
 * The {@code f5_bigip_ssh_measurement} job (PO 2026-12-24, PO_DECISION_RECORD_2026_12_24_F5_SSH_MEASUREMENT.md): one
 * security_admin-started measurement of the enabled tmsh rows on one BIG-IP unit over SSH, on the Nexus switch pattern.
 *
 * <ul>
 *   <li>Before any session: the unit is the one {@value F5BigIpSshMeasurement#DEVICE_SETTING} names and no earlier job
 *       sent it a command (the measurement runs once).</li>
 *   <li>The regular read's login rules (contract 4.3): no session while another F5 login with the same credential reference
 *       runs (the job waits its turn); a refused login ends the job with exactly {@code AUTH_FAILED}, opens the credential
 *       failure alert of the reference and, at its two-unit threshold, holds the reference; a successful login closes the
 *       alert. A changed host key is refused by the transport given here.</li>
 *   <li>Before any session: an enabled {@code f5_bigip} gateway (enrolled or {@code DRAFT}; an enrolled one is how a unit
 *       with pools is measured) with its registered endpoint, at
 *       least one row enabled by {@value F5BigIpSshMeasurement#ALLOWED_SETTING}, every enabled row's own gate resolving.
 *       Otherwise the job is rejected and nothing is contacted.</li>
 *   <li>One SSH session and one login attempt per job: the login is ledgered as step 0 before it is made and is never
 *       repeated, and the transport given here sends the credential once. The host key is checked before the login.</li>
 *   <li>The rows in the approved order, each sent once, resolved again right before it is sent and ledgered. A timeout, a
 *       refusal or an over-limit answer ends that row; after a timeout or over limit a new shell is opened on the same
 *       session. A lost session, or a login that cannot run tmsh, stops the job; the rows not sent are recorded as such.</li>
 *   <li>The answer is held in memory only, turned into the {@link F5TmshMeasurementProjection} and dropped. Only the
 *       projection is stored ({@code system_log_measurement}, vendor {@code f5_bigip}); the job transcript gets the
 *       command and counts, never the answer.</li>
 * </ul>
 */
public final class F5BigIpSshMeasurementJobExecutor {
    static final String ACTOR = "system:worker";
    static final String TMSH_NOT_AVAILABLE = "TMSH_NOT_AVAILABLE";

    private final JobLeaseRepository leases;
    private final JobStepAttemptRepository attempts;
    private final DeviceRepository devices;
    private final DeviceTransport ssh;
    private final GateRegistryPort gates;
    private final SystemLogMeasurementRepository measurements;
    private final F5BigIpSshMeasurement.Settings settings;
    private final CredentialFailureAlertRepository alerts;
    private final F5LoginRuns logins;
    private final LongSupplier nanoClock;
    private final F5TmshShell.Waits waits;
    private final ObjectMapper json = new ObjectMapper();
    private static final System.Logger LOG = System.getLogger(F5BigIpSshMeasurementJobExecutor.class.getName());

    /**
     * {@code ssh} must send the credential once per connect and may answer the password question
     * ({@code SshExecTransport.withPasswordQuestionAnswer()}).
     */
    public F5BigIpSshMeasurementJobExecutor(JobLeaseRepository leases, JobStepAttemptRepository attempts, DeviceRepository devices,
            DeviceTransport ssh, GateRegistryPort gates, SystemLogMeasurementRepository measurements,
            F5BigIpSshMeasurement.Settings settings, CredentialFailureAlertRepository alerts, F5LoginRuns logins) {
        this(leases, attempts, devices, ssh, gates, measurements, settings, alerts, logins, System::nanoTime,
                F5TmshShell.Waits.DEVICE);
    }

    F5BigIpSshMeasurementJobExecutor(JobLeaseRepository leases, JobStepAttemptRepository attempts, DeviceRepository devices,
            DeviceTransport ssh, GateRegistryPort gates, SystemLogMeasurementRepository measurements,
            F5BigIpSshMeasurement.Settings settings, CredentialFailureAlertRepository alerts, F5LoginRuns logins,
            LongSupplier nanoClock, F5TmshShell.Waits waits) {
        this.leases = leases; this.attempts = attempts; this.devices = devices; this.ssh = ssh; this.gates = gates;
        this.measurements = measurements; this.settings = settings; this.alerts = alerts; this.logins = logins;
        this.nanoClock = nanoClock; this.waits = waits;
    }

    /** A step the job could not record, a withdrawn gate or a lost lease: the job stops; nothing further is sent. */
    private static final class Abort extends RuntimeException {
        private static final long serialVersionUID = 1L;
        final JobState state; final String code;
        Abort(JobState state, String code) { super(code, null, false, false); this.state = state; this.code = code; }
    }

    public void execute(String jobId, long epoch, String deviceId, String host, int port, String credentialRef) {
        Optional<DeviceRecord> device = devices.find(deviceId);
        var endpoint = devices.findEndpointByDeviceId(deviceId)
                .filter(e -> deviceId.equals(e.deviceId()) && "https".equals(e.transportKind()));
        if (device.isEmpty() || !TopologyMeasurementTargets.permits(F5BigIpSshMeasurement.CAPABILITY, device.get().vendorHint(),
                device.get().enrollmentState(), device.get().disabled())
                || !F5BigIpSshMeasurement.VENDOR.equals(device.get().vendorHint()) || !"gateway".equals(device.get().role())
                || endpoint.isEmpty() || measurements == null || settings == null || host == null || credentialRef == null) {
            reject(jobId, epoch, "F5_SSH_MEASUREMENT_UNAVAILABLE");
            return;
        }
        List<Row> rows = settings.allowedRows();
        if (rows.isEmpty()) {
            reject(jobId, epoch,
                    settings.allowedSettingInvalid() ? "F5_SSH_MEASUREMENT_SETTING_INVALID" : "F5_SSH_MEASUREMENT_NOT_ALLOWED");
            return;
        }
        if (!settings.permitsDevice(deviceId)) {
            reject(jobId, epoch, "F5_SSH_MEASUREMENT_DEVICE_NOT_NAMED");
            return;
        }
        if (alreadyMeasured(jobId, deviceId)) {
            reject(jobId, epoch, "F5_SSH_MEASUREMENT_ALREADY_RUN");
            return;
        }
        for (Row row : rows) {
            if (F5BigIpSshMeasurement.issuable(row.literal(), settings, gates).isEmpty()) {
                reject(jobId, epoch, "F5_SSH_MEASUREMENT_GATE_NOT_KNOWN");
                return;
            }
        }
        if (logins.active(credentialRef, jobId, F5BigIpRead.LOGIN_JOB_TYPES,
                List.of(JobState.CLAIMED.name(), JobState.EXECUTING.name()))) {
            throw new EndpointRuntime.AdmissionWait();
        }
        if (!leases.transitionState(jobId, epoch, JobState.CLAIMED, JobState.EXECUTING, ACTOR, "f5_ssh_measurement_start")) return;
        TransportSession session = null;
        F5TmshShell shell = null;
        List<Row> pending = new ArrayList<>(rows);
        try {
            if (!attempts.findByJobAndStep(jobId, 0).isEmpty()) throw new Abort(JobState.OUTCOME_UNKNOWN, "PRIOR_ATTEMPT_NOT_REPLAYED");
            // Step 0 is the login: recorded before the contact, so a reclaimed job never logs in a second time.
            String login = preContact(jobId, epoch, 0, resolve(rows.get(0)));
            var connected = ssh.connect(new ConnectionTarget(UUID.randomUUID().toString(), host, port),
                    new ConnectSpec(credentialRef, PersistedManagementEndpointTrustResolver.scopeRef(host, port), Optional.empty()),
                    Duration.ofSeconds(30));
            if (!(connected instanceof ConnectResult.Authenticated authenticated)) {
                String detail = loginDetail(connected);
                String reason = F5SourceJobExecutor.terminalReason(connected, detail);
                if (F5SourceJobExecutor.AUTH_FAILED.equals(reason)) alert(() -> refusedLogin(jobId, deviceId, credentialRef));
                outcome(login, epoch, false, connected.withLedgerNote(detail), null, null);
                throw new Abort(JobState.FAILED, reason);
            }
            session = authenticated.session();
            alert(() -> alerts.closeOnSuccess(credentialRef));
            outcome(login, epoch, true, null, null, null);
            long runStarted = nanoClock.getAsLong();
            int step = 1;
            for (Row row : rows) {
                if (Duration.ofNanos(Math.max(0L, nanoClock.getAsLong() - runStarted)).toMillis() >= F5BigIpSshMeasurement.RUN_CEILING_MS) {
                    throw new Abort(JobState.FAILED, "RUN_CEILING_REACHED");
                }
                if (shell == null) {
                    try {
                        shell = F5TmshShell.open(ssh, session, waits);
                    } catch (F5TmshShell.Unavailable unavailable) {
                        throw new Abort(JobState.FAILED, unavailable.getMessage());
                    }
                }
                F5TmshShell.Kind kind = measure(jobId, epoch, deviceId, shell, row, step, pending);
                step++;
                if (kind != F5TmshShell.Kind.COMPLETED) {
                    // The shell's state is unknown after a timeout or over limit: the next row gets a new one.
                    shell.close();
                    shell = null;
                }
                if (kind == F5TmshShell.Kind.SESSION_LOST || kind == F5TmshShell.Kind.NOT_SENT) {
                    throw new Abort(JobState.FAILED, "SESSION_LOST");
                }
            }
            finish(jobId, epoch, JobState.COMPLETED, "F5_SSH_MEASUREMENT_RECORDED");
        } catch (Abort abort) {
            try {
                if (abort.state == JobState.FAILED) {
                    for (Row row : List.copyOf(pending))
                        record(jobId, epoch, deviceId, row, F5TmshMeasurementProjection.notSent(row, abort.code));
                }
            } catch (RuntimeException notRecorded) {
                // the job ends with the abort code either way
            }
            finish(jobId, epoch, abort.state, abort.code);
        } catch (Exception failure) {
            EndpointRuntime.rethrow(failure);
            finish(jobId, epoch, JobState.OUTCOME_UNKNOWN, "F5_SSH_MEASUREMENT_OUTCOME_UNCERTAIN");
        } finally {
            if (shell != null) shell.close();
            if (session != null) ssh.disconnect(session);
        }
    }

    /** Opens or updates the alert; a second refused unit holds the reference (contract 4.3). */
    private boolean refusedLogin(String jobId, String deviceId, String credentialRef) {
        var recorded = alerts.recordAuthenticationFailure(credentialRef, F5BigIpSshMeasurement.VENDOR, jobId, deviceId);
        return recorded.failedDeviceCount() >= CredentialFailureAlertRepository.HOLD_DEVICE_THRESHOLD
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

    /** True when another job's stored projection says a command reached this unit; a refused login sent none. */
    private boolean alreadyMeasured(String jobId, String deviceId) {
        for (Row row : F5BigIpSshMeasurement.ISSUE_ORDER) {
            for (var earlier : measurements.list(Optional.of(deviceId), Optional.of(F5BigIpSshMeasurement.VENDOR),
                    Optional.of(row.source()), 50)) {
                if (jobId.equals(earlier.jobId())) continue;
                try {
                    if (json.readTree(earlier.summaryJson()).path("commandSent").asBoolean(true)) return true;
                } catch (java.io.IOException unreadable) {
                    return true;
                }
            }
        }
        return false;
    }

    /** The step detail of a failed login: the transport's safe refusal class, else the shared connect reason. */
    private static String loginDetail(ConnectResult result) {
        if (result instanceof ConnectResult.AuthenticationFailed failed && SshExecTransport.isLoginRefusalClass(failed.reason())) {
            return failed.reason();
        }
        return NexusCommandMeasurementJobExecutor.connectReason(result);
    }

    /** One row: gate again, ledger, one send, projection, discard. */
    private F5TmshShell.Kind measure(String jobId, long epoch, String deviceId, F5TmshShell shell, Row row, int step,
            List<Row> pending) {
        GateResolution.Known gate = resolve(row);
        if (!attempts.findByJobAndStep(jobId, step).isEmpty()) throw new Abort(JobState.OUTCOME_UNKNOWN, "PRIOR_ATTEMPT_NOT_REPLAYED");
        String attempt = preContact(jobId, epoch, step, gate);
        JobTranscriptScope.add("ssh", "command", row.literal());
        long started = nanoClock.getAsLong();
        F5TmshShell.Answer answer = shell.run(row.literal(), Duration.ofSeconds(gate.timeoutS()),
                F5BigIpSshMeasurement.RESPONSE_CAP_CHARS);
        long elapsedMs = Duration.ofNanos(Math.max(0L, nanoClock.getAsLong() - started)).toMillis();
        JobTranscriptScope.add("ssh", "answer", "answer " + answer.kind() + ": lines=" + answer.lines() + " bytes="
                + answer.bytes() + " pages=" + answer.pages());
        // Only the first answer decides whether the login shell is tmsh at all.
        boolean notTmsh = step == 1 && F5TmshShell.foreignShell(answer.text());
        Map<String, Object> projection = F5TmshMeasurementProjection.project(row, answer, notTmsh, elapsedMs);
        String result = String.valueOf(projection.get("outcome"));
        boolean ok = F5TmshMeasurementProjection.Outcome.OK.name().equals(result);
        outcome(attempt, epoch, ok, ok ? null : result, answer.bytes(), answer.lines());
        record(jobId, epoch, deviceId, row, projection);
        pending.remove(row);
        if (notTmsh) throw new Abort(JobState.FAILED, TMSH_NOT_AVAILABLE);
        return answer.kind();
    }

    private GateResolution.Known resolve(Row row) {
        return F5BigIpSshMeasurement.issuable(row.literal(), settings, gates)
                .orElseThrow(() -> new Abort(JobState.FAILED, "GATE_NOT_KNOWN"));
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

    private void record(String jobId, long epoch, String deviceId, Row row, Map<String, Object> projection) {
        String text;
        try {
            text = json.writeValueAsString(new LinkedHashMap<>(projection));
        } catch (Exception unwritable) {
            throw new Abort(JobState.OUTCOME_UNKNOWN, "MEASUREMENT_NOT_RECORDED");
        }
        if (!measurements.record(jobId, epoch, deviceId, F5BigIpSshMeasurement.VENDOR, row.source(), text))
            throw new Abort(JobState.OUTCOME_UNKNOWN, "MEASUREMENT_NOT_RECORDED");
    }

    private void reject(String jobId, long epoch, String code) {
        leases.transitionState(jobId, epoch, JobState.CLAIMED, JobState.REJECTED, ACTOR, "f5_ssh_measurement_claim_check", code);
    }

    private void finish(String jobId, long epoch, JobState state, String reason) {
        leases.transitionState(jobId, epoch, JobState.EXECUTING, state, ACTOR, "f5_ssh_measurement_finished", reason);
    }
}
