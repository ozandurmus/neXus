package com.securityexpert.nexus.ui2.worker.inventory.nxosread;

import java.io.IOException;
import java.io.OutputStreamWriter;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.HexFormat;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import com.securityexpert.nexus.ui2.capability.GateRegistryPort;
import com.securityexpert.nexus.ui2.capability.GateResolution;
import com.securityexpert.nexus.ui2.jobs.JobState;
import com.securityexpert.nexus.ui2.jobs.lease.JobLeaseRepository;
import com.securityexpert.nexus.ui2.jobs.stepattempt.JobStepAttemptRepository;
import com.securityexpert.nexus.ui2.jobs.switchread.NxosSwitchConfigRead;
import com.securityexpert.nexus.ui2.jobs.transport.ConnectResult;
import com.securityexpert.nexus.ui2.jobs.transport.ConnectSpec;
import com.securityexpert.nexus.ui2.jobs.transport.ConnectionTarget;
import com.securityexpert.nexus.ui2.jobs.transport.DeviceTransport;
import com.securityexpert.nexus.ui2.jobs.transport.ExecSpec;
import com.securityexpert.nexus.ui2.jobs.transport.LineSink;
import com.securityexpert.nexus.ui2.jobs.transport.StreamedInteractiveResult;
import com.securityexpert.nexus.ui2.jobs.transport.TransportSession;
import com.securityexpert.nexus.ui2.persistence.artefact.ArtefactRef;
import com.securityexpert.nexus.ui2.persistence.artefact.ArtefactStore;
import com.securityexpert.nexus.ui2.persistence.device.DeviceInventoryWriteRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRecord;
import com.securityexpert.nexus.ui2.persistence.device.switchread.SwitchConfigRepository;
import com.securityexpert.nexus.ui2.platform.DeviceEnrollmentState;
import com.securityexpert.nexus.ui2.worker.transport.ssh.PersistedManagementEndpointTrustResolver;

/**
 * The configuration text read of the one approved switch (PO_DECISION_RECORD_2026_12_24_SWITCH_CONFIGURATION_TEXT), started by
 * hand: one SSH session on the pinned host key, the one literal {@code show running-config}, sent once. The answer is held in
 * memory, written only to the encrypted artefact store and dropped: no line of it reaches a log, a transcript, a job row or a
 * table column. An answer that did not end at the prompt (timeout, lost session, over {@value NxosSwitchConfigRead#MAX_BYTES}
 * bytes) is not complete and replaces nothing. The same configuration read again adds no version; the newest
 * {@value NxosSwitchConfigRead#KEPT_VERSIONS} versions that differ are kept.
 */
public final class NxosSwitchConfigJobExecutor {
    static final String ACTOR = "system:worker";
    static final String STORE = "cisco_nxos";
    private final JobLeaseRepository leases;
    private final JobStepAttemptRepository attempts;
    private final DeviceInventoryWriteRepository devices;
    private final DeviceTransport ssh;
    private final GateRegistryPort gates;
    private final SwitchConfigRepository versions;
    private final ArtefactStore artefacts;
    private final Clock clock;
    private final String approvedDeviceId;

    public NxosSwitchConfigJobExecutor(JobLeaseRepository leases, JobStepAttemptRepository attempts,
            DeviceInventoryWriteRepository devices, DeviceTransport ssh, GateRegistryPort gates, SwitchConfigRepository versions,
            ArtefactStore artefacts, Clock clock, String approvedDeviceId) {
        this.approvedDeviceId = approvedDeviceId;
        this.leases = leases; this.attempts = attempts; this.devices = devices; this.ssh = ssh; this.gates = gates;
        this.versions = versions; this.artefacts = artefacts; this.clock = clock;
    }

    /** The job stops; nothing further is sent. */
    private static final class Abort extends RuntimeException {
        final JobState state; final String code;
        Abort(JobState state, String code) { super(code, null, false, false); this.state = state; this.code = code; }
    }

    /** The bounded in-memory holder of the answer; never logged. */
    private static final class Held implements LineSink {
        private final StringBuilder text = new StringBuilder();
        private final long maxBytes;
        private long bytes;
        private int lines;
        private boolean overLimit;

        Held(long maxBytes) { this.maxBytes = maxBytes; }

        @Override public void line(String line) throws IOException {
            bytes += line.getBytes(StandardCharsets.UTF_8).length + 1L;
            if (bytes > maxBytes) {
                overLimit = true;
                throw new IOException("OUTPUT_OVER_BOUND");
            }
            text.append(line).append('\n');
            lines++;
        }

        void discard() { text.setLength(0); text.trimToSize(); }
    }

    public void read(String jobId, long epoch, String deviceId, String host, int port, String credentialRef) {
        if (!eligible(deviceId, host, credentialRef)) {
            reject(jobId, epoch, "DEVICE_NOT_ELIGIBLE_AT_CLAIM_TIME");
            return;
        }
        if (!NxosSwitchConfigRead.approvedFor(approvedDeviceId, deviceId)) {
            reject(jobId, epoch, "APPROVAL_COVERS_ONE_SWITCH");
            return;
        }
        Optional<GateResolution.Known> gate = NxosSwitchConfigRead.gate(gates);
        if (gate.isEmpty()) {
            reject(jobId, epoch, "NXOS_CONFIG_GATE_NOT_KNOWN");
            return;
        }
        if (!leases.transitionState(jobId, epoch, JobState.CLAIMED, JobState.EXECUTING, ACTOR, "nxos_configuration_read_start")) {
            return;
        }
        JobState end = JobState.COMPLETED;
        String reason;
        TransportSession session = null;
        Held held = new Held(NxosSwitchConfigRead.MAX_BYTES);
        try {
            if (!attempts.findByJobAndStep(jobId, 0).isEmpty()) {
                throw new Abort(JobState.OUTCOME_UNKNOWN, "PRIOR_ATTEMPT_NOT_REPLAYED");
            }
            // A full store costs no device work.
            artefacts.checkQuota(STORE);
            session = connect(host, port, credentialRef);
            send(jobId, epoch, session, gate.get(), held);
            reason = keep(jobId, deviceId, held);
        } catch (Abort abort) {
            end = abort.state;
            reason = abort.code;
        } catch (ArtefactStore.QuotaExceededException full) {
            end = JobState.FAILED;
            reason = "ARTEFACT_STORE_QUOTA_EXCEEDED";
        } catch (IOException notStored) {
            end = JobState.FAILED;
            reason = "NXOS_CONFIGURATION_NOT_STORED";
        } catch (Exception failure) {
            com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime.rethrow(failure);
            end = JobState.OUTCOME_UNKNOWN;
            reason = "NXOS_CONFIG_OUTCOME_UNCERTAIN";
        } finally {
            held.discard();
            if (session != null) ssh.disconnect(session);
        }
        leases.transitionState(jobId, epoch, JobState.EXECUTING, end, ACTOR, "nxos_configuration_read_finished", reason);
    }

    private void send(String jobId, long epoch, TransportSession session, GateResolution.Known gate, Held held) {
        String attempt = attempts.insertPreContact(jobId, epoch, 0, gate.gateId(), "read", 1);
        if (attempt == null || !attempts.markBoundaryCrossed(attempt, epoch)) {
            throw new Abort(JobState.OUTCOME_UNKNOWN, "PRE_CONTACT_UNCERTAIN");
        }
        StreamedInteractiveResult result = ssh.execInteractiveStreaming(session, new ExecSpec(NxosSwitchConfigRead.LITERAL),
                Duration.ofSeconds(gate.timeoutS()), NxosSwitchConfigRead.PAGER_MARKER, held);
        if (result == null) result = new StreamedInteractiveResult(StreamedInteractiveResult.Kind.NOT_SENT, 0, 0, 0);
        String notComplete = switch (result.kind()) {
            case COMPLETED -> isConfiguration(held.text) ? null : "CONFIG_ANSWER_NOT_RECOGNISED";
            case CLI_ERROR -> "COMMAND_REFUSED";
            case TIMED_OUT -> "TIMED_OUT";
            case SINK_ABORTED -> held.overLimit ? "OVER_LIMIT" : "NOT_COMPLETE";
            case SESSION_LOST -> "SESSION_LOST";
            case NOT_SENT -> "NOT_SENT";
        };
        if (!attempts.writeOutcome(attempt, epoch, notComplete == null ? "MATCHED" : "EXPECTATION_UNMET", notComplete,
                notComplete == null, result.bytes(), result.lines(), null)) {
            throw new Abort(JobState.OUTCOME_UNKNOWN, "ATTEMPT_RECORD_FAILED");
        }
        if (notComplete != null) throw new Abort(JobState.FAILED, notComplete);
    }

    /** An NX-OS running configuration names its command in its first lines; an error text or an empty answer does not. */
    private static boolean isConfiguration(CharSequence text) {
        return text.toString().lines().limit(10).anyMatch(line -> line.startsWith("!Command: show running-config"));
    }

    /** Stores the text when it differs from the newest version, then drops the versions beyond the kept count. */
    private String keep(String jobId, String deviceId, Held held) throws IOException {
        Instant now = clock.instant();
        String hash = contentHash(held.text.toString());
        Optional<SwitchConfigRepository.Version> latest = versions.latest(deviceId);
        if (latest.isPresent() && latest.get().contentSha256().equals(hash)) {
            versions.seenAgain(latest.get().versionId(), now);
            return "NXOS_CONFIGURATION_UNCHANGED";
        }
        ArtefactStore.ArtefactMetadata stored;
        try (ArtefactStore.ArtefactHandle handle = artefacts.open(deviceId, jobId, STORE, false)) {
            Writer writer = new OutputStreamWriter(handle.sink(), StandardCharsets.UTF_8);
            writer.append(held.text);
            writer.flush();
            stored = handle.finish();
        }
        try {
            versions.add(new SwitchConfigRepository.Version(UUID.randomUUID().toString(), deviceId, jobId, stored.ref().value(),
                    stored.wrappedDataKey(), stored.keyId(), hash, stored.plaintextBytes(), held.lines, now, now));
        } catch (RuntimeException notRecorded) {
            artefacts.delete(stored.ref());
            com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime.rethrow(notRecorded);
            throw new Abort(JobState.FAILED, "NXOS_CONFIGURATION_NOT_STORED");
        }
        List<SwitchConfigRepository.Version> all = versions.versions(deviceId);
        for (int i = NxosSwitchConfigRead.KEPT_VERSIONS; i < all.size(); i++) {
            versions.delete(all.get(i).versionId());
            try {
                artefacts.delete(new ArtefactRef(all.get(i).artefactRef()));
            } catch (IOException leftBehind) {
                // The row is gone, so no reader reaches the encrypted file; the new version is stored all the same.
                System.getLogger(NxosSwitchConfigJobExecutor.class.getName()).log(System.Logger.Level.WARNING,
                        "[NXOS_CONFIG] an expired configuration artefact could not be removed");
            }
        }
        return "NXOS_CONFIGURATION_STORED";
    }

    static String contentHash(String text) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            text.lines().filter(line -> !NxosSwitchConfigRead.isPerReadHeader(line)).forEach(line -> {
                digest.update(line.stripTrailing().getBytes(StandardCharsets.UTF_8));
                digest.update((byte) '\n');
            });
            return HexFormat.of().formatHex(digest.digest());
        } catch (NoSuchAlgorithmException impossible) {
            throw new IllegalStateException(impossible);
        }
    }

    private boolean eligible(String deviceId, String host, String credentialRef) {
        Optional<DeviceRecord> device = devices.find(deviceId);
        return host != null && credentialRef != null && device.isPresent() && !device.get().disabled()
                && NxosSwitchConfigRead.VENDOR.equals(device.get().vendorHint())
                && device.get().enrollmentState() == DeviceEnrollmentState.ENROLLED
                && devices.findEndpointByDeviceId(deviceId).filter(e -> "ssh_exec".equals(e.transportKind())).isPresent();
    }

    private TransportSession connect(String host, int port, String credentialRef) {
        ConnectResult connected = ssh.connect(new ConnectionTarget(UUID.randomUUID().toString(), host, port),
                new ConnectSpec(credentialRef, PersistedManagementEndpointTrustResolver.scopeRef(host, port), Optional.empty()),
                Duration.ofSeconds(30));
        if (connected instanceof ConnectResult.Authenticated authenticated) return authenticated.session();
        throw new Abort(JobState.FAILED, NxosSwitchJobExecutor.connectReason(connected));
    }

    private void reject(String jobId, long epoch, String code) {
        leases.transitionState(jobId, epoch, JobState.CLAIMED, JobState.REJECTED, ACTOR, "nxos_configuration_claim_check", code);
    }
}
