package com.securityexpert.nexus.ui2.worker.inventory.nxosread;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockingDetails;
import static org.mockito.Mockito.when;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.capability.GateRegistryFixtureLoader;
import com.securityexpert.nexus.ui2.capability.GateRegistryPort;
import com.securityexpert.nexus.ui2.capability.GateRow;
import com.securityexpert.nexus.ui2.jobs.JobState;
import com.securityexpert.nexus.ui2.jobs.lease.JobLeaseRepository;
import com.securityexpert.nexus.ui2.jobs.stepattempt.JobStepAttemptRepository;
import com.securityexpert.nexus.ui2.jobs.transport.ApiTarget;
import com.securityexpert.nexus.ui2.jobs.transport.ConnectResult;
import com.securityexpert.nexus.ui2.jobs.transport.ConnectSpec;
import com.securityexpert.nexus.ui2.jobs.transport.ConnectionTarget;
import com.securityexpert.nexus.ui2.jobs.transport.DeviceTransport;
import com.securityexpert.nexus.ui2.jobs.transport.ExecResult;
import com.securityexpert.nexus.ui2.jobs.transport.ExecSpec;
import com.securityexpert.nexus.ui2.jobs.transport.FetchResult;
import com.securityexpert.nexus.ui2.jobs.transport.FetchSpec;
import com.securityexpert.nexus.ui2.jobs.transport.LineSink;
import com.securityexpert.nexus.ui2.jobs.transport.StreamedInteractiveResult;
import com.securityexpert.nexus.ui2.jobs.transport.StreamedInteractiveResult.Kind;
import com.securityexpert.nexus.ui2.jobs.transport.TransportSession;
import com.securityexpert.nexus.ui2.jobs.transport.XmlApiResult;
import com.securityexpert.nexus.ui2.jobs.transport.XmlApiSpec;
import com.securityexpert.nexus.ui2.persistence.artefact.ArtefactRef;
import com.securityexpert.nexus.ui2.persistence.artefact.ArtefactStore;
import com.securityexpert.nexus.ui2.persistence.device.DeviceInventoryWriteRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRecord;
import com.securityexpert.nexus.ui2.persistence.device.EndpointRecord;
import com.securityexpert.nexus.ui2.persistence.device.switchread.SwitchConfigRepository;
import com.securityexpert.nexus.ui2.platform.DeviceEnrollmentState;

/**
 * The configuration text read against a scripted NX-OS shell and an in-memory artefact store: no socket or device contact;
 * synthetic names and addresses only, and the secret-shaped value is built at run time. Proves the one literal, what a cut
 * answer and a wrong host key leave, that other devices and a switch the approval does not name are refused, the ten kept versions and that the
 * same text adds none.
 */
class NxosSwitchConfigJobExecutorTest {

    private static final String SWITCH = UUID.randomUUID().toString();
    private static final String SECRET = "Zx" + UUID.randomUUID().toString().replace("-", "");

    private static String configuration(String time, String description) {
        return "\n!Command: show running-config\n!Time: " + time + "\n\nversion 9.3(1)\n"
                + "snmp-server community " + SECRET + " group network-operator\n"
                + "interface Ethernet1/1\n  description " + description + "\n";
    }

    private static final class Shell implements DeviceTransport {
        final List<String> commands = new ArrayList<>();
        final List<String> markers = new ArrayList<>();
        final List<Integer> timeouts = new ArrayList<>();
        Kind kind = Kind.COMPLETED;
        String answer = configuration("Thu Dec 24 10:00:00 2026", "SYNTH-A");
        ConnectResult refusal;
        int connects;
        int disconnects;

        @Override public ConnectResult connect(ConnectionTarget target, ConnectSpec spec, Duration timeout) {
            connects++;
            return refusal != null ? refusal : new ConnectResult.Authenticated(() -> "s1");
        }

        @Override public StreamedInteractiveResult execInteractiveStreaming(TransportSession session, ExecSpec spec,
                Duration timeout, String pagerMarker, LineSink sink) {
            commands.add(spec.command());
            markers.add(pagerMarker);
            timeouts.add((int) timeout.toSeconds());
            try {
                for (String line : answer.split("\n")) sink.line(line);
            } catch (IOException refused) {
                return new StreamedInteractiveResult(Kind.SINK_ABORTED, 0, 0, 0);
            }
            return new StreamedInteractiveResult(kind, 1, 1, 0);
        }

        @Override public ExecResult exec(TransportSession session, ExecSpec spec, Duration timeout) { throw new AssertionError(); }
        @Override public ExecResult execInteractive(TransportSession session, ExecSpec spec, Duration timeout) {
            throw new AssertionError("the streaming form keeps the answer out of the transcript");
        }
        @Override public FetchResult fetch(TransportSession session, FetchSpec spec, Duration timeout) { throw new AssertionError(); }
        @Override public XmlApiResult xmlApiCall(ApiTarget target, XmlApiSpec spec, Duration timeout) { throw new AssertionError(); }
        @Override public void disconnect(TransportSession session) { disconnects++; }
    }

    /** Holds the plaintext under an opaque reference, as the encrypted store does under a ciphertext file. */
    private static final class Store implements ArtefactStore {
        final Map<String, byte[]> files = new LinkedHashMap<>();
        boolean full;

        @Override public void checkQuota() throws IOException {
            if (full) throw new QuotaExceededException(1, 1, 0);
        }

        @Override public ArtefactHandle open(String deviceId, String jobId, String vendor, boolean gzip) {
            assertEquals("cisco_nxos", vendor);
            ByteArrayOutputStream bytes = new ByteArrayOutputStream();
            return new ArtefactHandle() {
                @Override public OutputStream sink() { return bytes; }
                @Override public ArtefactMetadata finish() {
                    ArtefactRef ref = new ArtefactRef(UUID.randomUUID().toString());
                    files.put(ref.value(), bytes.toByteArray());
                    return new ArtefactMetadata(ref, "p", bytes.size(), "c", bytes.size(), "none", "key-1", new byte[] {1});
                }
                @Override public void close() { }
            };
        }

        @Override public InputStream retrieve(ArtefactRef ref, byte[] wrappedDataKey, boolean gzip) {
            return new ByteArrayInputStream(files.get(ref.value()));
        }

        @Override public boolean delete(ArtefactRef ref) {
            return files.remove(ref.value()) != null;
        }
    }

    private static final class Versions implements SwitchConfigRepository {
        final List<Version> rows = new ArrayList<>();

        @Override public List<Version> versions(String deviceId) {
            return rows.stream().filter(v -> v.deviceId().equals(deviceId))
                    .sorted((a, b) -> b.firstReadAt().compareTo(a.firstReadAt())).toList();
        }
        @Override public void add(Version version) { rows.add(version); }
        @Override public void seenAgain(String versionId, Instant readAt) {
            rows.replaceAll(v -> !v.versionId().equals(versionId) ? v : new Version(v.versionId(), v.deviceId(), v.jobId(),
                    v.artefactRef(), v.wrappedDataKey(), v.keyId(), v.contentSha256(), v.plaintextBytes(), v.lineCount(),
                    v.firstReadAt(), readAt));
        }
        @Override public void delete(String versionId) { rows.removeIf(v -> v.versionId().equals(versionId)); }
        @Override public Optional<LastJob> lastJob(String deviceId, List<String> jobTypes) { return Optional.empty(); }
    }

    private static final List<GateRow> FIXTURE = GateRegistryFixtureLoader.loadFromStream(NxosSwitchConfigJobExecutorTest.class
            .getClassLoader().getResourceAsStream("capabilities/gate_registry_fixture.yaml"));

    private final JobLeaseRepository leases = mock(JobLeaseRepository.class);
    private final JobStepAttemptRepository attempts = mock(JobStepAttemptRepository.class);
    private final DeviceInventoryWriteRepository devices = mock(DeviceInventoryWriteRepository.class);
    private final Shell shell = new Shell();
    private final Store store = new Store();
    private final Versions versions = new Versions();
    private String approved = SWITCH;
    private Instant now = Instant.parse("2026-12-24T10:00:00Z");
    private String finalState;
    private String finalReason;

    @BeforeEach
    void harness() {
        when(leases.transitionState(anyString(), anyLong(), any(), any(), anyString(), anyString())).thenReturn(true);
        when(leases.transitionState(anyString(), anyLong(), any(), any(), anyString(), anyString(), any())).thenAnswer(call -> {
            finalState = call.getArgument(3, JobState.class).name();
            finalReason = call.getArgument(6);
            return true;
        });
        when(attempts.findByJobAndStep(anyString(), anyInt())).thenReturn(List.of());
        when(attempts.insertPreContact(anyString(), anyLong(), anyInt(), anyString(), anyString(), anyInt())).thenReturn("attempt-1");
        when(attempts.markBoundaryCrossed(anyString(), anyLong())).thenReturn(true);
        when(attempts.writeOutcome(anyString(), anyLong(), anyString(), any(), anyBoolean(), any(), any(), any())).thenReturn(true);
        when(devices.findEndpointByDeviceId(SWITCH)).thenReturn(Optional.of(
                new EndpointRecord("endpoint-1", SWITCH, "ssh_exec", "192.0.2.10", Instant.EPOCH)));
        device("cisco_nxos", DeviceEnrollmentState.ENROLLED);
    }

    private void device(String vendor, DeviceEnrollmentState state) {
        when(devices.find(SWITCH)).thenReturn(Optional.of(new DeviceRecord(SWITCH, "gateway", vendor, "manual_registration",
                Instant.EPOCH, false, state, false, "credential-ref")));
    }

    private void read() {
        GateRegistryPort gates = key -> FIXTURE.stream().filter(r -> r.key().equals(key)).toList();
        new NxosSwitchConfigJobExecutor(leases, attempts, devices, shell, gates, versions, store,
                Clock.fixed(now, ZoneOffset.UTC), approved).read("job-1", 1, SWITCH, "192.0.2.10", 22, "credential-ref");
        now = now.plusSeconds(60);
    }

    @Test
    void theOneLiteralIsSentOnceOnOneSessionAndTheTextGoesToTheArtefactStoreOnly() {
        read();

        assertEquals(List.of("show running-config"), shell.commands);
        assertEquals(List.of("--More--"), shell.markers);
        assertEquals(List.of(300), shell.timeouts);
        assertEquals(1, shell.connects);
        assertEquals(1, shell.disconnects);
        assertEquals("COMPLETED", finalState);
        assertEquals("NXOS_CONFIGURATION_STORED", finalReason);
        assertEquals(1, versions.rows.size());
        assertTrue(new String(store.files.values().iterator().next(), StandardCharsets.UTF_8).contains(SECRET));
        // Nothing handed to the job, the attempt ledger or the version row holds any of the text.
        String recorded = versions.rows.toString() + mockingDetails(leases).getInvocations()
                + mockingDetails(attempts).getInvocations();
        assertFalse(recorded.contains(SECRET));
        assertFalse(recorded.contains("SYNTH-A"));
    }

    @Test
    void theSameTextAddsNoVersionAndOnlyMovesTheReadTime() {
        read();
        shell.answer = configuration("Thu Dec 24 11:00:00 2026", "SYNTH-A");
        read();

        assertEquals("NXOS_CONFIGURATION_UNCHANGED", finalReason);
        assertEquals(1, versions.rows.size());
        assertEquals(1, store.files.size());
        assertEquals(Instant.parse("2026-12-24T10:00:00Z"), versions.rows.get(0).firstReadAt());
        assertEquals(Instant.parse("2026-12-24T10:01:00Z"), versions.rows.get(0).lastReadAt());
    }

    @Test
    void theNewestTenVersionsThatDifferAreKept() {
        for (int i = 0; i < 12; i++) {
            shell.answer = configuration("t", "SYNTH-" + i);
            read();
        }

        assertEquals(10, versions.rows.size());
        assertEquals(10, store.files.size(), "an expired version's artefact is removed");
        String kept = versions.rows.stream().map(v -> new String(store.files.get(v.artefactRef()), StandardCharsets.UTF_8))
                .reduce("", String::concat);
        assertFalse(kept.contains("SYNTH-0\n"));
        assertFalse(kept.contains("SYNTH-1\n"));
        assertTrue(kept.contains("SYNTH-11\n"));
    }

    @Test
    void anAnswerThatDidNotEndAtThePromptReplacesNothing() {
        read();
        for (Kind cut : List.of(Kind.TIMED_OUT, Kind.SESSION_LOST, Kind.CLI_ERROR)) {
            shell.kind = cut;
            shell.answer = configuration("t", "SYNTH-CUT");
            read();
            assertEquals("FAILED", finalState, cut.name());
        }
        assertEquals("COMMAND_REFUSED", finalReason);
        shell.kind = Kind.COMPLETED;
        shell.answer = "% synthetic refusal";
        read();
        assertEquals("CONFIG_ANSWER_NOT_RECOGNISED", finalReason);
        shell.answer = configuration("t", "x".repeat(33 * 1024 * 1024));
        read();
        assertEquals("OVER_LIMIT", finalReason);
        assertEquals(1, versions.rows.size());
        assertEquals(1, store.files.size());
    }

    @Test
    void aWrongHostKeySendsNothing() {
        shell.refusal = new ConnectResult.HostKeyRejected("HOST_KEY_MISMATCH");
        read();

        assertTrue(shell.commands.isEmpty());
        assertEquals(1, shell.connects, "no retry");
        assertEquals("FAILED", finalState);
        assertEquals("HOST_KEY_MISMATCH", finalReason);
        assertTrue(versions.rows.isEmpty());
    }

    @Test
    void anotherDeviceADraftSwitchAndASwitchTheApprovalDoesNotNameAreRefusedWithoutAConnection() {
        device("cisco_apic", DeviceEnrollmentState.ENROLLED);
        read();
        assertEquals("REJECTED", finalState);
        device("cisco_nxos", DeviceEnrollmentState.DRAFT);
        read();
        assertEquals("REJECTED", finalState);
        device("cisco_nxos", DeviceEnrollmentState.ENROLLED);
        for (String setting : new String[] {UUID.randomUUID().toString(), null, "", "not-a-device-id"}) {
            approved = setting;
            finalState = null;
            finalReason = null;
            read();
            assertEquals("REJECTED", finalState, String.valueOf(setting));
            assertEquals("APPROVAL_COVERS_ONE_SWITCH", finalReason, String.valueOf(setting));
        }
        assertEquals(0, shell.connects);
    }

    @Test
    void aFullStoreCostsNoDeviceWork() {
        store.full = true;
        read();

        assertEquals("ARTEFACT_STORE_QUOTA_EXCEEDED", finalReason);
        assertEquals(0, shell.connects);
    }
}
