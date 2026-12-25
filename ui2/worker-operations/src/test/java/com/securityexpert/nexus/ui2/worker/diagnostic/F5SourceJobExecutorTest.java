package com.securityexpert.nexus.ui2.worker.diagnostic;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.io.IOException;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import org.apache.sshd.server.SshServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.ArgumentCaptor;

import com.securityexpert.nexus.ui2.capability.GateRegistryFixtureLoader;
import com.securityexpert.nexus.ui2.capability.GateRegistryPort;
import com.securityexpert.nexus.ui2.capability.GateRow;
import com.securityexpert.nexus.ui2.jobs.JobState;
import com.securityexpert.nexus.ui2.jobs.lease.JobLeaseRepository;
import com.securityexpert.nexus.ui2.jobs.stepattempt.JobStepAttemptRepository;
import com.securityexpert.nexus.ui2.jobs.stepattempt.StepAttempt;
import com.securityexpert.nexus.ui2.persistence.device.DeviceConfirmFacts;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRecord;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.device.EndpointRecord;
import com.securityexpert.nexus.ui2.persistence.discovery.ManagementEndpointSshTrustRepository;
import com.securityexpert.nexus.ui2.persistence.discovery.SshHostKeyPolicyStore;
import com.securityexpert.nexus.ui2.platform.DeviceEnrollmentState;
import com.securityexpert.nexus.ui2.worker.transport.TestEndpointAdmission;
import com.securityexpert.nexus.ui2.worker.transport.ssh.PersistedManagementEndpointTrustResolver;
import com.securityexpert.nexus.ui2.worker.transport.ssh.SshCredentialMaterial;
import com.securityexpert.nexus.ui2.worker.transport.ssh.SshExecTransport;

/**
 * The {@code device_confirm_f5_bigip} executor end to end: the product's SSH transport against the in-process tmsh login of
 * {@link F5BigIpSshMeasurementJobExecutorTest}. Loopback only; synthetic names and addresses.
 */
class F5SourceJobExecutorTest {
    private static final String KEY_CHANGED = "0".repeat(64);

    @TempDir Path temporary;
    private final F5BigIpSshMeasurementJobExecutorTest.FakeDevice device = new F5BigIpSshMeasurementJobExecutorTest.FakeDevice();
    private final JobLeaseRepository leases = mock(JobLeaseRepository.class);
    private final JobStepAttemptRepository attempts = mock(JobStepAttemptRepository.class);
    private final DeviceRepository devices = mock(DeviceRepository.class);
    private final ManagementEndpointSshTrustRepository trust = mock(ManagementEndpointSshTrustRepository.class);
    private final SshHostKeyPolicyStore policy = mock(SshHostKeyPolicyStore.class);
    /** The steps the ledger holds, so a job claimed again finds what the first claim recorded. */
    private final List<Integer> ledger = new ArrayList<>();
    private String storedMode = "WARN";
    private SshServer server;
    private TestEndpointAdmission admission;
    private String password;

    @BeforeEach
    void start() throws IOException {
        server = F5BigIpSshMeasurementJobExecutorTest.serve(device, temporary);
        admission = new TestEndpointAdmission();
        password = device.password;
        when(trust.findActiveFingerprint(anyString(), anyInt(), anyString())).thenReturn(Optional.empty());
        when(trust.findActiveAlgorithms(anyString(), anyInt())).thenReturn(List.of());
        when(trust.enroll(anyString(), anyInt(), anyString(), anyString(), anyString(), any(), anyBoolean())).thenReturn(true);
        // The store's own rule for a class 0 read, over the stored mode of the test.
        when(policy.observe(anyString(), anyLong(), anyBoolean(), anyString(), anyString(), anyInt(), anyString(), anyString(),
                anyString())).thenAnswer(call -> SshHostKeyPolicyStore.permits(storedMode, "read", false, call.getArgument(2)));
        register("f5_bigip", DeviceEnrollmentState.DRAFT, false);
        when(leases.transitionState(anyString(), anyLong(), any(), any(), anyString(), anyString())).thenReturn(true);
        when(attempts.insertPreContact(anyString(), anyLong(), anyInt(), anyString(), anyString(), anyInt())).thenAnswer(call -> {
            ledger.add(call.getArgument(2));
            return "attempt-" + call.getArgument(2);
        });
        when(attempts.findByJobAndStep(anyString(), anyInt())).thenAnswer(call ->
                ledger.contains(call.<Integer>getArgument(1)) ? List.of(mock(StepAttempt.class)) : List.of());
        when(attempts.markBoundaryCrossed(anyString(), anyLong())).thenReturn(true);
        when(attempts.writeOutcome(anyString(), anyLong(), anyString(), any(), anyBoolean(), any(), any(), any())).thenReturn(true);
        when(devices.recordConfirmSuccess(anyString(), any(), anyString(), anyString())).thenReturn(true);
    }

    @AfterEach
    void stop() throws IOException {
        admission.close();
        server.stop(true);
    }

    private void register(String vendor, DeviceEnrollmentState state, boolean disabled) {
        when(devices.find("device-1")).thenReturn(Optional.of(new DeviceRecord("device-1", "gateway", vendor, "manual",
                Instant.now(), false, state, disabled, "credential-ref")));
        when(devices.findEndpointByDeviceId("device-1")).thenReturn(Optional.of(
                new EndpointRecord("endpoint-1", "device-1", "https", "127.0.0.1", Instant.now())));
    }

    private static GateRegistryPort gates() {
        List<GateRow> rows = GateRegistryFixtureLoader.loadFromStream(F5SourceJobExecutorTest.class.getClassLoader()
                .getResourceAsStream("capabilities/gate_registry_fixture.yaml"));
        return key -> rows.stream().filter(row -> row.key().equals(key)).toList();
    }

    private void confirm(GateRegistryPort registry) {
        // As Ui2WorkerMain wires it.
        var transport = new SshExecTransport(ref -> new SshCredentialMaterial("synthetic", password.toCharArray(), null),
                new PersistedManagementEndpointTrustResolver(trust, ref -> Optional.empty(), true), true, policy)
                .refusingChangedHostKey().withPasswordQuestionAnswer();
        var waits = new F5TmshShell.Waits(Duration.ofSeconds(10), Duration.ofMillis(300), Duration.ofMillis(300),
                Duration.ofMillis(500));
        new F5SourceJobExecutor(leases, attempts, devices, transport, registry, waits)
                .confirm("job-1", 1L, "device-1", "127.0.0.1", server.getPort(), "credential-ref");
    }

    private void confirm() {
        confirm(gates());
    }

    private void assertFinished(JobState state, String action, String reason) {
        verify(leases).transitionState(eq("job-1"), eq(1L), eq(JobState.EXECUTING), eq(state), eq("system:worker"), eq(action),
                eq(reason));
    }

    private void assertNotConfirmed() {
        verify(devices, never()).recordConfirmSuccess(anyString(), any(), anyString(), anyString());
    }

    private DeviceConfirmFacts confirmed() {
        var facts = ArgumentCaptor.forClass(DeviceConfirmFacts.class);
        verify(devices).recordConfirmSuccess(eq("device-1"), facts.capture(), eq("system:worker"), eq("confirm_completed"));
        return facts.getValue();
    }

    @Test
    void theFirstKeyIsRecordedOneLoginAndOneCommandEnrolTheUnitWithItsIdentityUnknown() {
        confirm();

        assertFinished(JobState.COMPLETED, "confirm_completed", "F5_CONFIRMED_IDENTITY_UNKNOWN");
        assertEquals(List.of("show sys version"), device.commands);
        assertEquals(1, device.passwordChecks.get());
        assertEquals(1, device.shells.get());
        verify(trust, times(1)).enroll(anyString(), anyInt(), anyString(), anyString(), anyString(), any(), anyBoolean());
        DeviceConfirmFacts facts = confirmed();
        assertEquals(Optional.of("15.1"), facts.observedSoftwareVersion(), "major.minor only");
        assertEquals(Optional.empty(), facts.observedHostname(), "the prompt is never read for a name");
        assertEquals(Optional.empty(), facts.observedModel());
        assertEquals(Optional.empty(), facts.observedHaRole());
        assertEquals(Optional.empty(), facts.recordedIdentityPrimary());
        assertEquals(Optional.empty(), facts.recordedIdentitySecondary());
        // The login and the command are each ledgered under the S1 gate before they are made.
        verify(attempts).insertPreContact("job-1", 1L, 0, "f5_read_s1", "read", 1);
        verify(attempts).insertPreContact("job-1", 1L, 1, "f5_read_s1", "read", 1);
    }

    @Test
    void theRecordedKeyIsAcceptedAgain() {
        confirm();
        var algorithm = ArgumentCaptor.forClass(String.class);
        var fingerprint = ArgumentCaptor.forClass(String.class);
        verify(trust).enroll(anyString(), anyInt(), algorithm.capture(), fingerprint.capture(), anyString(), any(), anyBoolean());
        when(trust.findActiveAlgorithms(anyString(), anyInt())).thenReturn(List.of(algorithm.getValue()));
        when(trust.findActiveFingerprint(anyString(), anyInt(), eq(algorithm.getValue())))
                .thenReturn(Optional.of(fingerprint.getValue()));
        ledger.clear();

        confirm();

        assertEquals(2, device.passwordChecks.get());
        assertEquals(List.of("show sys version", "show sys version"), device.commands);
        verify(trust, times(1)).enroll(anyString(), anyInt(), anyString(), anyString(), anyString(), any(), anyBoolean());
        verify(policy, never()).observe(anyString(), anyLong(), anyBoolean(), anyString(), anyString(), anyInt(), anyString(),
                anyString(), anyString());
    }

    @Test
    void aChangedKeyInWarnModeSendsNothingThePasswordIncludedAndIsRecorded() {
        assertChangedKeyRefused("WARN");
    }

    @Test
    void aChangedKeyInStrictModeSendsNothingThePasswordIncludedAndIsRecorded() {
        assertChangedKeyRefused("STRICT");
    }

    private void assertChangedKeyRefused(String mode) {
        storedMode = mode;
        when(trust.findActiveFingerprint(anyString(), anyInt(), anyString())).thenReturn(Optional.of(KEY_CHANGED));

        confirm();

        assertEquals(0, device.passwordChecks.get(), "the credential is never sent to a changed key");
        assertEquals(0, device.shells.get());
        assertEquals(List.of(), device.commands);
        assertFinished(JobState.FAILED, "confirm_failed", "HOST_KEY_MISMATCH");
        assertNotConfirmed();
        verify(policy).observe(eq("job-1"), eq(1L), eq(true), anyString(), eq("127.0.0.1"), anyInt(), anyString(), anyString(),
                eq(KEY_CHANGED));
    }

    @Test
    void aRefusedLoginIsTriedOnceAndReportedAsAuthFailed() {
        server.setUserAuthFactories(List.of(org.apache.sshd.server.auth.keyboard.UserAuthKeyboardInteractiveFactory.INSTANCE));
        password = UUID.randomUUID().toString();

        confirm();

        assertEquals(1, device.passwordChecks.get(), "one login attempt and no second one");
        assertEquals(List.of(), device.commands);
        assertFinished(JobState.FAILED, "confirm_failed", "AUTH_FAILED");
        assertNotConfirmed();
        // The offered methods stay in the step ledger.
        verify(attempts).writeOutcome("attempt-0", 1L, "EXPECTATION_UNMET", "AUTH_FAILED offered=keyboard-interactive", false,
                null, null, null);
    }

    @Test
    void aJobClaimedAgainNeverLogsInASecondTime() {
        password = UUID.randomUUID().toString();
        confirm();
        assertEquals(1, device.passwordChecks.get());

        confirm();

        assertEquals(1, device.passwordChecks.get(), "the ledgered login is not replayed");
        assertFinished(JobState.OUTCOME_UNKNOWN, "confirm_failed", "PRIOR_ATTEMPT_NOT_REPLAYED");
        assertNotConfirmed();
    }

    @Test
    void aLoginWithoutATerminalIsNotTmshAndNoCommandIsSent() {
        device.noTerminal = true;

        confirm();

        assertEquals(List.of(), device.commands);
        assertEquals(1, device.passwordChecks.get());
        assertFinished(JobState.FAILED, "confirm_failed", "TMSH_NOT_AVAILABLE");
        assertNotConfirmed();
    }

    @Test
    void aBashLoginShellIsNotTmshAndNothingIsSwitched() {
        device.bash = true;
        device.prompt = "[synthetic@FW-TANGO-04:Active:Standalone] ~ # ";

        confirm();

        assertEquals(List.of("show sys version"), device.commands);
        assertFinished(JobState.FAILED, "confirm_failed", "TMSH_NOT_AVAILABLE");
        assertNotConfirmed();
    }

    @Test
    void anAnswerWithoutAVersionDoesNotEnrol() {
        device.answers.put("show sys version", "");

        confirm();

        assertFinished(JobState.FAILED, "confirm_failed", "F5_VERSION_NOT_ANSWERED");
        assertNotConfirmed();
    }

    @Test
    void anotherVendorAnEnrolledOrDisabledUnitAndAMissingGateNeverLogIn() {
        register("cisco_nxos", DeviceEnrollmentState.DRAFT, false);
        confirm();
        register("f5_bigip", DeviceEnrollmentState.ENROLLED, false);
        confirm();
        register("f5_bigip", DeviceEnrollmentState.DRAFT, true);
        confirm();
        verify(leases, times(3)).transitionState(eq("job-1"), eq(1L), eq(JobState.CLAIMED), eq(JobState.REJECTED),
                eq("system:worker"), eq("confirm_claim_time_device_check"), eq("DEVICE_NOT_ELIGIBLE_AT_CLAIM_TIME"));

        register("f5_bigip", DeviceEnrollmentState.DRAFT, false);
        confirm(key -> List.of());
        verify(leases).transitionState(eq("job-1"), eq(1L), eq(JobState.CLAIMED), eq(JobState.REJECTED), eq("system:worker"),
                eq("confirm_claim_time_device_check"), eq("F5_READ_GATE_NOT_KNOWN"));

        assertEquals(0, device.passwordChecks.get());
        assertTrue(ledger.isEmpty());
    }
}
