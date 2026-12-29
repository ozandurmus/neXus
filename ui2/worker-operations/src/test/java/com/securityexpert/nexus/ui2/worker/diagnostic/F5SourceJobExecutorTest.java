package com.securityexpert.nexus.ui2.worker.diagnostic;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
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
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.function.UnaryOperator;
import java.util.stream.Collectors;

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
import com.securityexpert.nexus.ui2.jobs.diagnostic.F5BigIpRead;
import com.securityexpert.nexus.ui2.jobs.lease.JobLeaseRepository;
import com.securityexpert.nexus.ui2.jobs.stepattempt.JobStepAttemptRepository;
import com.securityexpert.nexus.ui2.jobs.stepattempt.StepAttempt;
import com.securityexpert.nexus.ui2.persistence.artefact.CredentialFailureAlertRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceConfirmFacts;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRecord;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.device.EndpointRecord;
import com.securityexpert.nexus.ui2.persistence.discovery.ManagementEndpointSshTrustRepository;
import com.securityexpert.nexus.ui2.persistence.discovery.SshHostKeyPolicyStore;
import com.securityexpert.nexus.ui2.persistence.topology.F5LoginHistory;
import com.securityexpert.nexus.ui2.persistence.topology.F5LoginRuns;
import com.securityexpert.nexus.ui2.persistence.topology.TopologyRow;
import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository;
import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.Outcome;
import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.Request;
import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.RequestResult;
import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.RunState;
import com.securityexpert.nexus.ui2.platform.DeviceEnrollmentState;
import com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime;
import com.securityexpert.nexus.ui2.worker.transport.TestEndpointAdmission;
import com.securityexpert.nexus.ui2.worker.transport.ssh.PersistedManagementEndpointTrustResolver;
import com.securityexpert.nexus.ui2.worker.transport.ssh.SshCredentialMaterial;
import com.securityexpert.nexus.ui2.worker.transport.ssh.SshExecTransport;

/**
 * The {@code device_confirm_f5_bigip} and {@code f5_bigip_topology_read} executor end to end: the product's SSH transport
 * against the in-process tmsh login of {@link F5BigIpSshMeasurementJobExecutorTest}. Loopback only; synthetic names and
 * addresses.
 */
class F5SourceJobExecutorTest {
    private static final String KEY_CHANGED = "0".repeat(64);
    /** S1 to S10 byte for byte as F5_REGULAR_READ_CONTRACT_2026_12_25.md lists them, written out here on purpose. */
    private static final List<String> CONTRACT_LITERALS = List.of(
            "show sys version",
            "list auth partition",
            "list net route-domain id parent partition strict vlans",
            "list net self",
            "list net route",
            "show net route static dynamic field-fmt",
            "list ltm virtual recursive",
            "list ltm pool recursive",
            "list ltm snatpool recursive",
            "list ltm snat-translation recursive");

    @TempDir Path temporary;
    private final F5BigIpSshMeasurementJobExecutorTest.FakeDevice device = new F5BigIpSshMeasurementJobExecutorTest.FakeDevice();
    private final JobLeaseRepository leases = mock(JobLeaseRepository.class);
    private final JobStepAttemptRepository attempts = mock(JobStepAttemptRepository.class);
    private final DeviceRepository devices = mock(DeviceRepository.class);
    private final ManagementEndpointSshTrustRepository trust = mock(ManagementEndpointSshTrustRepository.class);
    private final SshHostKeyPolicyStore policy = mock(SshHostKeyPolicyStore.class);
    private final CredentialFailureAlertRepository alerts = mock(CredentialFailureAlertRepository.class);
    private final Storage storage = new Storage();
    /** Another F5 login job with this credential is running. */
    private boolean credentialInUse;
    /** The run this job belongs to (null: a person started it by itself) and what the unit's own last login said. */
    private F5LoginHistory.Run run;
    private boolean unitLastRefused;
    private UnaryOperator<Duration> answerWait = UnaryOperator.identity();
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

    private F5SourceJobExecutor executor(GateRegistryPort registry) {
        // As Ui2WorkerMain wires it.
        var transport = new SshExecTransport(ref -> new SshCredentialMaterial("synthetic", password.toCharArray(), null),
                new PersistedManagementEndpointTrustResolver(trust, ref -> Optional.empty(), true), true, policy)
                .refusingChangedHostKey().withPasswordQuestionAnswer();
        var waits = new F5TmshShell.Waits(Duration.ofSeconds(10), Duration.ofMillis(300), Duration.ofMillis(300),
                Duration.ofMillis(500));
        F5LoginRuns logins = (credential, exceptJob, jobTypes, states) -> {
            assertEquals("credential-ref", credential);
            assertEquals("job-1", exceptJob);
            assertEquals(F5BigIpRead.LOGIN_JOB_TYPES, jobTypes);
            assertEquals(List.of("CLAIMED", "EXECUTING"), states);
            return credentialInUse;
        };
        F5LoginHistory history = new F5LoginHistory() {
            @Override public Map<String, Unit> units() {
                return Map.of("device-1", new Unit(unitLastRefused, Optional.empty()));
            }

            @Override public Optional<Run> run(String jobId, String credentialReferenceId) {
                return Optional.ofNullable(run);
            }
        };
        return new F5SourceJobExecutor(leases, attempts, devices, transport, registry, storage, new byte[32], alerts, logins,
                history,
                waits, Clock.systemUTC(), answerWait);
    }

    private void confirm(GateRegistryPort registry) {
        executor(registry).confirm("job-1", 1L, "device-1", "127.0.0.1", server.getPort(), "credential-ref");
    }

    private void read() {
        executor(gates()).read("job-1", 1L, "device-1", "127.0.0.1", server.getPort(), "credential-ref");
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

    /** The unit asks {@code questions} instead of one hidden password question; returns what it received. */
    private List<List<String>> unitAsks(String instruction, boolean echo, String... questions) {
        List<List<String>> received = new java.util.concurrent.CopyOnWriteArrayList<>();
        server.setUserAuthFactories(List.of(org.apache.sshd.server.auth.keyboard.UserAuthKeyboardInteractiveFactory.INSTANCE));
        server.setKeyboardInteractiveAuthenticator(
                new org.apache.sshd.server.auth.keyboard.KeyboardInteractiveAuthenticator() {
                    @Override public org.apache.sshd.server.auth.keyboard.InteractiveChallenge generateChallenge(
                            org.apache.sshd.server.session.ServerSession session, String user, String lang, String methods) {
                        var challenge = new org.apache.sshd.server.auth.keyboard.InteractiveChallenge();
                        challenge.setInteractionName("");
                        challenge.setInteractionInstruction(instruction);
                        challenge.setLanguageTag("");
                        for (String question : questions) challenge.addPrompt(question, echo);
                        return challenge;
                    }

                    @Override public boolean authenticate(org.apache.sshd.server.session.ServerSession session, String user,
                            List<String> responses) {
                        received.add(List.copyOf(responses));
                        return false;
                    }
                });
        return received;
    }

    private void assertLoginWord(String word) {
        verify(attempts).writeOutcome("attempt-0", 1L, "EXPECTATION_UNMET", "LOGIN_QUESTION_NOT_ANSWERED " + word, false,
                null, null, null);
    }

    @Test
    void aConfirmThatMeetsTwoQuestionsSendsNoPasswordOpensNoAlertAndSaysWhy() {
        var received = unitAsks("", false, "Password: ", "Token: ");

        confirm();

        assertEquals(List.of(), received);
        assertEquals(0, device.passwordChecks.get());
        assertFinished(JobState.FAILED, "confirm_failed", "LOGIN_QUESTION_NOT_ANSWERED_PROMPTS_2");
        assertLoginWord("prompts=2");
        assertNotConfirmed();
        verify(alerts, never()).recordAuthenticationFailure(anyString(), anyString(), anyString(), anyString());
        verify(alerts, never()).closeOnSuccess(anyString());
    }

    @Test
    void aReadThatMeetsAPasswordChangeSendsNoPasswordAndOpensNoAlert() {
        enrolledUnit();
        var received = unitAsks("Your password has expired.", false, "Password: ");

        read();

        assertEquals(List.of(), received);
        assertEquals(List.of(), device.commands);
        assertEquals(RunState.FAILED, storage.state);
        assertEquals("LOGIN_QUESTION_NOT_ANSWERED_CHANGE_TEXT", storage.failureCode);
        assertReadFinished(JobState.FAILED, "LOGIN_QUESTION_NOT_ANSWERED_CHANGE_TEXT");
        assertLoginWord("change_text");
        verify(alerts, never()).recordAuthenticationFailure(anyString(), anyString(), anyString(), anyString());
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

    // ------------------------------------------------------------------ the read (contract section 4)

    /** An enrolled unit whose synthetic answers carry an address and a name in every class the parsers keep. */
    private void enrolledUnit() {
        register("f5_bigip", DeviceEnrollmentState.ENROLLED, false);
        device.answers.put("list net self", """
                net self SIERRA/TANGO-self {
                    address 192.0.2.10/24
                    traffic-group traffic-group-local-only
                    vlan romeo-vlan
                }""");
        device.answers.put("list net route", """
                net route ROMEO/sierra-route {
                    gw 192.0.2.1
                    network 198.51.100.0/24
                }""");
    }

    private void assertLoggedOut() throws InterruptedException {
        long deadline = System.nanoTime() + Duration.ofSeconds(10).toNanos();
        while (!server.getActiveSessions().isEmpty() && System.nanoTime() < deadline) Thread.sleep(50);
        assertTrue(server.getActiveSessions().isEmpty(), "the session is closed");
    }

    private void assertReadFinished(JobState state, String reason) {
        assertFinished(state, "f5_read_finished", reason);
    }

    private void assertRefused(String code) {
        verify(leases).transitionState(eq("job-1"), eq(1L), eq(JobState.CLAIMED), eq(JobState.REJECTED), eq("system:worker"),
                eq("f5_read_claim_check"), eq(code));
    }

    private Outcome outcome(Request request) {
        return storage.results.get(request).outcome();
    }

    private String columns(Request request) {
        return storage.results.get(request).rows().stream().map(TopologyRow::columns).flatMap(c -> c.values().stream())
                .map(v -> v instanceof String[] a ? String.join(",", a) : String.valueOf(v)).collect(Collectors.joining(" "));
    }

    @Test
    void theReadSendsTheTenContractCommandsInOrderOnOneLoginAndStoresNoName() throws InterruptedException {
        enrolledUnit();

        read();

        assertEquals(CONTRACT_LITERALS, device.commands);
        assertEquals(1, device.passwordChecks.get());
        assertEquals(1, device.shells.get());
        verify(attempts).insertPreContact("job-1", 1L, 0, "f5_read_s1", "read", 1);
        for (int row = 1; row <= 10; row++) {
            verify(attempts).insertPreContact("job-1", 1L, row, "f5_read_s" + row, "read", 1);
        }
        assertEquals(1, storage.started);
        for (Request request : List.of(Request.S1, Request.S2, Request.S3, Request.S4, Request.S5, Request.S6, Request.S7)) {
            assertEquals(Outcome.OK, outcome(request), request.name());
        }
        // Contract 7: pools and source translation objects are counted only until their parser is validated.
        for (Request request : List.of(Request.S8, Request.S9, Request.S10)) {
            assertEquals(Outcome.PARSER_NOT_VALIDATED, outcome(request), request.name());
            assertEquals(1, storage.results.get(request).objectCount(), request.name());
            assertTrue(storage.results.get(request).rows().isEmpty(), request.name());
        }
        assertTrue(columns(Request.S4).contains("192.0.2.10/24"), columns(Request.S4));
        assertTrue(columns(Request.S5).contains("198.51.100.0/24"), columns(Request.S5));
        assertFalse(storage.results.get(Request.S7).rows().isEmpty());
        // Numbers by kind and by absent setting go with the S7 record: the one server lists no policies and no source.
        var counts = storage.results.get(Request.S7).settingCounts();
        assertEquals(1, counts.get("kind_unknown"));
        assertEquals(0, counts.get("kind_forwarding"));
        assertEquals(1, counts.get("absent_policies"));
        assertEquals(1, counts.get("absent_source"));
        assertEquals(0, counts.get("absent_source_address_translation"));
        assertEquals(0, counts.get("absent_ip_protocol"));
        assertEquals(0, counts.get("unmodelled"));
        assertEquals(0, counts.get("forwarding_absent_policies"));
        var server = storage.results.get(Request.S7).rows().get(0).columns();
        assertEquals("yes", server.get("source_any"));
        assertEquals("no", server.get("policies_present"));
        assertEquals("no", server.get("unmodelled_setting"));
        // This answer writes the destination with a folder prefix, which is not read: unknown, not "not any".
        assertEquals("unknown", server.get("port_any"));
        for (Request request : Request.values()) {
            if (request.kind() != TopologySourceRepository.SourceKind.F5_BIGIP) continue;
            for (String name : List.of("TANGO", "ROMEO", "SIERRA", "tango", "romeo", "sierra", "Common", "FW-TANGO-04")) {
                assertFalse(columns(request).contains(name), request + " holds no name: " + columns(request));
            }
        }
        assertEquals(RunState.PARTIAL, storage.state);
        assertEquals("CLASS_NOT_READ", storage.failureCode);
        assertReadFinished(JobState.COMPLETED, "F5_READ_POOLS_NOT_EVALUATED");
        verify(alerts).closeOnSuccess("credential-ref");
        assertLoggedOut();
    }

    @Test
    void aRunInWhichEveryRowAnswersIsCompleteAndABlankRowIsNotConfirmedEmpty() {
        enrolledUnit();
        for (String literal : CONTRACT_LITERALS.subList(7, 10)) device.answers.put(literal, "");

        read();

        assertEquals(Outcome.NO_OBJECTS_RETURNED, outcome(Request.S8));
        assertEquals(RunState.COMPLETE, storage.state);
        assertEquals(null, storage.failureCode);
        assertReadFinished(JobState.COMPLETED, "F5_READ_COMPLETE");
    }

    @Test
    void aReadClaimedAgainNeverLogsInASecondTime() {
        enrolledUnit();
        read();

        read();

        assertEquals(1, device.passwordChecks.get(), "the ledgered login is not replayed");
        assertEquals(10, device.commands.size());
        assertEquals(1, storage.started);
        assertReadFinished(JobState.OUTCOME_UNKNOWN, "PRIOR_ATTEMPT_NOT_REPLAYED");
    }

    @Test
    void aSessionLostInTheMiddleKeepsWhatWasReadSendsNoMoreAndDoesNotLogInAgain() throws InterruptedException {
        enrolledUnit();
        device.dropAt = "list net self";

        read();

        assertEquals(CONTRACT_LITERALS.subList(0, 4), device.commands);
        assertEquals(1, device.passwordChecks.get());
        assertEquals(Outcome.OK, outcome(Request.S3));
        assertEquals(Outcome.UNREADABLE, outcome(Request.S4));
        for (Request request : List.of(Request.S5, Request.S6, Request.S7, Request.S8, Request.S9, Request.S10)) {
            assertEquals(Outcome.NOT_SENT, outcome(request), request.name());
        }
        assertEquals(RunState.PARTIAL, storage.state);
        assertEquals("SESSION_LOST", storage.failureCode);
        assertReadFinished(JobState.COMPLETED, "F5_READ_PARTIAL");
        assertLoggedOut();
    }

    @Test
    void aRowThatTimesOutIsFollowedByTheNextRowOnANewShellOfTheSameLogin() throws InterruptedException {
        enrolledUnit();
        device.hangOn = "list net self";
        answerWait = approved -> Duration.ofSeconds(3);

        read();

        assertEquals(CONTRACT_LITERALS, device.commands, "each sent once, the timed out one too");
        assertEquals(1, device.passwordChecks.get());
        assertEquals(2, device.shells.get());
        assertEquals(Outcome.TIMEOUT, outcome(Request.S4));
        assertEquals(Outcome.OK, outcome(Request.S5));
        assertEquals(RunState.PARTIAL, storage.state);
        assertReadFinished(JobState.COMPLETED, "F5_READ_PARTIAL");
        assertLoggedOut();
    }

    @Test
    void aReadOfALoginThatIsNotTmshStopsAfterS1AndLogsOut() throws InterruptedException {
        enrolledUnit();
        device.bash = true;
        device.prompt = "[synthetic@FW-TANGO-04:Active:Standalone] ~ # ";

        read();

        assertEquals(List.of("show sys version"), device.commands);
        assertEquals(RunState.FAILED, storage.state);
        assertReadFinished(JobState.FAILED, "TMSH_NOT_AVAILABLE");
        assertLoggedOut();
    }

    @Test
    void aReadOfAUnitWithAChangedKeySendsNothingThePasswordIncluded() {
        enrolledUnit();
        when(trust.findActiveFingerprint(anyString(), anyInt(), anyString())).thenReturn(Optional.of(KEY_CHANGED));

        read();

        assertEquals(0, device.passwordChecks.get());
        assertEquals(List.of(), device.commands);
        assertEquals("HOST_KEY_MISMATCH", storage.failureCode);
        assertEquals(RunState.FAILED, storage.state);
        assertReadFinished(JobState.FAILED, "HOST_KEY_MISMATCH");
        verify(alerts, never()).recordAuthenticationFailure(anyString(), anyString(), anyString(), anyString());
    }

    @Test
    void aRefusedLoginOpensTheAlertOfTheCredentialAndIsNotTriedAgain() {
        enrolledUnit();
        server.setUserAuthFactories(List.of(org.apache.sshd.server.auth.keyboard.UserAuthKeyboardInteractiveFactory.INSTANCE));
        password = UUID.randomUUID().toString();

        read();

        assertEquals(1, device.passwordChecks.get());
        assertEquals(List.of(), device.commands);
        verify(alerts).recordAuthenticationFailure("credential-ref", "f5_bigip", "job-1", "device-1");
        assertReadFinished(JobState.FAILED, "AUTH_FAILED");
    }

    @Test
    void aReadStartedByHandWhileTheAccountIsHeldLogsInOnceAndClosesTheAlert() {
        enrolledUnit();
        when(alerts.hasOpenAlert("credential-ref")).thenReturn(true);

        read();

        assertEquals(1, device.passwordChecks.get());
        verify(alerts).closeOnSuccess("credential-ref");
    }

    @Test
    void aBusyCredentialIsDeferredAndAUnitThatIsNotEnrolledIsRefusedWithoutContact() {
        enrolledUnit();
        credentialInUse = true;
        // The job is put back by the claim loop, not ended.
        assertThrows(EndpointRuntime.AdmissionWait.class, this::read);
        verify(leases, never()).transitionState(anyString(), anyLong(), any(), any(), anyString(), anyString());

        credentialInUse = false;
        register("f5_bigip", DeviceEnrollmentState.DRAFT, false);
        read();
        assertRefused("DEVICE_NOT_ELIGIBLE_AT_CLAIM_TIME");

        assertEquals(0, device.passwordChecks.get());
        assertEquals(0, storage.started);
        assertTrue(ledger.isEmpty());
    }

    /** The storage: what a run was ended with; a data request not named is NOT_SENT, as the real one records it. */
    private void refuseLogins() {
        server.setUserAuthFactories(List.of(org.apache.sshd.server.auth.keyboard.UserAuthKeyboardInteractiveFactory.INSTANCE));
        password = UUID.randomUUID().toString();
    }

    private void refusedReadWith(F5LoginHistory.Run ofRun, int refusedUnitsInAlert) {
        enrolledUnit();
        refuseLogins();
        run = ofRun;
        when(alerts.recordAuthenticationFailure(anyString(), anyString(), anyString(), anyString())).thenReturn(
                new CredentialFailureAlertRepository.Recorded(true, true, refusedUnitsInAlert, 0, Optional.empty()));
        read();
        assertReadFinished(JobState.FAILED, "AUTH_FAILED");
    }

    @Test
    void theRefusedFirstLoginOfARunHoldsTheAccount() {
        refusedReadWith(new F5LoginHistory.Run(0, 0), 1);
        verify(alerts).hold("credential-ref", "device-1");
    }

    @Test
    void oneUnitRefusedLaterInARunDoesNotHold() {
        refusedReadWith(new F5LoginHistory.Run(3, 0), 1);
        verify(alerts, never()).hold(anyString(), anyString());
    }

    @Test
    void theSecondRefusedUnitOfARunHoldsEvenAfterALoginInBetweenClosedTheAlert() {
        refusedReadWith(new F5LoginHistory.Run(3, 1), 1);
        verify(alerts).hold("credential-ref", "device-1");
    }

    @Test
    void oneHandStartedRefusalDoesNotHoldAndASecondRefusedUnitDoes() {
        refusedReadWith(null, 1);
        verify(alerts, never()).hold(anyString(), anyString());
        ledger.clear();
        when(alerts.recordAuthenticationFailure(anyString(), anyString(), anyString(), anyString())).thenReturn(
                new CredentialFailureAlertRepository.Recorded(false, true, 2, 0, Optional.empty()));
        read();
        verify(alerts).hold("credential-ref", "device-1");
    }

    @Test
    void aUnitAlreadyRefusedLastTimeSetsNoHoldWhenTriedByHandAgain() {
        unitLastRefused = true;
        refusedReadWith(null, 2);
        verify(alerts, never()).hold(anyString(), anyString());
    }

    @Test
    void aLoginThatCannotBeReachedCountsForNothing() {
        enrolledUnit();
        run = new F5LoginHistory.Run(0, 1);
        int closed = server.getPort();
        try {
            server.stop(true);
        } catch (IOException failure) {
            throw new java.io.UncheckedIOException(failure);
        }
        executor(gates()).read("job-1", 1L, "device-1", "127.0.0.1", closed, "credential-ref");
        verify(alerts, never()).recordAuthenticationFailure(anyString(), anyString(), anyString(), anyString());
        verify(alerts, never()).hold(anyString(), anyString());
    }

    @Test
    void aJobOfARunIsNotRunWhileTheAccountIsHeldAndAJobStartedByItselfIs() {
        enrolledUnit();
        when(alerts.isHeld("credential-ref")).thenReturn(true);
        run = new F5LoginHistory.Run(0, 0);
        read();
        verify(leases).transitionState("job-1", 1L, JobState.CLAIMED, JobState.CANCELLED, "system:worker",
                "f5_read_claim_check", "F5_CREDENTIAL_HOLD");
        assertEquals(0, device.passwordChecks.get());
        assertTrue(ledger.isEmpty());

        run = null;
        read();
        assertEquals(1, device.passwordChecks.get());
        verify(alerts).closeOnSuccess("credential-ref");
    }

    @Test
    void aJobOfARunLeavesAUnitAloneWhoseLastLoginWasRefused() {
        register("f5_bigip", DeviceEnrollmentState.DRAFT, false);
        unitLastRefused = true;
        run = new F5LoginHistory.Run(1, 0);
        confirm();
        verify(leases).transitionState("job-1", 1L, JobState.CLAIMED, JobState.CANCELLED, "system:worker",
                "confirm_claim_time_device_check", "F5_LOGIN_REFUSED_LAST_TIME");
        assertEquals(0, device.passwordChecks.get());
    }

    private static final class Storage implements TopologySourceRepository {
        int started;
        String failureCode;
        RunState state;
        final Map<Request, RequestResult> results = new EnumMap<>(Request.class);

        @Override public String startRun(String actor, String deviceId, SourceKind kind, Instant at) {
            assertEquals(SourceKind.F5_BIGIP, kind);
            started++;
            return "run-1";
        }

        @Override public RunState finishRun(String actor, String runId, Instant at, String code, List<RequestResult> ended) {
            failureCode = code;
            ended.forEach(r -> results.put(r.request(), r));
            for (Request request : Request.values()) {
                if (request.kind() == SourceKind.F5_BIGIP) {
                    results.putIfAbsent(request, new RequestResult(request, Outcome.NOT_SENT, null, at, List.of()));
                }
            }
            long answered = results.values().stream()
                    .filter(r -> r.outcome() == Outcome.OK || r.outcome() == Outcome.NO_OBJECTS_RETURNED).count();
            state = answered == 0 ? RunState.FAILED : answered == results.size() ? RunState.COMPLETE : RunState.PARTIAL;
            return state;
        }

        @Override public Optional<Run> latestRun(String deviceId) {
            return Optional.empty();
        }

        @Override public Optional<Run> latestCompleteRun(String deviceId) {
            return Optional.empty();
        }

        @Override public List<ClassCount> classCounts(String deviceId) {
            return List.of();
        }

        @Override public Map<Request, Outcome> outcomes(String runId) {
            return Map.of();
        }

        @Override public Snapshot read(String deviceId) {
            return new Snapshot(Map.of(), Map.of());
        }
    }
}
