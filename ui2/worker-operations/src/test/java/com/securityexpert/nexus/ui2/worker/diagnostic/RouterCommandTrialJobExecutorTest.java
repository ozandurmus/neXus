package com.securityexpert.nexus.ui2.worker.diagnostic;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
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
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import java.io.IOException;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicLong;

import org.apache.sshd.server.SshServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.ArgumentCaptor;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.capability.GateRegistryFixtureLoader;
import com.securityexpert.nexus.ui2.capability.GateRegistryPort;
import com.securityexpert.nexus.ui2.capability.GateRow;
import com.securityexpert.nexus.ui2.jobs.JobState;
import com.securityexpert.nexus.ui2.jobs.diagnostic.RouterCommandTrial;
import com.securityexpert.nexus.ui2.jobs.diagnostic.RouterCommandTrial.Row;
import com.securityexpert.nexus.ui2.jobs.lease.JobLeaseRepository;
import com.securityexpert.nexus.ui2.jobs.stepattempt.JobStepAttemptRepository;
import com.securityexpert.nexus.ui2.jobs.stepattempt.StepAttempt;
import com.securityexpert.nexus.ui2.jobs.transport.ConnectResult;
import com.securityexpert.nexus.ui2.jobs.transport.DeviceTransport;
import com.securityexpert.nexus.ui2.jobs.transport.ExecSpec;
import com.securityexpert.nexus.ui2.jobs.transport.LineSink;
import com.securityexpert.nexus.ui2.jobs.transport.StreamedInteractiveResult;
import com.securityexpert.nexus.ui2.jobs.transport.TransportSession;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRecord;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.device.EndpointRecord;
import com.securityexpert.nexus.ui2.persistence.diagnostic.SystemLogMeasurementRepository;
import com.securityexpert.nexus.ui2.persistence.discovery.ManagementEndpointSshTrustRepository;
import com.securityexpert.nexus.ui2.persistence.discovery.SshHostKeyPolicyStore;
import com.securityexpert.nexus.ui2.platform.DeviceEnrollmentState;
import com.securityexpert.nexus.ui2.worker.transport.TestEndpointAdmission;
import com.securityexpert.nexus.ui2.worker.transport.ssh.PersistedManagementEndpointTrustResolver;
import com.securityexpert.nexus.ui2.worker.transport.ssh.SshCredentialMaterial;
import com.securityexpert.nexus.ui2.worker.transport.ssh.SshExecTransport;

/**
 * The {@code router_command_trial} executor: the login rules over the product's SSH transport against an in-process SSH
 * server (loopback only), the size guard and the row outcomes over a scripted transport. Synthetic answers only.
 */
class RouterCommandTrialJobExecutorTest {
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final String KEY_CHANGED = "0".repeat(64);

    private final JobLeaseRepository leases = mock(JobLeaseRepository.class);
    private final JobStepAttemptRepository attempts = mock(JobStepAttemptRepository.class);
    private final DeviceRepository devices = mock(DeviceRepository.class);
    private final Measurements measurements = new Measurements();
    /** The steps the ledger holds, so a job claimed again finds what the first claim recorded. */
    private final List<Integer> ledger = new ArrayList<>();

    private static final class Measurements implements SystemLogMeasurementRepository {
        final Map<String, String> rows = new LinkedHashMap<>();
        final List<String> vendors = new ArrayList<>();

        @Override public boolean record(String jobId, long epoch, String deviceId, String vendor, String source, String summary) {
            // The table's own rule (V151): a typed status.
            assertTrue(summary.startsWith("{\"status\":\"MEASURED\",") || summary.startsWith("{\"status\":\"UNKNOWN\""),
                    summary);
            rows.put(source, summary);
            vendors.add(vendor);
            return true;
        }

        @Override public List<Measurement> list(Optional<String> d, Optional<String> v, Optional<String> s, int limit) {
            return List.of();
        }
    }

    @BeforeEach
    void ledgerAndLeases() {
        register("cisco_iosxr", DeviceEnrollmentState.DRAFT, "gateway", false);
        when(leases.transitionState(anyString(), anyLong(), any(), any(), anyString(), anyString())).thenReturn(true);
        when(attempts.insertPreContact(anyString(), anyLong(), anyInt(), anyString(), anyString(), anyInt())).thenAnswer(call -> {
            ledger.add(call.getArgument(2));
            return "attempt-" + call.getArgument(2);
        });
        when(attempts.findByJobAndStep(anyString(), anyInt())).thenAnswer(call ->
                ledger.contains(call.<Integer>getArgument(1)) ? List.of(mock(StepAttempt.class)) : List.of());
        when(attempts.markBoundaryCrossed(anyString(), anyLong())).thenReturn(true);
        when(attempts.writeOutcome(anyString(), anyLong(), anyString(), any(), anyBoolean(), any(), any(), any())).thenReturn(true);
    }

    private void register(String vendor, DeviceEnrollmentState state, String role, boolean disabled) {
        when(devices.find("device-1")).thenReturn(Optional.of(new DeviceRecord("device-1", role, vendor, "manual",
                Instant.now(), false, state, disabled, "credential-ref")));
        when(devices.findEndpointByDeviceId("device-1")).thenReturn(Optional.of(
                new EndpointRecord("endpoint-1", "device-1", "ssh_exec", "127.0.0.1", Instant.now())));
    }

    private static GateRegistryPort gates() {
        List<GateRow> rows = GateRegistryFixtureLoader.loadFromStream(RouterCommandTrialJobExecutorTest.class.getClassLoader()
                .getResourceAsStream("capabilities/gate_registry_fixture.yaml"));
        return key -> rows.stream().filter(row -> row.key().equals(key)).toList();
    }

    private JsonNode stored(Row row) throws IOException {
        String text = measurements.rows.get(row.source());
        assertTrue(text != null, "no result for " + row);
        return JSON.readTree(text);
    }

    private String outcome(Row row) throws IOException {
        return stored(row).get("outcome").asText();
    }

    private void assertFinished(JobState state, String reason) {
        verify(leases).transitionState(eq("job-1"), eq(1L), eq(JobState.EXECUTING), eq(state), eq("system:worker"),
                eq("router_trial_finished"), eq(reason));
    }

    private void assertNothingOfTheAnswersStored() {
        String stored = String.join("\n", measurements.rows.values());
        for (String never : RouterTrialSamples.NEVER_STORED) assertFalse(stored.contains(never), "stored: " + never);
    }

    private static List<String> literals(String vendor) {
        return RouterCommandTrial.rows(vendor).stream().map(Row::literal).toList();
    }

    @Test
    void theRowsOfEachKindAreTheApprovedOnesInOrder() {
        assertEquals(List.of("show version", "show inventory", "show vrf all", "show ipv4 interface",
                "show ipv4 vrf all interface", "show route ipv4 unicast summary", "show route vrf all ipv4 unicast summary",
                "show route ipv4 unicast", "show route vrf all ipv4 unicast", "show hsrp brief", "show vrrp brief"),
                literals("cisco_iosxr"));
        assertEquals(List.of("show version", "show inventory", "show vrf", "show ip interface", "show ip route summary",
                "show ip route", "show ip route vrf *", "show standby brief", "show vrrp brief"), literals("cisco_ios"));
    }

    // ---- the product's SSH transport against an in-process server ----

    @org.junit.jupiter.api.Nested
    class OverSsh {
        @TempDir Path temporary;
        private final F5BigIpSshMeasurementJobExecutorTest.FakeDevice device = new F5BigIpSshMeasurementJobExecutorTest.FakeDevice();
        private final ManagementEndpointSshTrustRepository trust = mock(ManagementEndpointSshTrustRepository.class);
        private final SshHostKeyPolicyStore policy = mock(SshHostKeyPolicyStore.class);
        private SshServer server;
        private TestEndpointAdmission admission;
        private String password;

        @BeforeEach
        void start() throws IOException {
            device.prompt = "RP/0/RSP0/CPU0:FW-TANGO-04#";
            device.answers.putAll(RouterTrialSamples.answers());
            server = F5BigIpSshMeasurementJobExecutorTest.serve(device, temporary);
            admission = new TestEndpointAdmission();
            password = device.password;
            when(trust.findActiveFingerprint(anyString(), anyInt(), anyString())).thenReturn(Optional.empty());
            when(trust.findActiveAlgorithms(anyString(), anyInt())).thenReturn(List.of());
            when(trust.enroll(anyString(), anyInt(), anyString(), anyString(), anyString(), any(), anyBoolean())).thenReturn(true);
            when(policy.observe(anyString(), anyLong(), anyBoolean(), anyString(), anyString(), anyInt(), anyString(),
                    anyString(), anyString())).thenAnswer(call -> SshHostKeyPolicyStore.permits("WARN", "read", false,
                            call.getArgument(2)));
        }

        @AfterEach
        void stop() throws IOException {
            admission.close();
            server.stop(true);
        }

        private void run() {
            // As Ui2WorkerMain wires it.
            var transport = new SshExecTransport(ref -> new SshCredentialMaterial("synthetic", password.toCharArray(), null),
                    new PersistedManagementEndpointTrustResolver(trust, ref -> Optional.empty(), true), true, policy)
                    .refusingChangedHostKey().withPasswordQuestionAnswer();
            new RouterCommandTrialJobExecutor(leases, attempts, devices, transport, gates(), measurements)
                    .execute("job-1", 1L, "device-1", "127.0.0.1", server.getPort(), "credential-ref");
        }

        @Test
        void theElevenIosXrCommandsRunInOrderOnOneLoginAndOneShell() throws IOException {
            run();

            assertFinished(JobState.COMPLETED, "ROUTER_TRIAL_RECORDED");
            assertEquals(literals("cisco_iosxr"), device.commands);
            assertEquals(1, device.passwordChecks.get());
            assertEquals(1, device.shells.get());
            assertEquals(11, measurements.rows.size());
            for (Row row : RouterCommandTrial.rows("cisco_iosxr")) assertEquals("OK", outcome(row), row.name());
            assertTrue(measurements.vendors.stream().allMatch("cisco_iosxr"::equals));
            assertEquals(18, stored(Row.XR6).get("routeCount").asInt());
            assertEquals(6, stored(Row.XR7).get("routeCount").asInt());
            assertEquals(2, stored(Row.XR7).get("tableCount").asInt());
            assertFalse(stored(Row.XR1).get("shapes").isEmpty());
            assertNothingOfTheAnswersStored();
            verify(trust).enroll(anyString(), anyInt(), anyString(), anyString(), anyString(), any(), anyBoolean());
        }

        @Test
        void theNineIosCommandsRunInOrderAndAPagedAnswerIsContinuedWithASpace() throws IOException {
            register("cisco_ios", DeviceEnrollmentState.ENROLLED, "gateway", false);
            device.prompt = "FW-TANGO-04#";
            device.answers.putAll(RouterTrialSamples.answers());
            device.answers.put("show version", "Cisco IOS Software\nline two\nline three");
            run();

            assertFinished(JobState.COMPLETED, "ROUTER_TRIAL_RECORDED");
            assertEquals(literals("cisco_ios"), device.commands);
            assertEquals(1, device.passwordChecks.get());
            for (Row row : RouterCommandTrial.rows("cisco_ios")) assertEquals("OK", outcome(row), row.name());
            assertEquals(5, stored(Row.IO5).get("routeCount").asInt());
            assertEquals(2, stored(Row.IO3).get("tableCount").asInt());
            assertNothingOfTheAnswersStored();
        }

        @Test
        void aJobClaimedAgainNeverLogsInASecondTime() {
            run();
            run();

            assertEquals(1, device.passwordChecks.get(), "the ledgered login is not replayed");
            assertEquals(literals("cisco_iosxr"), device.commands);
            assertFinished(JobState.OUTCOME_UNKNOWN, "PRIOR_ATTEMPT_NOT_REPLAYED");
        }

        @Test
        void aChangedHostKeySendsNothingThePasswordIncluded() throws IOException {
            when(trust.findActiveFingerprint(anyString(), anyInt(), anyString())).thenReturn(Optional.of(KEY_CHANGED));

            run();

            assertEquals(0, device.passwordChecks.get(), "the credential is never sent to a changed key");
            assertEquals(0, device.shells.get());
            assertEquals(List.of(), device.commands);
            assertFinished(JobState.FAILED, "HOST_KEY_MISMATCH");
            assertEquals("NOT_SENT", outcome(Row.XR1));
        }

        @Test
        void aConnectionClosedBeforeThePasswordIsNotARefusedLogin() throws IOException {
            server.addSessionListener(new org.apache.sshd.common.session.SessionListener() {
                @Override public void sessionEvent(org.apache.sshd.common.session.Session session, Event event) {
                    if (event == Event.KeyEstablished) session.close(true);
                }
            });

            run();

            assertEquals(0, device.passwordChecks.get());
            assertEquals(List.of(), device.commands);
            assertFinished(JobState.FAILED, "CONNECTION_CLOSED_BEFORE_PASSWORD");
        }

        @Test
        void aRefusedLoginIsTriedOnceAndEndsTheJobAsAuthFailed() throws IOException {
            password = UUID.randomUUID().toString();

            run();

            assertEquals(1, device.passwordChecks.get(), "one login attempt and no second one");
            assertEquals(List.of(), device.commands);
            assertFinished(JobState.FAILED, "AUTH_FAILED");
            assertEquals(11, measurements.rows.size());
            for (Row row : RouterCommandTrial.rows("cisco_iosxr")) assertEquals("NOT_SENT", outcome(row));
        }

        @Test
        void aRouterThatOnlyAsksForThePasswordAsAQuestionIsAnswered() throws IOException {
            server.setUserAuthFactories(
                    List.of(org.apache.sshd.server.auth.keyboard.UserAuthKeyboardInteractiveFactory.INSTANCE));

            run();

            assertFinished(JobState.COMPLETED, "ROUTER_TRIAL_RECORDED");
            assertEquals(1, device.passwordChecks.get());
            assertEquals(literals("cisco_iosxr"), device.commands);
        }

        @Test
        void aRefusedPasswordQuestionIsTriedOnceAndKeepsTheOfferedMethodsInTheLedger() throws IOException {
            server.setUserAuthFactories(
                    List.of(org.apache.sshd.server.auth.keyboard.UserAuthKeyboardInteractiveFactory.INSTANCE));
            password = UUID.randomUUID().toString();

            run();

            assertEquals(1, device.passwordChecks.get(), "one login attempt and no second one");
            assertFinished(JobState.FAILED, "AUTH_FAILED");
            org.mockito.Mockito.verify(attempts).writeOutcome(anyString(), org.mockito.ArgumentMatchers.eq(1L),
                    org.mockito.ArgumentMatchers.eq("EXPECTATION_UNMET"),
                    org.mockito.ArgumentMatchers.eq("AUTH_FAILED offered=keyboard-interactive"),
                    org.mockito.ArgumentMatchers.eq(false), org.mockito.ArgumentMatchers.isNull(),
                    org.mockito.ArgumentMatchers.isNull(), org.mockito.ArgumentMatchers.isNull());
        }

        @Test
        void aLoginThatAsksTwoThingsSendsNoPasswordAndIsNotARefusedLogin() throws IOException {
            server.setUserAuthFactories(
                    List.of(org.apache.sshd.server.auth.keyboard.UserAuthKeyboardInteractiveFactory.INSTANCE));
            server.setKeyboardInteractiveAuthenticator(
                    new org.apache.sshd.server.auth.keyboard.KeyboardInteractiveAuthenticator() {
                        @Override public org.apache.sshd.server.auth.keyboard.InteractiveChallenge generateChallenge(
                                org.apache.sshd.server.session.ServerSession session, String username, String lang,
                                String subMethods) {
                            var challenge = new org.apache.sshd.server.auth.keyboard.InteractiveChallenge();
                            challenge.setInteractionName("");
                            challenge.setInteractionInstruction("");
                            challenge.setLanguageTag("");
                            challenge.addPrompt("Password: ", false);
                            challenge.addPrompt("Code: ", false);
                            return challenge;
                        }

                        @Override public boolean authenticate(org.apache.sshd.server.session.ServerSession session,
                                String username, List<String> responses) {
                            throw new AssertionError("an answer was sent");
                        }
                    });

            run();

            assertEquals(List.of(), device.commands);
            assertFinished(JobState.FAILED, "LOGIN_QUESTION_NOT_ANSWERED_PROMPTS_2");
        }
    }

    // ---- guard, outcomes and limits over a scripted transport ----

    private final DeviceTransport ssh = mock(DeviceTransport.class);
    private final List<String> sent = new ArrayList<>();
    private final Map<String, String> answers = new LinkedHashMap<>(RouterTrialSamples.answers());
    private final Map<String, StreamedInteractiveResult.Kind> kinds = new LinkedHashMap<>();
    private final AtomicLong now = new AtomicLong();
    private final Map<String, Long> takesMs = new LinkedHashMap<>();

    private void scripted() {
        scripted(RouterCommandTrial.RESPONSE_CAP_CHARS);
    }

    private void scripted(int cap) {
        script();
        runScripted(cap);
    }

    private void runScripted(int cap) {
        new RouterCommandTrialJobExecutor(leases, attempts, devices, ssh, gates(), measurements, now::get, cap)
                .execute("job-1", 1L, "device-1", "192.0.2.10", 22, "credential-ref");
    }

    /** Stubbed once per test: stubbing again would run the earlier answer. */
    private void script() {
        TransportSession session = mock(TransportSession.class);
        when(ssh.connect(any(), any(), any())).thenReturn(new ConnectResult.Authenticated(session));
        when(ssh.execInteractiveStreaming(any(), any(), any(), anyString(), any())).thenAnswer(call -> {
            assertEquals(session, call.getArgument(0));
            String command = call.<ExecSpec>getArgument(1).command();
            assertEquals("--More--", call.getArgument(3));
            sent.add(command);
            now.addAndGet(Duration.ofMillis(takesMs.getOrDefault(command, 5L)).toNanos());
            LineSink sink = call.getArgument(4);
            long lines = 0;
            long bytes = 0;
            try {
                for (String line : answers.getOrDefault(command, "").lines().toList()) {
                    sink.line(line);
                    lines++;
                    bytes += line.length() + 1L;
                }
            } catch (IOException refused) {
                return new StreamedInteractiveResult(StreamedInteractiveResult.Kind.SINK_ABORTED, lines, bytes, 0);
            }
            return new StreamedInteractiveResult(kinds.getOrDefault(command, StreamedInteractiveResult.Kind.COMPLETED), lines,
                    bytes, 0);
        });
    }

    private void xrWithout(Row... rows) {
        List<String> expected = new ArrayList<>(literals("cisco_iosxr"));
        Arrays.stream(rows).map(Row::literal).forEach(expected::remove);
        assertEquals(expected, sent);
    }

    @Test
    void aTableAboveTheRouteLimitIsNotAsked() throws IOException {
        answers.put(Row.XR6.literal(), RouterTrialSamples.routes(50_001));
        answers.put(Row.XR7.literal(), RouterTrialSamples.routes(60_000));

        scripted();

        assertFinished(JobState.COMPLETED, "ROUTER_TRIAL_RECORDED");
        xrWithout(Row.XR8, Row.XR9);
        assertEquals("TABLE_TOO_LARGE", outcome(Row.XR8));
        assertEquals("TABLE_TOO_LARGE", outcome(Row.XR9));
        assertEquals(2, stored(Row.XR8).size(), "nothing but the status and the outcome");
        assertEquals("UNKNOWN", stored(Row.XR8).get("status").asText());
    }

    @Test
    void aTableAtTheRouteLimitIsAsked() throws IOException {
        answers.put(Row.XR6.literal(), RouterTrialSamples.routes(50_000));

        scripted();

        assertEquals(literals("cisco_iosxr"), sent);
        assertEquals("OK", outcome(Row.XR8));
    }

    @Test
    void anUnreadableOrMissingSizeMeansTheRowIsNotAsked() throws IOException {
        answers.put(Row.XR6.literal(), "a layout nobody has seen");
        kinds.put(Row.XR7.literal(), StreamedInteractiveResult.Kind.TIMED_OUT);

        scripted();

        assertFinished(JobState.COMPLETED, "ROUTER_TRIAL_RECORDED");
        xrWithout(Row.XR8, Row.XR9);
        assertEquals("OK", outcome(Row.XR6));
        assertEquals("TIMEOUT", outcome(Row.XR7));
        assertEquals("SIZE_UNKNOWN", outcome(Row.XR8));
        assertEquals("SIZE_UNKNOWN", outcome(Row.XR9));
        // The row after the timed out one and after the skipped ones is sent.
        assertEquals("OK", outcome(Row.XR10));
    }

    @Test
    void aRefusedOrEmptySizeRowAlsoLeavesTheSizeUnknown() throws IOException {
        answers.put(Row.XR6.literal(), "                       ^\n% Invalid input detected at '^' marker.");
        kinds.put(Row.XR6.literal(), StreamedInteractiveResult.Kind.CLI_ERROR);
        answers.put(Row.XR7.literal(), "Sat Dec 26 10:00:00.000 UTC");

        scripted();

        assertEquals("REFUSED", outcome(Row.XR6));
        assertEquals("EMPTY", outcome(Row.XR7));
        assertEquals("SIZE_UNKNOWN", outcome(Row.XR8));
        assertEquals("SIZE_UNKNOWN", outcome(Row.XR9));
    }

    @Test
    void theIosVrfRowsFollowTheRouteCountAndTheNumberOfTables() throws IOException {
        register("cisco_ios", DeviceEnrollmentState.DRAFT, "gateway", false);
        answers.put(Row.IO3.literal(), RouterTrialSamples.vrfs(21));
        answers.put(Row.IO5.literal(), RouterTrialSamples.IOS_SUMMARY.replace("Total           1           4",
                "Total           1           50000"));

        scripted();

        assertEquals("TABLE_TOO_LARGE", outcome(Row.IO6));
        assertEquals("TABLE_TOO_LARGE", outcome(Row.IO7));
        assertEquals(21, stored(Row.IO3).get("tableCount").asInt());
        assertFalse(sent.contains("show ip route"));
        assertFalse(sent.contains("show ip route vrf *"));
    }

    @Test
    void twentyIosTablesAreStillAsked() throws IOException {
        register("cisco_ios", DeviceEnrollmentState.DRAFT, "gateway", false);
        answers.put(Row.IO3.literal(), RouterTrialSamples.vrfs(20));

        scripted();

        assertEquals(literals("cisco_ios"), sent);
        assertEquals("OK", outcome(Row.IO7));
    }

    @Test
    void aNotAuthorizedAnswerIsNamedAndTheNextRowIsSent() throws IOException {
        answers.put(Row.XR2.literal(), "% This command is not authorized");

        scripted();

        assertEquals("NOT_AUTHORIZED", outcome(Row.XR2));
        assertEquals("OK", outcome(Row.XR3));
        assertEquals(literals("cisco_iosxr"), sent);
    }

    @Test
    void anAnswerOverTheLimitIsDroppedAndTheNextRowIsSent() throws IOException {
        answers.put(Row.XR2.literal(), "NAME: TANGO\n".repeat(500));

        scripted(2_000);

        assertEquals("OVER_LIMIT", outcome(Row.XR2));
        assertFalse(stored(Row.XR2).has("shapes"));
        assertEquals("OK", outcome(Row.XR3));
        assertNothingOfTheAnswersStored();
    }

    @Test
    void aLostSessionStopsTheJobAndNothingMoreIsSentOrLoggedIn() throws IOException {
        kinds.put(Row.XR2.literal(), StreamedInteractiveResult.Kind.SESSION_LOST);

        scripted();

        assertFinished(JobState.FAILED, "SESSION_LOST");
        assertEquals(2, sent.size());
        assertEquals("NOT_SENT", outcome(Row.XR3));
        assertEquals("NOT_SENT", outcome(Row.XR11));
        verify(ssh, times(1)).connect(any(), any(), any());
        verify(ssh).disconnect(any());
    }

    @Test
    void theRunCeilingStopsTheJob() throws IOException {
        takesMs.put(Row.XR2.literal(), RouterCommandTrial.RUN_CEILING_MS);

        scripted();

        assertFinished(JobState.FAILED, "RUN_CEILING_REACHED");
        assertEquals(2, sent.size());
        assertEquals("NOT_SENT", outcome(Row.XR3));
    }

    @Test
    void aSecretLookingLineKeepsNoShapeOfItsRow() throws IOException {
        String value = "S" + Long.toHexString(System.nanoTime());
        answers.put(Row.XR1.literal(), "Cisco IOS XR Software\n" + " " + "pass" + "word 7 " + value);

        scripted();

        assertEquals("OK", outcome(Row.XR1));
        assertTrue(stored(Row.XR1).get("shapesWithheld").asBoolean());
        assertTrue(stored(Row.XR1).get("shapes").isEmpty());
        assertFalse(String.join("", measurements.rows.values()).contains(value));
    }

    @Test
    void eachRowIsLedgeredWithItsOwnGateBeforeItIsSentAndTheLoginComesFirst() {
        scripted();

        var steps = ArgumentCaptor.forClass(Integer.class);
        var gate = ArgumentCaptor.forClass(String.class);
        verify(attempts, times(12)).insertPreContact(eq("job-1"), eq(1L), steps.capture(), gate.capture(), eq("read"), eq(1));
        assertEquals(List.of(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11), steps.getAllValues());
        assertEquals("iosxr_read_xr1", gate.getAllValues().get(0));
        assertEquals("iosxr_read_xr11", gate.getAllValues().get(11));
    }

    @Test
    void anotherVendorARoleOtherThanGatewayADisabledRouterAndAMissingGateNeverLogIn() {
        script();
        register("cisco_nxos", DeviceEnrollmentState.DRAFT, "gateway", false);
        runScripted(RouterCommandTrial.RESPONSE_CAP_CHARS);
        register("cisco_ios", DeviceEnrollmentState.DRAFT, "switch", false);
        runScripted(RouterCommandTrial.RESPONSE_CAP_CHARS);
        register("cisco_ios", DeviceEnrollmentState.DRAFT, "gateway", true);
        runScripted(RouterCommandTrial.RESPONSE_CAP_CHARS);
        verify(leases, times(3)).transitionState(eq("job-1"), eq(1L), eq(JobState.CLAIMED), eq(JobState.REJECTED),
                eq("system:worker"), eq("router_trial_claim_check"), eq("ROUTER_TRIAL_TARGET_NOT_ELIGIBLE"));

        register("cisco_ios", DeviceEnrollmentState.DRAFT, "gateway", false);
        new RouterCommandTrialJobExecutor(leases, attempts, devices, ssh, key -> List.of(), measurements)
                .execute("job-1", 1L, "device-1", "192.0.2.10", 22, "credential-ref");
        verify(leases).transitionState(eq("job-1"), eq(1L), eq(JobState.CLAIMED), eq(JobState.REJECTED), eq("system:worker"),
                eq("router_trial_claim_check"), eq("ROUTER_TRIAL_GATE_NOT_KNOWN"));

        verify(ssh, never()).connect(any(), any(), any());
        verifyNoInteractions(attempts);
    }
}
