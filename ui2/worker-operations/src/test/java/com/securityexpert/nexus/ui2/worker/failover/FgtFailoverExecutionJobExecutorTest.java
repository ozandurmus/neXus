package com.securityexpert.nexus.ui2.worker.failover;

import static com.securityexpert.nexus.ui2.worker.failover.FgtFixtures.*;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import java.lang.reflect.Proxy;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.capability.GateRegistryFixtureLoader;
import com.securityexpert.nexus.ui2.capability.GateRegistryPort;
import com.securityexpert.nexus.ui2.capability.GateRow;
import com.securityexpert.nexus.ui2.capability.SignOffState;
import com.securityexpert.nexus.ui2.jobs.JobState;
import com.securityexpert.nexus.ui2.jobs.failover.FailoverMutationSwitch;
import com.securityexpert.nexus.ui2.jobs.failover.FgtFailoverExecutionSwitch;
import com.securityexpert.nexus.ui2.jobs.lease.JobLeaseRepository;
import com.securityexpert.nexus.ui2.jobs.stepattempt.JobStepAttemptRepository;
import com.securityexpert.nexus.ui2.jobs.transport.*;
import com.securityexpert.nexus.ui2.persistence.failover.JooqCpFailoverRepository;
import com.securityexpert.nexus.ui2.persistence.device.*;
import com.securityexpert.nexus.ui2.platform.DeviceEnrollmentState;

/**
 * FortiGate failover execution (FAILOVER_EXECUTION_FORTIGATE_CONTRACT_2026_12_02.md): scripted SSH only, synthetic serials
 * (FgtFixtures) and 192.0.2.x addresses; no socket, host or device contact. Time is a fake clock moved only by the pause,
 * so no assertion depends on the wall clock.
 */
class FgtFailoverExecutionJobExecutorTest {
    private static final String DEVICE = "FW-TANGO-04", CLUSTER = "fgt-single|" + DEVICE;
    private static final String WRITE = "diagnose sys ha reset-uptime";
    private static final Set<String> ALLOWED = Set.of("get system status", "get system ha status", "show full-configuration system ha",
        "diagnose sys ha checksum cluster", "diagnose sys ha dump-by group", "execute ha failover status",
        "get system performance status", "get system arp", "show system interface", "config global", "config vdom", "edit root", "end", WRITE);
    private static final String PERFORMANCE = "Average network usage: 12 / 8 kbps in 1 minute, 11 / 7 kbps in 10 minutes\n"
        + "Average sessions: 1234 sessions in 1 minute, 1200 sessions in 10 minutes\n";
    private static final String ARP = "Address           Age(min)   Hardware Addr      Interface\n"
        + "192.0.2.1         0          00:00:5e:00:53:01  port1\n192.0.2.2         3          00:00:5e:00:53:02  port1\n";

    enum WriteMode { REPLY, DROP, TIMEOUT, PROMPT, CLI_ERROR }

    /** The two members swapped: what the cluster reports once the former secondary is primary. */
    static String swapped(String text) {
        return text.replace(SERIAL_A, "@@A@@").replace(SERIAL_B, SERIAL_A).replace("@@A@@", SERIAL_B);
    }

    private static final class Device {
        final List<String> commands = new ArrayList<>();
        int connects, connectsAfterWrite;
        boolean written, switched, multiVdom;
        /** The enrolled address stays with the former primary after the switch (a unit-pinned address, G2368 live shape). */
        boolean pinned;
        WriteMode writeMode = WriteMode.REPLY;
        /** The switch becomes visible at this poll after the write (1 = the first poll); 0 never. */
        int settleAtPoll = 1;
        int pollsAfterWrite;
        /** Connections refused right after the write (the cluster address moving). */
        int unreachableAfterWrite;
        String override = "disable";
        FgtFixtures.Ha before = FgtFixtures.Ha.ok(), after = FgtFixtures.Ha.ok();
        /** The serial the write session's get system status names (the primary, unless a test moves it). */
        String writeSessionSerial = SERIAL_A;
        boolean inWriteSession;

        DeviceTransport transport() {
            return (DeviceTransport) Proxy.newProxyInstance(DeviceTransport.class.getClassLoader(),
                new Class<?>[] {DeviceTransport.class}, (proxy, method, args) -> switch (method.getName()) {
                    case "connect" -> {
                        connects++;
                        if (written) {
                            connectsAfterWrite++;
                            if (unreachableAfterWrite-- > 0) yield new ConnectResult.TimedOut("synthetic");
                        }
                        inWriteSession = false;
                        yield new ConnectResult.Authenticated(() -> "s");
                    }
                    case "disconnect" -> null;
                    case "execInteractive" -> exec(((ExecSpec) args[1]).command());
                    default -> throw new AssertionError(method.getName());
                });
        }
        private ExecResult exec(String command) {
            commands.add(command);
            if (command.equals(WRITE)) {
                written = true;
                return switch (writeMode) {
                    case REPLY -> new ExecResult.Completed("FGT-SYNTH-1 # ", 0);
                    case DROP -> new ExecResult.ChannelFailed("java.net.SocketException: Connection reset");
                    case TIMEOUT -> new ExecResult.TimedOut();
                    case PROMPT -> new ExecResult.Completed("Do you want to continue? (y/n)", 0);
                    case CLI_ERROR -> new ExecResult.ChannelFailed("cli error");
                };
            }
            return new ExecResult.Completed(answer(command), 0);
        }
        private String answer(String command) {
            switch (command) {
                case "config global": return "FGT-SYNTH-1 (global) # ";
                case "config vdom": return "FGT-SYNTH-1 (vdom) # ";
                case "edit root": return "FGT-SYNTH-1 (root) # ";
                case "end": return "FGT-SYNTH-1 # ";
                case "get system status": {
                    if (written) {
                        pollsAfterWrite++;
                        if (settleAtPoll > 0 && pollsAfterWrite >= settleAtPoll) switched = true;
                    }
                    String serial = switched && !pinned ? SERIAL_B : !written && commands.stream().filter("get system status"::equals).count() == 2
                        ? writeSessionSerial : SERIAL_A;
                    return status(serial, multiVdom);
                }
                case "get system ha status": return switched ? swapped(after.text()) : before.text();
                case "show full-configuration system ha": return FgtFixtures.config(override, "enable", "300");
                case "diagnose sys ha checksum cluster": return checksums(true);
                case "diagnose sys ha dump-by group": return dump(1000);
                case "execute ha failover status": return flag(false);
                case "get system performance status": return PERFORMANCE;
                case "get system arp": return ARP;
                case "show system interface": return "config system interface\n    edit \"port1\"\n        set vdom \"root\"\n    next\nend\n";
                default: throw new AssertionError("unexpected command: " + command);
            }
        }
        long count(String c) { return commands.stream().filter(c::equals).count(); }
    }

    private static DeviceRepository devices() {
        return (DeviceRepository) Proxy.newProxyInstance(DeviceRepository.class.getClassLoader(),
            new Class<?>[] {DeviceRepository.class}, (proxy, method, args) -> switch (method.getName()) {
                case "find" -> Optional.of(new DeviceRecord((String) args[0], "gateway", "fortinet", "manual",
                    Instant.EPOCH, false, DeviceEnrollmentState.ENROLLED, false, "credential-ref"));
                case "findEndpointByDeviceId" -> Optional.of(new EndpointRecord((String) args[0], (String) args[0], "ssh_exec", "192.0.2.31", Instant.EPOCH));
                default -> throw new AssertionError(method.getName());
            });
    }
    private static JobStepAttemptRepository attempts() {
        AtomicInteger counter = new AtomicInteger();
        return (JobStepAttemptRepository) Proxy.newProxyInstance(JobStepAttemptRepository.class.getClassLoader(),
            new Class<?>[] {JobStepAttemptRepository.class}, (proxy, method, args) -> switch (method.getName()) {
                case "findByJobAndStep" -> List.of();
                case "insertPreContact" -> "attempt-" + counter.incrementAndGet();
                case "markBoundaryCrossed", "writeOutcome" -> true;
                default -> throw new AssertionError(method.getName());
            });
    }
    private static List<GateRow> fixtureRows() {
        return GateRegistryFixtureLoader.loadFromStream(FgtFailoverExecutionJobExecutorTest.class.getResourceAsStream("/capabilities/gate_registry_fixture.yaml"));
    }
    private static GateRegistryPort gates(List<GateRow> rows) {
        return key -> rows.stream().filter(row -> row.key().equals(key)).toList();
    }
    private static GateRegistryPort signedOff() { return gates(fixtureRows()); }

    private record Outcome(List<String> states, String outcome, String failedCheck, String message, List<String> checks,
            List<String> derived, List<JobState> job, Device device, int prepared, List<JooqCpFailoverRepository.Delivery> deliveries,
            int confirmed, long elapsedSeconds) {
        String last() { return states.get(states.size() - 1); }
        String measurement() { return derived.stream().filter(d -> d.contains("writeAnswer")).findFirst().orElse(null); }
    }

    private static Outcome run(Device device, GateRegistryPort gates, boolean mutation, boolean execution) {
        return run(device, gates, mutation, execution, null);
    }
    /** {@code expiredMessage} non-null: the start window check refuses and the repository names the queue wait. */
    private static Outcome run(Device device, GateRegistryPort gates, boolean mutation, boolean execution, String expiredMessage) {
        JooqCpFailoverRepository store = mock(JooqCpFailoverRepository.class);
        List<String> states = new ArrayList<>(), checks = new ArrayList<>(), derived = new ArrayList<>();
        String[] last = {null, null, null};
        when(store.runByJob("job-1")).thenReturn(Optional.of(new JooqCpFailoverRepository.Run("run-1", CLUSTER, null, "approval-1",
            "actor-1", Instant.EPOCH, "job-1", "PLANNED", "QUEUED", null, null, null, "fortinet", "FAILOVER")));
        when(store.windowValid("run-1")).thenReturn(expiredMessage == null);
        when(store.windowExpiredMessage("job-1")).thenReturn(expiredMessage);
        when(store.mutationAdmission(eq("run-1"), eq(CLUSTER), isNull(), eq("fortinet"), eq(Set.of(DEVICE)), eq(false), eq("job-1"), eq(1L)))
            .thenReturn("ADMITTED");
        when(store.workerState(eq("run-1"), eq(1L), anyString(), anyString(), nullable(String.class), nullable(String.class), nullable(String.class)))
            .thenAnswer(inv -> {
                states.add(inv.getArgument(2) + "/" + inv.getArgument(3));
                last[0] = inv.getArgument(4); last[1] = inv.getArgument(5); last[2] = inv.getArgument(6);
                return true;
            });
        doAnswer(inv -> { assertEquals(DEVICE, inv.getArgument(2)); checks.add(inv.getArgument(1) + ":" + inv.getArgument(4) + ":" + inv.getArgument(5));
                derived.add(inv.getArgument(6)); return null; })
            .when(store).check(anyString(), anyString(), anyString(), nullable(String.class), anyInt(), anyString(), anyString());
        when(store.previousReadinessTraffic(anyString(), anyInt())).thenReturn(Optional.empty());
        AtomicInteger prepared = new AtomicInteger(), confirmed = new AtomicInteger();
        var dispatch = new JooqCpFailoverRepository.Dispatch("nonce-1", "run-1", "job-1", 1);
        when(store.prepareDispatch(eq("run-1"), eq(1L), anyInt(), eq(DEVICE), eq("fgt_failover_reset_uptime"), eq("operational-state-change")))
            .thenAnswer(inv -> { prepared.incrementAndGet(); return dispatch; });
        List<JooqCpFailoverRepository.Delivery> deliveries = new ArrayList<>();
        when(store.dispatchDelivery(eq(dispatch), any())).thenAnswer(inv -> {
            @SuppressWarnings("unchecked")
            var send = (java.util.function.Supplier<JooqCpFailoverRepository.Delivery>) inv.getArgument(1);
            var delivered = send.get();
            deliveries.add(delivered);
            return delivered;
        });
        when(store.confirmDispatch(dispatch)).thenAnswer(inv -> { confirmed.incrementAndGet(); return true; });
        DevicePlatformFactsRepository facts = mock(DevicePlatformFactsRepository.class);
        when(facts.find(DEVICE)).thenReturn(Optional.of(new DevicePlatformFacts(DEVICE, Optional.of(SERIAL_A), Optional.empty(), Optional.empty(),
            java.util.Map.of(), Optional.empty(), "synthetic", Optional.empty())));
        List<JobState> job = new ArrayList<>();
        var leases = (JobLeaseRepository) Proxy.newProxyInstance(JobLeaseRepository.class.getClassLoader(),
            new Class<?>[] {JobLeaseRepository.class}, (proxy, method, args) -> {
                if ("transitionState".equals(method.getName())) { job.add((JobState) args[3]); return true; }
                throw new AssertionError(method.getName());
            });
        long[] clock = {0};
        var settings = new FgtFailoverExecutionJobExecutor.Settings(Duration.ofSeconds(10), Duration.ofSeconds(60));
        new FgtFailoverExecutionJobExecutor(store, devices(), leases, attempts(), device.transport(), gates, facts,
            new FailoverMutationSwitch(mutation), () -> execution, settings, d -> clock[0] += d.toNanos(), Duration.ZERO,
            () -> clock[0]).execute("job-1", 1);
        return new Outcome(states, last[0], last[1], last[2], checks, derived, job, device, prepared.get(), deliveries,
            confirmed.get(), clock[0] / 1_000_000_000L);
    }
    private static Outcome run(Device device) { return run(device, signedOff(), true, true); }

    private static void onlyGatedCommands(Device device) {
        for (String sent : device.commands) assertTrue(ALLOWED.contains(sent), "not in the gate table: " + sent);
        assertTrue(device.count(WRITE) <= 1, "one write per run");
        assertFalse(device.commands.stream().anyMatch(c -> c.equals("y") || c.equals("n")), "no prompt is ever answered");
    }

    @Test void theWriteIsSentOnceOnThePrimaryAndConfirmedByTheSwappedRoles() {
        Device device = new Device();
        Outcome out = run(device);
        assertEquals(List.of("PRECHECK/PRECHECK", "FAILING_OVER/FAILING_OVER", "FAILING_OVER/CONFIRMING", "SWITCHED/SWITCHED",
            "POSTCHECK/POSTCHECK", "DONE/DONE"), out.states());
        assertEquals("SUCCEEDED", out.outcome());
        assertEquals(1, device.count(WRITE));
        int write = device.commands.indexOf(WRITE);
        assertEquals("get system status", device.commands.get(write - 1), "the primary is named again on the write's own session");
        assertEquals(1, out.prepared());
        assertEquals(List.of(JooqCpFailoverRepository.Delivery.REPLIED), out.deliveries());
        assertEquals(1, out.confirmed());
        for (int no : new int[] {1, 2, 3, 4, 5, 7, 8}) {
            assertTrue(out.checks().contains("pre:" + no + ":PASS"), "pre " + no);
            assertTrue(out.checks().contains("post:" + no + ":PASS"), "post " + no);
        }
        assertTrue(out.checks().contains("post:11:PASS"));
        assertTrue(out.measurement().contains("\"sessionDropped\":\"false\""), out.measurement());
        assertTrue(out.measurement().contains("\"settleSeconds\":10"), out.measurement());
        assertFalse(String.join(" ", out.derived()).contains(SERIAL_A) || String.join(" ", out.derived()).contains(SERIAL_B),
            "no serial leaves memory");
        assertEquals(List.of(JobState.EXECUTING), out.job());
        onlyGatedCommands(device);
    }

    @Test void aChannelDropAfterTheSendIsSentAndTheRolePollConfirmsIt() {
        Device device = new Device();
        device.writeMode = WriteMode.DROP;
        device.unreachableAfterWrite = 1;
        device.settleAtPoll = 2;
        Outcome out = run(device);
        assertEquals(List.of(JooqCpFailoverRepository.Delivery.SENT_AFTER_WRITE_SESSION_DROPPED), out.deliveries());
        assertEquals("DONE/DONE", out.last());
        assertEquals("SUCCEEDED", out.outcome());
        assertEquals(1, out.confirmed());
        assertTrue(out.measurement().contains("\"sessionDropped\":\"true\""), out.measurement());
        assertTrue(out.measurement().contains("\"unreachablePolls\":1"), out.measurement());
        assertTrue(out.measurement().contains("\"writeAnswer\":\"SESSION_DROPPED\""), out.measurement());
        // Poll 1 refused, poll 2 sees the old roles, poll 3 the new ones: 3 x 10 s on the fake clock.
        assertTrue(out.measurement().contains("\"settleSeconds\":30"), out.measurement());
        onlyGatedCommands(device);
    }

    @Test void aTimeoutAfterTheSendIsSentTooAndItsSessionStateIsUnknown() {
        Device device = new Device();
        device.writeMode = WriteMode.TIMEOUT;
        Outcome out = run(device);
        assertEquals(List.of(JooqCpFailoverRepository.Delivery.SENT_AFTER_WRITE_SESSION_DROPPED), out.deliveries());
        assertEquals("SUCCEEDED", out.outcome());
        assertTrue(out.measurement().contains("\"sessionDropped\":\"UNKNOWN\""), out.measurement());
    }

    @Test void thePollBudgetEndingIsSentNotConfirmedNeverSuccess() {
        Device device = new Device();
        device.settleAtPoll = 0;
        Outcome out = run(device);
        assertEquals("STOPPED/STOPPED", out.last());
        assertEquals("SENT_NOT_CONFIRMED", out.message());
        assertEquals(1, device.count(WRITE));
        assertEquals(0, out.confirmed(), "an unconfirmed send is never confirmed");
        assertFalse(out.states().contains("SWITCHED/SWITCHED"));
        assertTrue(out.checks().contains("post:11:UNKNOWN"));
        assertTrue(out.measurement().contains("\"settleSeconds\":\"UNKNOWN\""));
        assertFalse(out.checks().stream().anyMatch(c -> c.startsWith("post:1:")), "no post-check without confirmed roles");
        // 60 s budget (inclusive), 10 s polls: six polls answer, the seventh wait crosses the budget.
        assertTrue(out.measurement().contains("\"polls\":6"), out.measurement());
        assertTrue(out.measurement().contains("\"lastUnsettled\":\"ROLES_NOT_SWAPPED\""), out.measurement());
        assertTrue(out.measurement().contains("\"unsettledPolls\":{\"ROLES_NOT_SWAPPED\":6}"), out.measurement());
        onlyGatedCommands(device);
    }

    /**
     * G2368 (live 2026-12-02 and 2026-12-12): the enrolled address is pinned to the former primary. The switch happens (its
     * own HA status lists it as Secondary), but the address never answers with the former secondary's serial, so the
     * contract §4 rule never settles. It stays SENT_NOT_CONFIRMED (OUTCOME_UNKNOWN), and check 11 names the condition.
     */
    @Test void anAddressThatStaysWithTheFormerPrimaryNeverConfirmsAndNamesWhy() {
        Device device = new Device();
        device.pinned = true;
        Outcome out = run(device);
        assertEquals("SENT_NOT_CONFIRMED", out.message());
        assertEquals(0, out.confirmed(), "the former primary's report is never a confirmation");
        assertFalse(out.states().contains("SWITCHED/SWITCHED"));
        assertTrue(out.checks().contains("post:11:UNKNOWN"));
        assertTrue(out.measurement().contains("\"lastUnsettled\":\"ANSWERED_BY_FORMER_PRIMARY\""), out.measurement());
        assertTrue(out.measurement().contains("\"lastUnsettledAll\":[\"ANSWERED_BY_FORMER_PRIMARY\"]"), out.measurement());
        assertTrue(out.measurement().contains("\"unsettledPolls\":{\"ANSWERED_BY_FORMER_PRIMARY\":6}"), out.measurement());
        assertFalse(String.join(" ", out.derived()).contains(SERIAL_A) || String.join(" ", out.derived()).contains(SERIAL_B),
            "no serial leaves memory");
        onlyGatedCommands(device);
    }

    @Test void aConfirmedRunRecordsTheConditionsOfTheEarlierPasses() {
        Device device = new Device();
        device.writeMode = WriteMode.DROP;
        device.unreachableAfterWrite = 1;
        device.settleAtPoll = 2;
        Outcome out = run(device);
        assertEquals("SUCCEEDED", out.outcome());
        assertTrue(out.measurement().contains("\"lastUnsettled\":\"NONE\""), out.measurement());
        assertTrue(out.measurement().contains("\"unsettledPolls\":{\"UNREACHABLE\":1,\"ROLES_NOT_SWAPPED\":1}"), out.measurement());
    }

    /** Live 2026-12-12: a late start is still refused before any contact; the message names the queue wait. */
    @Test void aLateStartIsStillRefusedBeforeContactAndTheMessageNamesTheQueueWait() {
        Device device = new Device();
        Outcome out = run(device, signedOff(), true, true, "WINDOW_EXPIRED_QUEUED:4");
        assertEquals("STOPPED/STOPPED", out.last());
        assertEquals("FAILED", out.outcome());
        assertEquals("WINDOW_EXPIRED_QUEUED:4", out.message());
        assertEquals(0, device.connects);
        assertEquals(0, device.count(WRITE));
        assertEquals(0, out.prepared());
        assertTrue(out.checks().isEmpty());
    }

    @Test void overrideEnabledIsRefusedBeforeAnythingIsSent() {
        Device device = new Device();
        device.override = "enable";
        Outcome out = run(device);
        assertEquals("STOPPED/STOPPED", out.last());
        assertEquals("FAILED_PRECHECK", out.outcome());
        assertEquals("OVERRIDE_ENABLED", out.message());
        assertEquals("Switch preconditions", out.failedCheck());
        assertEquals(0, device.count(WRITE));
        assertEquals(0, out.prepared());
        assertTrue(out.checks().contains("pre:8:FAIL"));
    }

    @Test void aMemberNotInSyncIsRefusedBeforeAnythingIsSent() {
        Device device = new Device();
        device.before = FgtFixtures.Ha.ok().outOfSync();
        Outcome out = run(device);
        assertEquals("FAILED_PRECHECK", out.outcome());
        assertEquals("SYNC_NOT_DONE", out.message());
        assertEquals("Configuration sync", out.failedCheck());
        assertEquals(0, device.count(WRITE));
        assertEquals(0, out.prepared());
    }

    @Test void aPostCheckFailureAfterTheSwitchSurfacesWithTheCheck() {
        Device device = new Device();
        device.after = FgtFixtures.Ha.ok().monDown();
        Outcome out = run(device);
        assertEquals(1, out.confirmed(), "the roles were confirmed");
        assertTrue(out.states().contains("SWITCHED/SWITCHED"));
        assertEquals("STOPPED/STOPPED", out.last());
        assertEquals("POSTCHECK_FAILED", out.message());
        assertEquals("Monitored interfaces", out.failedCheck());
        assertTrue(out.checks().contains("post:3:FAIL"));
        assertTrue(out.checks().contains("post:11:PASS"), "the measurement is recorded before the verdict");
    }

    @Test void theExecutionSwitchOffMeansNoContactAtAll() {
        Device device = new Device();
        Outcome out = run(device, signedOff(), true, false);
        assertEquals(0, device.connects);
        assertEquals(FgtFailoverExecutionSwitch.OFF_CODE, out.message());
        assertEquals("FAILED", out.outcome());
    }

    @Test void theMutationSwitchOffMeansNoContactAtAll() {
        Device device = new Device();
        Outcome out = run(device, signedOff(), false, true);
        assertEquals(0, device.connects);
        assertEquals(FailoverMutationSwitch.DISABLED, out.message());
    }

    @Test void aWriteGateThatIsNotSignedOffSendsNothing() {
        var rows = fixtureRows().stream().map(r -> r.gateId().equals("fgt_failover_reset_uptime")
            ? new GateRow(r.gateId(), r.vendor(), r.platformRoleScope(), r.shellContext(), r.transportKind(), r.canonicalCommandKey(),
                r.actionClass(), SignOffState.DRAFTED, r.timeoutS(), r.retryRule(), r.maxFrequency(), r.sessionReuseRule(),
                r.unsupportedBehaviorRef(), r.secretOutputRisk(), r.safeTelemetryFields(), r.sourceDocumentPointer()) : r).toList();
        Device device = new Device();
        Outcome out = run(device, gates(rows), true, true);
        assertEquals(0, device.connects);
        assertEquals("COMMAND_GATE_UNAVAILABLE", out.message());
    }

    @Test void anUndocumentedPromptIsNeverAnsweredAndTheRunStopsUnknown() {
        Device device = new Device();
        device.writeMode = WriteMode.PROMPT;
        Outcome out = run(device);
        assertEquals("UNEXPECTED_PROMPT_NOT_ANSWERED", out.message());
        assertEquals(1, out.prepared(), "the write was ledgered and sent: the repository records OUTCOME_UNKNOWN");
        assertEquals(0, out.confirmed());
        assertEquals(1, device.connectsAfterWrite == 0 ? 1 : 0, "no poll after an unanswered prompt");
        onlyGatedCommands(device);
    }

    @Test void aRefusedWriteStopsUnknownWithoutPolling() {
        Device device = new Device();
        device.writeMode = WriteMode.CLI_ERROR;
        Outcome out = run(device);
        assertEquals("WRITE_REFUSED_BY_DEVICE", out.message());
        assertEquals(0, device.connectsAfterWrite);
    }

    @Test void aPrimaryThatMovedBeforeTheWriteStopsWithNothingSent() {
        Device device = new Device();
        device.writeSessionSerial = SERIAL_B;
        Outcome out = run(device);
        assertEquals("PRIMARY_CHANGED_BEFORE_WRITE", out.message());
        assertEquals("FAILED_PRECHECK", out.outcome());
        assertEquals(0, device.count(WRITE));
        assertEquals(0, out.prepared());
    }

    @Test void withVdomsTheWriteGoesInTheGlobalContext() {
        Device device = new Device();
        device.multiVdom = true;
        Outcome out = run(device);
        assertEquals("SUCCEEDED", out.outcome());
        int write = device.commands.indexOf(WRITE);
        assertEquals(List.of("config global", "get system status", WRITE), device.commands.subList(write - 2, write + 1));
        onlyGatedCommands(device);
    }

    @Test void classifyMapsTheTransportAnswerToTheDelivery() {
        assertEquals(FgtFailoverExecutionJobExecutor.WriteAnswer.REPLIED, FgtFailoverExecutionJobExecutor.classify(new ExecResult.ChannelFailed("empty output")));
        assertEquals(FgtFailoverExecutionJobExecutor.WriteAnswer.REFUSED, FgtFailoverExecutionJobExecutor.classify(new ExecResult.Completed("Command fail. Return code -61", 0)));
        assertEquals(FgtFailoverExecutionJobExecutor.WriteAnswer.NOT_WRITTEN, FgtFailoverExecutionJobExecutor.classify(new ExecResult.ChannelFailed("command not sent")));
        assertEquals(FgtFailoverExecutionJobExecutor.WriteAnswer.SESSION_DROPPED, FgtFailoverExecutionJobExecutor.classify(new ExecResult.ChannelFailed("Connection reset")));
        assertEquals(FgtFailoverExecutionJobExecutor.WriteAnswer.TIMED_OUT, FgtFailoverExecutionJobExecutor.classify(new ExecResult.TimedOut()));
        assertEquals(JooqCpFailoverRepository.Delivery.NO_REPLY, FgtFailoverExecutionJobExecutor.WriteAnswer.NOT_WRITTEN.delivery);
    }

    @Test void pollSettingsDefaultToTenAndThreeHundredSecondsAndStayBounded() {
        var defaults = FgtFailoverExecutionJobExecutor.Settings.of(null, null);
        assertEquals(Duration.ofSeconds(10), defaults.pollInterval());
        assertEquals(Duration.ofSeconds(300), defaults.confirmBudget());
        var bounded = FgtFailoverExecutionJobExecutor.Settings.of("1", "5000");
        assertEquals(Duration.ofSeconds(10), bounded.pollInterval());
        assertEquals(Duration.ofSeconds(300), bounded.confirmBudget());
        var set = FgtFailoverExecutionJobExecutor.Settings.of("5", "120");
        assertEquals(Duration.ofSeconds(5), set.pollInterval());
        assertEquals(Duration.ofSeconds(120), set.confirmBudget());
    }

    @Test void unsettledNamesEveryConditionThatDoesNotHoldInContractOrder() {
        var pair = new FgtFailoverExecutionJobExecutor.Pair(SERIAL_A, SERIAL_B);
        var after = FgtFailoverChecks.parseHaStatus(swapped(FgtFixtures.Ha.ok().text()));
        var before = FgtFailoverChecks.parseHaStatus(FgtFixtures.Ha.ok().text());
        var none = List.<FgtFailoverExecutionJobExecutor.Unsettled>of();
        assertEquals(none, FgtFailoverExecutionJobExecutor.unsettled(after, Optional.of(SERIAL_B), pair, SERIAL_B));
        assertEquals(List.of(FgtFailoverExecutionJobExecutor.Unsettled.ANSWERED_BY_FORMER_PRIMARY),
            FgtFailoverExecutionJobExecutor.unsettled(after, Optional.of(SERIAL_A), pair, SERIAL_B));
        assertEquals(List.of(FgtFailoverExecutionJobExecutor.Unsettled.ANSWERING_UNIT_NOT_IDENTIFIED),
            FgtFailoverExecutionJobExecutor.unsettled(after, Optional.empty(), pair, SERIAL_B));
        assertEquals(List.of(FgtFailoverExecutionJobExecutor.Unsettled.ROLES_NOT_SWAPPED,
                FgtFailoverExecutionJobExecutor.Unsettled.ANSWERED_BY_FORMER_PRIMARY),
            FgtFailoverExecutionJobExecutor.unsettled(before, Optional.of(SERIAL_A), pair, SERIAL_B));
        assertEquals(List.of(FgtFailoverExecutionJobExecutor.Unsettled.NOT_BOTH_IN_SYNC),
            FgtFailoverExecutionJobExecutor.unsettled(FgtFailoverChecks.parseHaStatus(swapped(FgtFixtures.Ha.ok().outOfSync().text())),
                Optional.of(SERIAL_B), pair, SERIAL_B));
        assertEquals(List.of(FgtFailoverExecutionJobExecutor.Unsettled.HA_STATUS_NOT_RECOGNISED),
            FgtFailoverExecutionJobExecutor.unsettled(FgtFailoverChecks.parseHaStatus(null), Optional.of(SERIAL_B), pair, SERIAL_B));
        assertEquals(List.of(FgtFailoverExecutionJobExecutor.Unsettled.ANSWERING_UNIT_NOT_EXPECTED),
            FgtFailoverExecutionJobExecutor.unsettled(after, Optional.of(SERIAL_B + "X"), pair, SERIAL_B));
        // The pair's former primary must answer with its own serial and report the swapped roles.
        assertEquals(none, FgtFailoverExecutionJobExecutor.unsettled(after, Optional.of(SERIAL_A), pair, SERIAL_A));
    }

    @Test void settledNeedsTheFormerSecondaryAnsweringAsPrimaryAndBothInSync() {
        var pair = new FgtFailoverExecutionJobExecutor.Pair(SERIAL_A, SERIAL_B);
        var after = FgtFailoverChecks.parseHaStatus(swapped(FgtFixtures.Ha.ok().text()));
        assertTrue(FgtFailoverExecutionJobExecutor.settled(after, Optional.of(SERIAL_B), pair));
        assertFalse(FgtFailoverExecutionJobExecutor.settled(after, Optional.of(SERIAL_A), pair));
        assertFalse(FgtFailoverExecutionJobExecutor.settled(after, Optional.empty(), pair));
        assertFalse(FgtFailoverExecutionJobExecutor.settled(FgtFailoverChecks.parseHaStatus(FgtFixtures.Ha.ok().text()), Optional.of(SERIAL_B), pair));
        assertFalse(FgtFailoverExecutionJobExecutor.settled(FgtFailoverChecks.parseHaStatus(swapped(FgtFixtures.Ha.ok().outOfSync().text())),
            Optional.of(SERIAL_B), pair));
    }
}
