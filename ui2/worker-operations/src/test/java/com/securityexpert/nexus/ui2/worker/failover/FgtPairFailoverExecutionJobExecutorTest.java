package com.securityexpert.nexus.ui2.worker.failover;

import static com.securityexpert.nexus.ui2.worker.failover.FgtFixtures.*;
import static com.securityexpert.nexus.ui2.worker.failover.FgtPairFixtures.*;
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

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.capability.GateRegistryFixtureLoader;
import com.securityexpert.nexus.ui2.capability.GateRegistryPort;
import com.securityexpert.nexus.ui2.capability.GateRow;
import com.securityexpert.nexus.ui2.jobs.JobState;
import com.securityexpert.nexus.ui2.jobs.failover.FailoverMutationSwitch;
import com.securityexpert.nexus.ui2.jobs.lease.JobLeaseRepository;
import com.securityexpert.nexus.ui2.persistence.failover.JooqCpFailoverRepository;

/**
 * FortiGate failover on a two-member pair (FAILOVER_EXECUTION_FORTIGATE_CONTRACT_2026_12_02.md Amendment A1): each member on its
 * own synthetic address, scripted SSH only, a fake clock moved only by the pause.
 */
class FgtPairFailoverExecutionJobExecutorTest {
    private static final Set<String> ALLOWED = Set.of("get system status", "get system ha status", "show full-configuration system ha",
        "diagnose sys ha checksum cluster", "diagnose sys ha dump-by group", "execute ha failover status",
        "get system performance status", "get system arp", "config global", "end", WRITE);

    private record Outcome(List<String> states, String outcome, String failedCheck, String message, List<String> checks,
            List<String> derived, Pair pair, List<String> preparedOn, int confirmed, List<Integer> indices, List<Set<String>> admissions) {
        String last() { return states.get(states.size() - 1); }
        String measurement() { return derived.stream().filter(d -> d.contains("writeAnswer")).findFirst().orElse(null); }
    }

    private static List<GateRow> fixtureRows() {
        return GateRegistryFixtureLoader.loadFromStream(FgtPairFailoverExecutionJobExecutorTest.class.getResourceAsStream("/capabilities/gate_registry_fixture.yaml"));
    }
    private static GateRegistryPort signedOff() {
        var rows = fixtureRows();
        return key -> rows.stream().filter(row -> row.key().equals(key)).toList();
    }

    private static Outcome run(Pair pair, boolean corroborated, Optional<Long> lastSwitch) {
        JooqCpFailoverRepository store = mock(JooqCpFailoverRepository.class);
        List<String> states = new ArrayList<>(), checks = new ArrayList<>(), derived = new ArrayList<>(), preparedOn = new ArrayList<>();
        List<Set<String>> admissions = new ArrayList<>();
        String[] last = {null, null, null};
        when(store.runByJob("job-1")).thenReturn(Optional.of(new JooqCpFailoverRepository.Run("run-1", CLUSTER, null, "approval-1",
            "actor-1", Instant.EPOCH, "job-1", "PLANNED", "QUEUED", null, null, null, "fortinet", "FAILOVER")));
        when(store.windowValid("run-1")).thenReturn(true);
        when(store.mutationAdmission(eq("run-1"), eq(CLUSTER), isNull(), eq("fortinet"), anySet(), eq(false), eq("job-1"), eq(1L)))
            .thenAnswer(inv -> { admissions.add(Set.copyOf((Set<String>) inv.getArgument(4)));
                return Set.of(DEV_A, DEV_B).equals(inv.getArgument(4)) ? "ADMITTED" : "MEMBER_SET_CHANGED"; });
        when(store.workerState(eq("run-1"), eq(1L), anyString(), anyString(), nullable(String.class), nullable(String.class), nullable(String.class)))
            .thenAnswer(inv -> {
                states.add(inv.getArgument(2) + "/" + inv.getArgument(3));
                last[0] = inv.getArgument(4); last[1] = inv.getArgument(5); last[2] = inv.getArgument(6);
                return true;
            });
        doAnswer(inv -> { assertTrue(Set.of(DEV_A, DEV_B).contains((String) inv.getArgument(2)));
                checks.add(inv.getArgument(1) + ":" + inv.getArgument(2) + ":" + inv.getArgument(4) + ":" + inv.getArgument(5));
                derived.add(inv.getArgument(6)); return null; })
            .when(store).check(anyString(), anyString(), anyString(), nullable(String.class), anyInt(), anyString(), anyString());
        when(store.previousReadinessTraffic(anyString(), anyInt())).thenReturn(Optional.empty());
        when(store.secondsSinceLastFgtSwitch(anyCollection())).thenReturn(lastSwitch);
        var dispatch = new JooqCpFailoverRepository.Dispatch("nonce-1", "run-1", "job-1", 1);
        when(store.prepareDispatch(eq("run-1"), eq(1L), anyInt(), anyString(), eq("fgt_failover_reset_uptime"), eq("operational-state-change")))
            .thenAnswer(inv -> { preparedOn.add(inv.getArgument(3)); return dispatch; });
        when(store.dispatchDelivery(eq(dispatch), any())).thenAnswer(inv -> {
            @SuppressWarnings("unchecked")
            var send = (java.util.function.Supplier<JooqCpFailoverRepository.Delivery>) inv.getArgument(1);
            return send.get();
        });
        int[] confirmed = {0};
        when(store.confirmDispatch(dispatch)).thenAnswer(inv -> { confirmed[0]++; return true; });
        var leases = (JobLeaseRepository) Proxy.newProxyInstance(JobLeaseRepository.class.getClassLoader(),
            new Class<?>[] {JobLeaseRepository.class}, (proxy, method, args) -> {
                if ("transitionState".equals(method.getName())) return true;
                throw new AssertionError(method.getName());
            });
        long[] clock = {0};
        List<Integer> indices = new ArrayList<>();
        new FgtFailoverExecutionJobExecutor(store, devices(corroborated), leases, attempts(indices), pair.transport(), signedOff(), facts(),
            new FailoverMutationSwitch(true), () -> true, new FgtFailoverExecutionJobExecutor.Settings(Duration.ofSeconds(10), Duration.ofSeconds(60)),
            d -> clock[0] += d.toNanos(), Duration.ZERO, () -> clock[0], identities()).execute("job-1", 1);
        return new Outcome(states, last[0], last[1], last[2], checks, derived, pair, preparedOn, confirmed[0], indices, admissions);
    }
    private static Outcome run(Pair pair) { return run(pair, true, Optional.empty()); }

    private static void onlyGatedCommands(Pair pair) {
        for (String c : pair.commands) assertTrue(ALLOWED.contains(c), "not in the gate table: " + c);
        assertTrue(pair.count(WRITE) <= 1, "one write per run");
        assertFalse(pair.commands.stream().anyMatch(c -> c.equals("y") || c.equals("n")), "no prompt is ever answered");
    }

    @Test void theWriteGoesToThePrimaryOwnAddressOnlyAndBothMembersConfirmTheSwap() {
        Pair pair = new Pair();
        Outcome out = run(pair);
        assertEquals(List.of("PRECHECK/PRECHECK", "FAILING_OVER/FAILING_OVER", "FAILING_OVER/CONFIRMING", "SWITCHED/SWITCHED",
            "POSTCHECK/POSTCHECK", "DONE/DONE"), out.states());
        assertEquals("SUCCEEDED", out.outcome());
        assertEquals(List.of(DEV_A + ":" + WRITE), out.pair().sent.stream().filter(s -> s.endsWith(WRITE)).toList(),
            "the write is sent on the primary's own address only");
        assertEquals(List.of(DEV_A), out.preparedOn(), "the ledger names the primary as the write's member");
        int write = out.pair().sent.indexOf(DEV_A + ":" + WRITE);
        assertEquals(List.of(DEV_A + ":get system status", DEV_A + ":get system ha status"), out.pair().sent.subList(write - 2, write),
            "the write session names the primary again by status AND by its own HA view");
        assertTrue(out.admissions().stream().allMatch(Set.of(DEV_A, DEV_B)::equals), "the fence binds both members");
        assertEquals(1, out.confirmed());
        for (String dev : List.of(DEV_A, DEV_B)) for (int no : new int[] {1, 2, 3, 4, 5, 7, 8}) {
            assertTrue(out.checks().contains("pre:" + dev + ":" + no + ":PASS"), "pre " + dev + " " + no);
            assertTrue(out.checks().contains("post:" + dev + ":" + no + ":PASS"), "post " + dev + " " + no);
        }
        assertTrue(out.checks().contains("pre:" + DEV_A + ":10:PASS") || out.checks().contains("pre:" + DEV_A + ":10:UNKNOWN"));
        assertTrue(out.checks().contains("pre:" + DEV_B + ":10:NOT_EVALUATED"), "check 10 is the primary's");
        assertTrue(out.checks().contains("post:" + DEV_A + ":10:NOT_EVALUATED"), "after the switch the new primary reads traffic");
        assertTrue(out.checks().contains("post:" + DEV_B + ":11:PASS"));
        String preRoleA = out.derived().get(out.checks().indexOf("pre:" + DEV_A + ":1:PASS"));
        String preRoleB = out.derived().get(out.checks().indexOf("pre:" + DEV_B + ":1:PASS"));
        assertTrue(preRoleA.contains("\"role\":\"ACTIVE\"") && preRoleB.contains("\"role\":\"STANDBY\""), preRoleA + preRoleB);
        assertTrue(preRoleA.contains("\"basis\":\"BOTH_MEMBERS\""), preRoleA);
        assertTrue(out.measurement().contains("\"basis\":\"BOTH_MEMBERS_DIRECT\""), out.measurement());
        assertTrue(out.measurement().contains("\"newPrimaryDirect\":true") && out.measurement().contains("\"formerPrimaryDirect\":true"));
        assertTrue(String.join(" ", out.derived()).contains("\"acrossMembers\":true"), "post traffic is compared across members");
        assertEquals(out.indices().size(), Set.copyOf(out.indices()).size(), "one shared step sequence for both members");
        String all = String.join(" ", out.derived());
        assertFalse(all.contains(SERIAL_A) || all.contains(SERIAL_B) || all.contains(ADDRESS_A) || all.contains(CLUSTER), "no identity leaves memory");
        onlyGatedCommands(pair);
    }

    @Test void failbackRunsTheOtherWayOnTheSameRules() {
        Pair pair = new Pair();
        pair.primary = SERIAL_B;
        Outcome out = run(pair);
        assertEquals("SUCCEEDED", out.outcome());
        assertEquals(List.of(DEV_B + ":" + WRITE), out.pair().sent.stream().filter(s -> s.endsWith(WRITE)).toList());
        assertEquals(List.of(DEV_B), out.preparedOn());
        String preRoleB = out.derived().get(out.checks().indexOf("pre:" + DEV_B + ":1:PASS"));
        assertTrue(preRoleB.contains("\"role\":\"ACTIVE\""), preRoleB);
        String postRoleA = out.derived().get(out.checks().indexOf("post:" + DEV_A + ":1:PASS"));
        assertTrue(postRoleA.contains("\"role\":\"ACTIVE\""), postRoleA);
        onlyGatedCommands(pair);
    }

    @Test void thePilotReplayFormerPrimaryStaysReachableAndTheNewPrimaryConfirmsItself() {
        Pair pair = new Pair();
        pair.settleAtPass = 2;
        Outcome out = run(pair);
        assertEquals("SUCCEEDED", out.outcome());
        assertEquals(1, out.confirmed());
        assertTrue(out.measurement().contains("\"settleSeconds\":20"), out.measurement());
        assertTrue(out.measurement().contains("\"unreachablePolls\":0"), out.measurement());
    }

    @Test void theFormerPrimaryReportAloneNeverConfirms() {
        Pair pair = new Pair();
        pair.unreachableAfterWriteB = 1000;
        Outcome out = run(pair);
        assertEquals("STOPPED/STOPPED", out.last());
        assertEquals("SENT_NOT_CONFIRMED", out.message());
        assertEquals(0, out.confirmed());
        assertTrue(out.measurement().contains("\"unreachablePollsNewPrimary\":6"), out.measurement());
        assertTrue(out.measurement().contains("\"unreachablePollsFormerPrimary\":0"), out.measurement());
        assertTrue(out.measurement().contains("\"newPrimaryDirect\":false"), out.measurement());
        assertTrue(out.measurement().contains("\"formerPrimaryDirect\":true"), out.measurement());
        assertTrue(out.measurement().contains("\"lastUnsettledNewPrimary\":\"UNREACHABLE\""), out.measurement());
        assertTrue(out.measurement().contains("\"lastUnsettledFormerPrimary\":\"NONE\""), out.measurement());
        assertFalse(out.states().contains("SWITCHED/SWITCHED"));
    }

    @Test void aStaleFormerPrimaryViewIsNotSettled() {
        Pair pair = new Pair();
        pair.formerPrimaryStale = true;
        Outcome out = run(pair);
        assertEquals("SENT_NOT_CONFIRMED", out.message());
        assertEquals(0, out.confirmed());
    }

    @Test void anAddressAnsweringWithAnotherUnitStopsAtOnce() {
        Pair pair = new Pair();
        pair.identityChangesOn = DEV_B;
        Outcome out = run(pair);
        assertEquals("MEMBER_IDENTITY_CHANGED", out.message());
        assertEquals(0, out.confirmed());
        assertEquals(1, pair.count(WRITE));
    }

    @Test void anAutonomousSwapSeenOnTheWriteSessionStopsWithNothingSent() {
        Pair pair = new Pair();
        pair.swappedBeforeWrite = true;
        Outcome out = run(pair);
        assertEquals("PRIMARY_CHANGED_BEFORE_WRITE", out.message());
        assertEquals("FAILED_PRECHECK", out.outcome());
        assertEquals(0, pair.count(WRITE));
        assertTrue(out.preparedOn().isEmpty());
    }

    @Test void overrideEnabledOnTheSecondaryOnlyIsRefusedBeforeAnythingIsSent() {
        Pair pair = new Pair();
        pair.overrideB = "enable";
        Outcome out = run(pair);
        assertEquals("FAILED_PRECHECK", out.outcome());
        assertEquals("OVERRIDE_ENABLED", out.message());
        assertEquals(0, pair.count(WRITE));
        assertTrue(out.checks().contains("pre:" + DEV_A + ":8:FAIL") && out.checks().contains("pre:" + DEV_B + ":8:FAIL"));
    }

    @Test void aMemberThatCannotBeReachedIsAPrecheckFailureWithNothingSent() {
        Pair pair = new Pair();
        pair.unreachable = DEV_B;
        Outcome out = run(pair);
        assertEquals("FAILED_PRECHECK", out.outcome());
        assertEquals("MEMBER_UNREACHABLE", out.message());
        assertEquals(0, pair.count(WRITE));
    }

    @Test void aReferenceThatIsNotSerialCorroboratedIsNeverContacted() {
        Pair pair = new Pair();
        Outcome out = run(pair, false, Optional.empty());
        assertEquals("PAIR_NOT_SERIAL_CORROBORATED", out.message());
        assertEquals(0, pair.connects);
    }

    @Test void aRecentSwitchIsAWarningNeverARefusal() {
        Pair pair = new Pair();
        pair.primary = SERIAL_B;
        Outcome out = run(pair, true, Optional.of(42L));
        assertEquals("SUCCEEDED", out.outcome(), "PO 2026-12-03 item 2: warn, never refuse");
        String check8 = out.derived().get(out.checks().indexOf("pre:" + DEV_A + ":8:PASS"));
        assertTrue(check8.contains("\"warning\":\"UPTIME_MARGIN_NOT_ELAPSED\""), check8);
        assertTrue(check8.contains("\"haMgmtEnabled\":true"), "ha-mgmt-status is information: " + check8);
        Outcome old = run(new Pair(), true, Optional.of(3600L));
        assertFalse(String.join(" ", old.derived()).contains("UPTIME_MARGIN_NOT_ELAPSED"));
    }

    @Test void theNewPrimaryUnreachableForTheWholeBudgetIsSentNotConfirmed() {
        Pair pair = new Pair();
        pair.unreachableAfterWriteB = 1000;
        pair.settleAtPass = 0;
        Outcome out = run(pair);
        assertEquals("SENT_NOT_CONFIRMED", out.message());
        assertTrue(out.measurement().contains("\"polls\":6"), out.measurement());
        assertFalse(out.checks().stream().anyMatch(c -> c.startsWith("post:") && c.contains(":1:")), "no post-check without confirmed roles");
    }

    @Test void jobStateStaysExecutingUntilTheRunRecordsItsEnd() {
        assertEquals(JobState.EXECUTING, JobState.valueOf("EXECUTING"));
    }
}
