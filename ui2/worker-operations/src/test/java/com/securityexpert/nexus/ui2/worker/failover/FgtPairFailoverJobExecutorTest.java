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
import com.securityexpert.nexus.ui2.jobs.failover.FgtFailoverReadinessSwitch;
import com.securityexpert.nexus.ui2.jobs.lease.JobLeaseRepository;
import com.securityexpert.nexus.ui2.persistence.failover.JooqCpFailoverRepository;
import com.securityexpert.nexus.ui2.persistence.device.HaPairIdentity;
import com.securityexpert.nexus.ui2.persistence.device.HaPairIdentityRepository;

/**
 * FortiGate readiness of a two-member pair on per-unit addresses (Amendment A1 §2.1): both members read on their own synthetic
 * addresses, READY whichever member is primary, never READY on one member's word.
 */
class FgtPairFailoverJobExecutorTest {
    private record Outcome(String outcome, String failedCheck, String message, List<String> checks, List<String> derived, Pair pair,
            List<Integer> indices) {}

    private static GateRegistryPort signedOff() {
        List<GateRow> rows = GateRegistryFixtureLoader.loadFromStream(FgtPairFailoverJobExecutorTest.class.getResourceAsStream("/capabilities/gate_registry_fixture.yaml"));
        return key -> rows.stream().filter(row -> row.key().equals(key)).toList();
    }

    private static Outcome run(Pair pair, boolean corroborated, HaPairIdentityRepository identities) {
        JooqCpFailoverRepository store = mock(JooqCpFailoverRepository.class);
        List<String> checks = new ArrayList<>(), derived = new ArrayList<>();
        String[] last = {null, null, null};
        when(store.runByJob("job-1")).thenReturn(Optional.of(new JooqCpFailoverRepository.Run("run-1", CLUSTER, null, null, "actor-1",
            Instant.EPOCH, "job-1", "PLANNED", "PLANNED", null, null, null, "fortinet", "READINESS")));
        doAnswer(inv -> { last[0] = inv.getArgument(3); last[1] = inv.getArgument(4); last[2] = inv.getArgument(5); return null; })
            .when(store).state(anyString(), anyString(), anyString(), nullable(String.class), nullable(String.class), nullable(String.class));
        doAnswer(inv -> { assertTrue(Set.of(DEV_A, DEV_B).contains((String) inv.getArgument(2)));
                checks.add(inv.getArgument(2) + ":" + inv.getArgument(4) + ":" + inv.getArgument(5)); derived.add(inv.getArgument(6)); return null; })
            .when(store).check(anyString(), anyString(), anyString(), nullable(String.class), anyInt(), anyString(), anyString());
        when(store.previousReadinessTraffic(anyString(), anyInt())).thenReturn(Optional.empty());
        when(store.secondsSinceLastFgtSwitch(anyCollection())).thenReturn(Optional.empty());
        var leases = (JobLeaseRepository) Proxy.newProxyInstance(JobLeaseRepository.class.getClassLoader(),
            new Class<?>[] {JobLeaseRepository.class}, (proxy, method, args) -> {
                if ("transitionState".equals(method.getName())) return true;
                throw new AssertionError(method.getName());
            });
        List<Integer> indices = new ArrayList<>();
        new FgtFailoverJobExecutor(store, devices(corroborated), leases, attempts(indices), pair.transport(), signedOff(), facts(),
            new FgtFailoverReadinessSwitch(true), d -> { }, Duration.ZERO, identities).execute("job-1", 1);
        return new Outcome(last[0], last[1], last[2], checks, derived, pair, indices);
    }
    private static Outcome run(Pair pair) { return run(pair, true, identities()); }

    @Test void readyWithEitherMemberPrimary() {
        for (String primary : List.of(SERIAL_A, SERIAL_B)) {
            Pair pair = new Pair();
            pair.primary = primary;
            Outcome out = run(pair);
            assertEquals("READY", out.outcome(), primary.equals(SERIAL_A) ? "A primary" : "B primary");
            assertEquals("ALL_CHECKS_PASSED", out.message());
            String active = Pair.deviceOf(primary), standby = active.equals(DEV_A) ? DEV_B : DEV_A;
            assertTrue(out.derived().get(out.checks().indexOf(active + ":1:PASS")).contains("\"role\":\"ACTIVE\""));
            assertTrue(out.derived().get(out.checks().indexOf(standby + ":1:PASS")).contains("\"role\":\"STANDBY\""));
            assertTrue(out.checks().contains(standby + ":10:NOT_EVALUATED"));
            assertFalse(String.join(" ", out.derived()).contains("ANSWERED_BY_SECONDARY"));
            assertEquals(1, pair.sent.stream().filter((DEV_A + ":get system ha status")::equals).count());
            assertEquals(1, pair.sent.stream().filter((DEV_B + ":get system ha status")::equals).count());
            assertEquals(out.indices().size(), Set.copyOf(out.indices()).size(), "one shared step sequence");
            assertEquals(0, pair.count(WRITE));
        }
    }

    @Test void oneMemberUnreachableIsUnknownNeverReady() {
        Pair pair = new Pair();
        pair.unreachable = DEV_B;
        Outcome out = run(pair);
        assertEquals("UNKNOWN", out.outcome());
        assertEquals("MEMBER_UNREACHABLE", out.message());
    }

    @Test void aRawReferenceMismatchMeansNoContact() {
        Pair pair = new Pair();
        Outcome out = run(pair, false, identities());
        assertEquals("UNKNOWN", out.outcome());
        assertEquals("PAIR_NOT_SERIAL_CORROBORATED", out.message());
        assertEquals(0, pair.connects);
    }

    @Test void aRecordedPairIdentityOfOtherSerialsIsNotReady() {
        Pair pair = new Pair();
        Outcome out = run(pair, true, identities(Optional.of(new HaPairIdentity(CLUSTER, "fortinet", SERIAL_A, OTHER_SERIAL,
            HaPairIdentity.State.MATCH))));
        assertEquals("NOT_READY", out.outcome());
        assertEquals("PAIR_IDENTITY_MISMATCH", out.message());
        assertTrue(out.checks().contains(DEV_A + ":1:FAIL") && out.checks().contains(DEV_B + ":1:FAIL"));
    }

    @Test void overrideEnabledOnTheSecondaryOnlyIsNotReady() {
        Pair pair = new Pair();
        pair.overrideB = "enable";
        Outcome out = run(pair);
        assertEquals("NOT_READY", out.outcome());
        assertEquals("OVERRIDE_ENABLED", out.message());
    }

    @Test void anExecutorWithoutThePairIdentitiesKeepsTheSingleUnitOnly() {
        Pair pair = new Pair();
        JooqCpFailoverRepository store = mock(JooqCpFailoverRepository.class);
        String[] message = {null};
        when(store.runByJob("job-1")).thenReturn(Optional.of(new JooqCpFailoverRepository.Run("run-1", CLUSTER, null, null, "actor-1",
            Instant.EPOCH, "job-1", "PLANNED", "PLANNED", null, null, null, "fortinet", "READINESS")));
        doAnswer(inv -> { message[0] = inv.getArgument(5); return null; })
            .when(store).state(anyString(), anyString(), anyString(), nullable(String.class), nullable(String.class), nullable(String.class));
        var leases = (JobLeaseRepository) Proxy.newProxyInstance(JobLeaseRepository.class.getClassLoader(),
            new Class<?>[] {JobLeaseRepository.class}, (proxy, method, args) -> true);
        new FgtFailoverJobExecutor(store, devices(true), leases, attempts(new ArrayList<>()), pair.transport(), signedOff(), facts(),
            new FgtFailoverReadinessSwitch(true), d -> { }, Duration.ZERO).execute("job-1", 1);
        assertEquals("CLUSTER_NOT_ELIGIBLE", message[0]);
        assertEquals(0, pair.connects);
    }
}
