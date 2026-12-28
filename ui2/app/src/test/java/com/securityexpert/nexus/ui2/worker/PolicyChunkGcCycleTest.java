package com.securityexpert.nexus.ui2.worker;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.platform.JobWindowPolicy;

/** The hourly policy storage cleanup runs even when the job window spans the whole slot, and says why when it does not. */
class PolicyChunkGcCycleTest {

    private final List<String> ran = new ArrayList<>();
    private final List<String> lines = new ArrayList<>();

    /** Europe/Istanbul is UTC+3, so the 06:00 slot starts at 03:00 UTC. */
    private PolicyChunkGcCycle cycle(int windowMinutes, String utc, boolean leaseGranted) {
        var window = new JobWindowPolicy(Clock.fixed(Instant.parse(utc), ZoneOffset.UTC), windowMinutes);
        return new PolicyChunkGcCycle(window, (task, action) -> {
            if (leaseGranted) action.run();
        }, () -> ran.add("checkpoints"), () -> ran.add("cp"), () -> ran.add("pan"), lines::add);
    }

    @Test
    void aWindowOfTheWholeSlotStillLeavesTimeForTheCleanup() {
        cycle(360, "2026-01-15T04:05:00Z", true).run();
        cycle(360, "2026-01-15T08:59:00Z", true).run();
        assertEquals(List.of("checkpoints", "cp", "pan", "checkpoints", "cp", "pan"), ran,
                "the checkpoints go before the stamping of the same cycle");
        assertEquals(List.of(), lines);
    }

    @Test
    void theStartOfASlotIsLeftToDeviceJobsAndSaidSoInOneLine() {
        cycle(360, "2026-01-15T03:59:00Z", true).run();
        assertEquals(List.of(), ran);
        assertEquals(1, lines.size());
        assertTrue(lines.get(0).startsWith("[POLICY_CHUNK_GC] not run:"), lines.get(0));
        assertTrue(lines.get(0).contains("first 60 minutes"), lines.get(0));
    }

    @Test
    void aShorterConfiguredWindowHoldsBackOnlyThatLong() {
        cycle(30, "2026-01-15T03:29:00Z", true).run();
        assertEquals(List.of(), ran);
        cycle(30, "2026-01-15T03:30:00Z", true).run();
        assertEquals(List.of("checkpoints", "cp", "pan"), ran);
    }

    @Test
    void aRefusedTaskLeaseIsSaidForEachCollector() {
        cycle(360, "2026-01-15T04:05:00Z", false).run();
        assertEquals(List.of(), ran);
        assertEquals(3, lines.size());
        assertTrue(lines.get(0).startsWith("[POLICY_CHECKPOINT_CLEANUP] not run: the task lease was refused"), lines.get(0));
        assertTrue(lines.get(1).startsWith("[POLICY_CHUNK_GC] not run: the task lease was refused"), lines.get(1));
        assertTrue(lines.get(2).startsWith("[PAN_POLICY_CHUNK_GC] not run: the task lease was refused"), lines.get(2));
    }

    @Test
    void onlyJobStatesWithNoWayOutCountAsEnded() {
        assertEquals(List.of("COMPLETED", "FAILED", "REJECTED", "CANCELLED", "RECONCILED"),
                PolicyChunkGcCycle.endedJobStates());
    }
}
