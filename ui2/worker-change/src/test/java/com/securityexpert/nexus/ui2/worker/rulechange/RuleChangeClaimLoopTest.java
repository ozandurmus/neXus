package com.securityexpert.nexus.ui2.worker.rulechange;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.jobs.JobState;
import com.securityexpert.nexus.ui2.jobs.lease.ClaimedJob;
import com.securityexpert.nexus.ui2.jobs.lease.JobLeaseRepository;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeLock;

class RuleChangeClaimLoopTest {

    private static final Duration LEASE = Duration.ofSeconds(60);

    private final JobLeaseRepository leases = mock(JobLeaseRepository.class);
    private final List<ClaimedJob> executed = new ArrayList<>();

    private RuleChangeClaimLoop loop(boolean unlocked, boolean draining) {
        return new RuleChangeClaimLoop("change-1", new RuleChangeLock(unlocked), leases,
                (job, leaseLost) -> executed.add(job), LEASE, Duration.ofMillis(10), () -> draining);
    }

    @Test
    void withTheLockOffOrWhileDrainingNothingIsClaimed() {
        assertFalse(loop(false, false).runSingleIteration());
        assertFalse(loop(true, true).runSingleIteration());
        verifyNoInteractions(leases);
    }

    @Test
    void engineJobsLeftExecutingAreSettledAtEveryCycleAlsoWithTheLockOffAndAFailureDoesNotStopTheQueue() {
        int[] settled = {0};
        RuleChangeRunExecutor executor = new RuleChangeRunExecutor() {
            @Override
            public void execute(ClaimedJob job, java.util.function.BooleanSupplier leaseLost) {
                executed.add(job);
            }

            @Override
            public void settleLeftExecuting() {
                settled[0]++;
                throw new IllegalStateException("database not reachable");
            }
        };
        ClaimedJob job = new ClaimedJob("job-1", 1L);
        when(leases.claimNext("change-1", List.of("rule_change_pan", "rule_change_cp"), LEASE))
                .thenReturn(Optional.of(job));

        for (boolean unlocked : new boolean[] {false, true}) {
            new RuleChangeClaimLoop("change-1", new RuleChangeLock(unlocked), leases, executor, LEASE,
                    Duration.ofMillis(10), () -> false).runSingleIteration();
        }

        assertEquals(2, settled[0]);
        assertEquals(List.of(job), executed);
    }

    @Test
    void theLockIsOffUnlessTheVariableSaysTrue() {
        assertFalse(RuleChangeLock.fromValue(null).enabled());
        assertFalse(RuleChangeLock.fromValue("yes").enabled());
        assertTrue(RuleChangeLock.fromValue("TRUE").enabled());
    }

    @Test
    void onlyTheTwoRuleChangeTypesAreClaimed() {
        ClaimedJob job = new ClaimedJob("job-1", 1L);
        when(leases.claimNext("change-1", List.of("rule_change_pan", "rule_change_cp"), LEASE))
                .thenReturn(Optional.of(job));
        assertTrue(loop(true, false).runSingleIteration());
        assertEquals(List.of(job), executed);
    }

    @Test
    void untilTheRunsExistAClaimedJobEndsRejectedBeforeAnythingIsSent() {
        new RunNotBuiltExecutor(leases).execute(new ClaimedJob("job-1", 3L), () -> false);
        verify(leases).transitionState("job-1", 3L, JobState.CLAIMED, JobState.REJECTED, "system:worker",
                "rule_change_run_refused", "RULE_CHANGE_RUN_NOT_BUILT");
        verify(leases, org.mockito.Mockito.never()).heartbeat(any(), org.mockito.ArgumentMatchers.anyLong(), any());
    }
}
