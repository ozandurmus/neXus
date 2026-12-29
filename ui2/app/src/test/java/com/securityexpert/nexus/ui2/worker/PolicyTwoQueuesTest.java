package com.securityexpert.nexus.ui2.worker;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.BooleanSupplier;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.jobs.executor.JobOutcome;
import com.securityexpert.nexus.ui2.jobs.lease.ClaimedJob;
import com.securityexpert.nexus.ui2.jobs.lease.JobLeaseRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.jobrecords.JobRecordDao;
import com.securityexpert.nexus.ui2.persistence.jobrecords.JobRow;
import com.securityexpert.nexus.ui2.persistence.runtime.EndpointAdmissionRepository;
import com.securityexpert.nexus.ui2.persistence.runtime.EndpointAdmissionRepository.Owner;
import com.securityexpert.nexus.ui2.persistence.runtime.ModuleRuntimeRepository;
import com.securityexpert.nexus.ui2.worker.confirm.WorkerClaimLoop;
import com.securityexpert.nexus.ui2.worker.health.WorkerHealth;
import com.securityexpert.nexus.ui2.worker.policy.PolicyCollectionJobExecutor;
import com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime;

/** PO 2026-12-29: a Panorama policy read does not wait behind a Check Point one. The real claim loops over a fake queue. */
class PolicyTwoQueuesTest {
    private static final Duration POLL = Duration.ofMillis(5);
    private static final String CP = "cp_policy_collect";
    private static final String PAN = "pan_policy_collect";

    private record Queued(String id, String capability) {}

    private final List<Queued> queue = new ArrayList<>();
    private final List<String> started = new CopyOnWriteArrayList<>();
    private final Map<String, CountDownLatch> finish = new ConcurrentHashMap<>();
    private final Map<String, Owner> owners = new ConcurrentHashMap<>();
    private final JobLeaseRepository leases = mock(JobLeaseRepository.class);
    private final JobRecordDao jobs = mock(JobRecordDao.class);
    private final DeviceRepository devices = mock(DeviceRepository.class);
    private final PolicyCollectionJobExecutor policy = mock(PolicyCollectionJobExecutor.class);
    private final EndpointAdmissionRepository admission = mock(EndpointAdmissionRepository.class);
    private final ModuleRuntimeRepository runtime = mock(ModuleRuntimeRepository.class);
    private final AtomicLong clock = new AtomicLong();
    private final WorkerHealth health = new WorkerHealth(clock::get, Duration.ofSeconds(120), Duration.ofSeconds(60));
    private final AtomicInteger cpPolls = new AtomicInteger();
    private final CountDownLatch panClaimEntered = new CountDownLatch(1);
    private volatile CountDownLatch panClaimHangs;
    private volatile boolean readsStopped;
    private List<WorkerClaimLoop> loops;
    private ExecutorService executor;

    private void submit(String id, String capability) {
        JobRow row = mock(JobRow.class);
        when(row.capabilityId()).thenReturn(capability);
        when(row.targetKind()).thenReturn("discovery_run");
        when(row.targetRef()).thenReturn("run-" + id);
        when(jobs.find(id)).thenReturn(Optional.of(row));
        finish.put(id, new CountDownLatch(1));
        synchronized (queue) { queue.add(new Queued(id, capability)); }
    }

    private void start(boolean panOwnQueue) {
        when(leases.claimNext(anyString(), any(), any())).thenAnswer(call -> {
            List<String> eligible = call.getArgument(1);
            if (eligible.contains(CP)) cpPolls.incrementAndGet();
            if (eligible.equals(List.of(PAN)) && panClaimHangs != null) {
                panClaimEntered.countDown();
                panClaimHangs.await();
            }
            synchronized (queue) {
                var next = queue.stream().filter(job -> eligible.contains(job.capability())).findFirst();
                next.ifPresent(queue::remove);
                return next.map(job -> new ClaimedJob(job.id(), 1L));
            }
        });
        when(policy.execute(anyString(), anyLong(), anyString())).thenAnswer(call -> {
            String id = call.getArgument(0);
            owners.put(id, EndpointRuntime.owner());
            started.add(id);
            assertTrue(finish.get(id).await(30, TimeUnit.SECONDS));
            if (readsStopped) throw new EndpointRuntime.AdmissionWait();
            return new JobOutcome.Completed();
        });
        loops = Ui2WorkerMain.policyClaimLoops(panOwnQueue, false,
                () -> WorkerClaimLoop.policy(leases, jobs, devices, policy, "policy-synthetic", "cp-trust", "pan-trust", false)
                        .withRuntimeAdmission(admission, runtime), health);
        executor = Ui2WorkerMain.runPolicyLoops(loops, POLL);
    }

    @AfterEach
    void stop() throws InterruptedException {
        if (executor == null) return;
        Ui2WorkerMain.stopPolicyClaims(loops, executor);
        if (panClaimHangs != null) panClaimHangs.countDown();
        finish.values().forEach(CountDownLatch::countDown);
        assertTrue(executor.awaitTermination(10, TimeUnit.SECONDS));
    }

    private static void eventually(BooleanSupplier condition) throws InterruptedException {
        long deadline = System.nanoTime() + Duration.ofSeconds(10).toNanos();
        while (!condition.getAsBoolean()) {
            assertTrue(System.nanoTime() < deadline, "not reached in 10 s");
            Thread.sleep(5);
        }
    }

    /** Several polls of an idle queue, so a second claim of the same kind would have happened by now. */
    private static void severalPolls() throws InterruptedException {
        Thread.sleep(150);
    }

    @Test
    void theSettingDefaultsToTwoLoopsAndTheGeneralFallbackStaysOne() {
        assertTrue(Ui2WorkerMain.panOwnQueue("true"));
        assertTrue(Ui2WorkerMain.panOwnQueue(""));
        assertFalse(Ui2WorkerMain.panOwnQueue(" FALSE "));
        assertEquals(List.of(List.of(CP), List.of(PAN)), WorkerClaimLoop.policyLoopCapabilities(true, false));
        assertEquals(List.of(List.of(CP, PAN)), WorkerClaimLoop.policyLoopCapabilities(false, false));
        assertEquals(List.of(List.of()), WorkerClaimLoop.policyLoopCapabilities(true, true));
        var loop = WorkerClaimLoop.policy(leases, jobs, devices, policy, "policy-synthetic", "cp-trust", "pan-trust", false);
        assertThrows(IllegalArgumentException.class, () -> loop.claimingOnly(List.of("cp_cluster_failover")));
    }

    @Test
    void aPanoramaReadIsClaimedAtOnceWhileACheckPointReadRuns() throws InterruptedException {
        submit("cp-1", CP);
        start(true);
        eventually(() -> started.contains("cp-1"));
        submit("pan-1", PAN);
        eventually(() -> started.contains("pan-1"));
        assertEquals(1, finish.get("cp-1").getCount(), "the Check Point read is still running");
        // Only the Check Point read's sessions are in the fleet-wide parallel-session count of endpoint admission.
        assertTrue(owners.get("cp-1").parallelPolicy());
        assertFalse(owners.get("pan-1").parallelPolicy());
        assertEquals("POLICY", owners.get("cp-1").purpose());
        assertEquals("POLICY", owners.get("pan-1").purpose());
    }

    @Test
    void aSecondReadOfTheSameKindWaits() throws InterruptedException {
        submit("cp-1", CP);
        submit("cp-2", CP);
        submit("pan-1", PAN);
        submit("pan-2", PAN);
        start(true);
        eventually(() -> started.size() == 2);
        severalPolls();
        assertEquals(java.util.Set.of("cp-1", "pan-1"), java.util.Set.copyOf(started));
        finish.get("cp-1").countDown();
        eventually(() -> started.contains("cp-2"));
        severalPolls();
        assertFalse(started.contains("pan-2"));
        finish.get("pan-1").countDown();
        eventually(() -> started.contains("pan-2"));
    }

    @Test
    void withTheSettingOffOneLoopRunsOneReadAtATimeInSubmittedOrder() throws InterruptedException {
        submit("pan-1", PAN);
        submit("cp-1", CP);
        submit("pan-2", PAN);
        start(false);
        assertEquals(1, loops.size());
        for (var expected : List.of(List.of("pan-1"), List.of("pan-1", "cp-1"), List.of("pan-1", "cp-1", "pan-2"))) {
            eventually(() -> started.size() == expected.size());
            severalPolls();
            assertEquals(expected, started);
            finish.get(expected.get(expected.size() - 1)).countDown();
        }
    }

    @Test
    void aDrainLetsBothRunningReadsFinishAndClaimsNothingMore() throws InterruptedException {
        submit("cp-1", CP);
        submit("pan-1", PAN);
        start(true);
        eventually(() -> started.size() == 2);
        submit("cp-2", CP);
        submit("pan-2", PAN);
        Ui2WorkerMain.stopPolicyClaims(loops, executor);
        finish.get("cp-1").countDown();
        assertFalse(executor.isTerminated(), "the Panorama read is still running");
        finish.get("pan-1").countDown();
        var stopCalls = new AtomicInteger();
        Ui2WorkerMain.awaitPolicyRead(executor, 10, 1, stopCalls::incrementAndGet);
        assertTrue(executor.isTerminated());
        assertEquals(0, stopCalls.get());
        assertEquals(2, started.size());
    }

    @Test
    void whenTheDrainWindowEndsBothRunningReadsArePutBack() throws InterruptedException {
        submit("cp-1", CP);
        submit("pan-1", PAN);
        start(true);
        eventually(() -> started.size() == 2);
        Ui2WorkerMain.stopPolicyClaims(loops, executor);
        Ui2WorkerMain.awaitPolicyRead(executor, 0, 10, () -> {
            readsStopped = true;
            finish.values().forEach(CountDownLatch::countDown);
        });
        assertTrue(executor.isTerminated());
        verify(admission).defer("cp-1", 1L);
        verify(admission).defer("pan-1", 1L);
    }

    @Test
    void livenessSeesAStalledSecondLoop() throws InterruptedException {
        panClaimHangs = new CountDownLatch(1);
        start(true);
        assertTrue(panClaimEntered.await(10, TimeUnit.SECONDS));
        clock.addAndGet(Duration.ofSeconds(121).toNanos());
        int before = cpPolls.get();
        eventually(() -> cpPolls.get() >= before + 2); // the first loop goes on iterating
        assertEquals("stalled", health.liveness().reason());
        panClaimHangs.countDown();
        eventually(() -> health.liveness().ok());
        verifyNoInteractions(admission);
    }
}
