package com.securityexpert.nexus.ui2.worker.policy;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;
import java.util.*;
import org.junit.jupiter.api.Test;
import com.securityexpert.nexus.ui2.capability.*;
import com.securityexpert.nexus.ui2.jobs.JobState;
import com.securityexpert.nexus.ui2.jobs.executor.JobOutcome;
import com.securityexpert.nexus.ui2.jobs.lease.JobLeaseRepository;
import com.securityexpert.nexus.ui2.jobs.stepattempt.JobStepAttemptRepository;
import com.securityexpert.nexus.ui2.persistence.discovery.*;
import com.securityexpert.nexus.ui2.persistence.policy.*;

class PolicyCollectionJobExecutorTest {
    @Test void bothPolicyJobWritersStoreReadableGzipJsonLines(@org.junit.jupiter.api.io.TempDir java.nio.file.Path root) throws Exception {
        for (String vendor : List.of("check_point", "palo_alto")) {
            String jobType = vendor.equals("check_point") ? "cp_policy_collect" : "pan_policy_collect";
            var leases = mock(JobLeaseRepository.class);
            var attempts = mock(JobStepAttemptRepository.class);
            var runs = mock(DiscoveryRunRepository.class);
            var repository = mock(PolicyCollectionRepository.class);
            var cp = mock(CheckPointPolicyCollector.class);
            var pan = mock(PanoramaPolicyCollector.class);
            var jobs = mock(com.securityexpert.nexus.ui2.persistence.jobrecords.JobRecordDao.class);
            var ref = new java.util.concurrent.atomic.AtomicReference<String>();
            var key = new java.util.concurrent.atomic.AtomicReference<byte[]>();
            when(jobs.writeBackupTranscript(eq(jobType), eq(1L), anyString(), any())).thenAnswer(call -> {
                ref.set(call.getArgument(2)); key.set(call.getArgument(3)); return true;
            });
            var run = new DiscoveryRun("synthetic-run", vendor, "192.0.2.10", "synthetic-ref", "synthetic-actor",
                DiscoveryRunState.FINISHED, Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty());
            when(runs.findRun("synthetic-run")).thenReturn(Optional.of(run));
            when(repository.request(jobType)).thenReturn(Optional.of(new PolicyCollectionRepository.Request("synthetic-manager", "", false)));
            when(repository.eligible("synthetic-manager", "synthetic-run")).thenReturn(true);
            when(leases.transitionState(anyString(), anyLong(), any(), any(), anyString(), anyString())).thenReturn(true);
            when(attempts.insertPreContact(anyString(), anyLong(), anyInt(), anyString(), anyString(), anyInt())).thenReturn("synthetic-attempt");
            when(attempts.writeOutcome(anyString(), anyLong(), anyString(), isNull(), anyBoolean(), nullable(Long.class), isNull(), isNull())).thenReturn(true);
            when(repository.publish(anyString(), anyLong(), anyList(), anyString())).thenReturn(true);
            org.mockito.stubbing.Answer<Object> collect = call -> {
                var channel = vendor.equals("check_point") ? "ssh" : "https";
                com.securityexpert.nexus.ui2.worker.transcript.JobTranscriptScope.add(channel, "request", "synthetic request");
                com.securityexpert.nexus.ui2.worker.transcript.JobTranscriptScope.add(channel, "response", "synthetic response");
                return List.of();
            };
            doAnswer(collect).when(cp).collect(any(), any(), any(), any(), any(), any());
            doAnswer(collect).when(pan).collect(any(), any(), any(), any(), any());
            var cipher = com.securityexpert.nexus.ui2.platform.ArtefactStoreCipher.fromBase64Key(
                Base64.getEncoder().encodeToString(new byte[32]));
            var store = new com.securityexpert.nexus.ui2.persistence.artefact.FileArtefactStore(root.resolve(jobType), cipher);
            var executor = new PolicyCollectionJobExecutor(leases, attempts, runs, repository, cp, ignored -> List.of())
                .withPanorama(pan).withTranscript(store, jobs);
            assertInstanceOf(JobOutcome.Completed.class, executor.execute(jobType, 1, "synthetic-run"));
            assertNotNull(ref.get());
            try (var input = store.retrieve(new com.securityexpert.nexus.ui2.persistence.artefact.ArtefactRef(ref.get()), key.get(), true);
                 var lines = new java.io.BufferedReader(new java.io.InputStreamReader(input, java.nio.charset.StandardCharsets.UTF_8))) {
                var json = new com.fasterxml.jackson.databind.ObjectMapper();
                var entries = lines.lines().map(line -> {
                    try { return json.readTree(line); } catch (java.io.IOException invalid) { throw new AssertionError(invalid); }
                }).toList();
                // Check Point runs add the masked [CP_POLICY_RUN] record note before the verdict.
                assertEquals(vendor.equals("check_point") ? 4 : 3, entries.size(), jobType);
                assertEquals("synthetic response", entries.get(1).get("text").asText());
                if (vendor.equals("check_point")) assertTrue(entries.get(2).get("text").asText().startsWith("[CP_POLICY_RUN] mode=CHANGED_ONLY origin=MANUAL "));
                var verdict = entries.get(entries.size() - 1);
                assertEquals("Completed", verdict.get("text").asText());
                assertEquals("verdict", verdict.get("kind").asText());
            }
        }
    }

    /** The policy worker's store writer: a transcript refused by the per-store quota never fails the run, stores nothing and is audited. */
    @Test void aPolicyTranscriptRefusedByThePerStoreQuotaStoresNothingAndIsRecordedForTheAudit(
            @org.junit.jupiter.api.io.TempDir java.nio.file.Path root) throws Exception {
        var leases = mock(JobLeaseRepository.class);
        var attempts = mock(JobStepAttemptRepository.class);
        var runs = mock(DiscoveryRunRepository.class);
        var repository = mock(PolicyCollectionRepository.class);
        var cp = mock(CheckPointPolicyCollector.class);
        var jobs = mock(com.securityexpert.nexus.ui2.persistence.jobrecords.JobRecordDao.class);
        var run = new DiscoveryRun("synthetic-run", "check_point", "192.0.2.10", "synthetic-ref", "synthetic-actor",
            DiscoveryRunState.FINISHED, Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty());
        when(runs.findRun("synthetic-run")).thenReturn(Optional.of(run));
        when(repository.request("cp_policy_collect")).thenReturn(Optional.of(new PolicyCollectionRepository.Request("synthetic-manager", "", false)));
        when(repository.eligible("synthetic-manager", "synthetic-run")).thenReturn(true);
        when(leases.transitionState(anyString(), anyLong(), any(), any(), anyString(), anyString())).thenReturn(true);
        when(attempts.insertPreContact(anyString(), anyLong(), anyInt(), anyString(), anyString(), anyInt())).thenReturn("synthetic-attempt");
        when(attempts.writeOutcome(anyString(), anyLong(), anyString(), isNull(), anyBoolean(), nullable(Long.class), isNull(), isNull())).thenReturn(true);
        when(repository.publish(anyString(), anyLong(), anyList(), anyString())).thenReturn(true);
        doAnswer(call -> {
            com.securityexpert.nexus.ui2.worker.transcript.JobTranscriptScope.add("ssh", "request", "synthetic request");
            return List.of();
        }).when(cp).collect(any(), any(), any(), any(), any(), any());
        var refusals = new java.util.concurrent.CopyOnWriteArrayList<
            com.securityexpert.nexus.ui2.persistence.artefact.ArtefactStoreRefusalRecorder.Refusal>();
        var cipher = com.securityexpert.nexus.ui2.platform.ArtefactStoreCipher.fromBase64Key(
            Base64.getEncoder().encodeToString(new byte[32]));
        var store = new com.securityexpert.nexus.ui2.persistence.artefact.FileArtefactStore(root, cipher)
            .withStoreQuotas(() -> java.util.Map.of("transcript", 1L)).withRefusalRecorder(refusals::add);
        var executor = new PolicyCollectionJobExecutor(leases, attempts, runs, repository, cp, ignored -> List.of())
            .withTranscript(store, jobs);
        assertInstanceOf(JobOutcome.Completed.class, executor.execute("cp_policy_collect", 1, "synthetic-run"));
        org.mockito.Mockito.verify(jobs, org.mockito.Mockito.never()).writeBackupTranscript(anyString(), anyLong(), anyString(), any());
        try (var walk = java.nio.file.Files.walk(root)) {
            assertEquals(0, walk.filter(java.nio.file.Files::isRegularFile).count(), "no partial transcript file");
        }
        assertEquals(1, refusals.size());
        assertEquals("transcript", refusals.get(0).store());
        assertEquals("store", refusals.get(0).scope());
        assertEquals("cp_policy_collect", refusals.get(0).jobId());
    }

    @Test void allDomainsThrottledCannotFinishAsPlainCompleted() {
        var leases = mock(JobLeaseRepository.class);
        var attempts = mock(JobStepAttemptRepository.class);
        var runs = mock(DiscoveryRunRepository.class);
        var repository = mock(PolicyCollectionRepository.class);
        var collector = mock(CheckPointPolicyCollector.class);
        var run = new DiscoveryRun("run-1", "check_point", "192.0.2.10", "synthetic-ref", "synthetic-actor",
            DiscoveryRunState.FINISHED, Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty());
        when(runs.findRun("run-1")).thenReturn(Optional.of(run));
        when(repository.request("job-1")).thenReturn(Optional.of(new PolicyCollectionRepository.Request("mds-1", "", true)));
        when(repository.eligible("mds-1", "run-1")).thenReturn(true);
        when(leases.transitionState(anyString(), anyLong(), any(), any(), anyString(), anyString())).thenReturn(true);
        when(attempts.insertPreContact(anyString(), anyLong(), anyInt(), anyString(), anyString(), anyInt()))
            .thenAnswer(call -> "attempt-" + call.getArgument(2));
        when(attempts.writeOutcome(anyString(), anyLong(), anyString(), isNull(), anyBoolean(), any(), isNull(), isNull())).thenReturn(true);
        when(repository.publish(anyString(), anyLong(), anyList(), anyString(), anyString())).thenReturn(true);
        doAnswer(call -> {
            @SuppressWarnings("unchecked") var failure = (java.util.function.Consumer<com.securityexpert.nexus.ui2.policy.PolicySnapshot.CollectionFailure>) call.getArgument(4);
            failure.accept(new com.securityexpert.nexus.ui2.policy.PolicySnapshot.CollectionFailure("domain-1", "THROTTLED"));
            return List.of();
        }).when(collector).collect(any(), any(), any(), any(), any(), any());
        var executor = new PolicyCollectionJobExecutor(leases, attempts, runs, repository, collector, key -> List.of());
        assertInstanceOf(JobOutcome.Failed.class, executor.execute("job-1", 1, "run-1"));
        verify(repository).publish(eq("job-1"), eq(1L), eq(List.of()), anyString(), eq("domain-1: THROTTLED"));
        verify(repository, never()).publish(anyString(), anyLong(), anyList(), anyString());
    }

    @Test @org.junit.jupiter.api.Timeout(15)
    void aRunningCollectionWritesItsLiveLinesAndAFailedWriteChangesNothing() {
        for (boolean broken : new boolean[] {false, true}) {
            var leases = mock(JobLeaseRepository.class);
            var attempts = mock(JobStepAttemptRepository.class);
            var runs = mock(DiscoveryRunRepository.class);
            var repository = mock(PolicyCollectionRepository.class);
            var collector = mock(CheckPointPolicyCollector.class);
            var run = new DiscoveryRun("run-1", "check_point", "192.0.2.10", "synthetic-ref", "synthetic-actor",
                DiscoveryRunState.FINISHED, Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty());
            when(runs.findRun("run-1")).thenReturn(Optional.of(run));
            when(repository.request("job-1")).thenReturn(Optional.of(new PolicyCollectionRepository.Request("mds-1", "", false)));
            when(repository.eligible("mds-1", "run-1")).thenReturn(true);
            when(leases.transitionState(anyString(), anyLong(), any(), any(), anyString(), anyString())).thenReturn(true);
            when(attempts.insertPreContact(anyString(), anyLong(), anyInt(), anyString(), anyString(), anyInt()))
                .thenAnswer(call -> "attempt-" + call.getArgument(2));
            when(attempts.writeOutcome(anyString(), anyLong(), anyString(), isNull(), anyBoolean(), any(), isNull(), isNull())).thenReturn(true);
            when(repository.publish(anyString(), anyLong(), anyList(), anyString())).thenReturn(true);
            var during = new ArrayList<String>();
            var lines = Collections.synchronizedList(new ArrayList<String>());
            doAnswer(call -> {
                // A second thread, as the parallel page reads run: it writes into the same job's live view.
                var pool = java.util.concurrent.Executors.newSingleThreadExecutor();
                try {
                    pool.submit(PolicyCollectionTrace.worker(() -> {
                        PolicyCollectionTrace.step("synthetic-page", "opaque-ref");
                        PolicyCollectionTrace.sent();
                        during.addAll(lines);
                        PolicyCollectionTrace.result(System.nanoTime(), 7, "Completed");
                        return null;
                    })).get(5, java.util.concurrent.TimeUnit.SECONDS);
                } finally { pool.shutdownNow(); }
                return List.of();
            }).when(collector).collect(any(), any(), any(), any(), any(), any());
            var executor = new PolicyCollectionJobExecutor(leases, attempts, runs, repository, collector, key -> List.of())
                .withLiveEvents(jobId -> event -> {
                    if (broken) throw new IllegalStateException("synthetic store down");
                    lines.add(event.kind().wire() + " " + event.operation() + " " + event.detail());
                });
            assertInstanceOf(JobOutcome.Completed.class, executor.execute("job-1", 1, "run-1"));
            assertNull(com.securityexpert.nexus.ui2.worker.transcript.JobLiveScope.current());
            if (broken) { assertEquals(List.of(), lines); continue; }
            assertEquals("sent synthetic-page null", during.get(during.size() - 1), "the sent line exists before the answer");
            assertTrue(lines.contains("answer synthetic-page null"), lines.toString());
            assertEquals("note null policy collection started", lines.get(0));
            assertEquals("note null policy collection finished", lines.get(lines.size() - 1));
        }
    }

    @Test @org.junit.jupiter.api.Timeout(15)
    void concurrentPagesCloseTheirOwnLedgerAttempts() {
        var leases = mock(JobLeaseRepository.class);
        var attempts = mock(JobStepAttemptRepository.class);
        var runs = mock(DiscoveryRunRepository.class);
        var repository = mock(PolicyCollectionRepository.class);
        var collector = mock(CheckPointPolicyCollector.class);
        var run = new DiscoveryRun("run-1", "check_point", "192.0.2.10", "synthetic-ref", "synthetic-actor",
            DiscoveryRunState.FINISHED, Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty());
        when(runs.findRun("run-1")).thenReturn(Optional.of(run));
        when(repository.request("job-1")).thenReturn(Optional.of(new PolicyCollectionRepository.Request("mds-1", "", false)));
        when(repository.eligible("mds-1", "run-1")).thenReturn(true);
        when(leases.transitionState(anyString(), anyLong(), any(), any(), anyString(), anyString())).thenReturn(true);
        when(attempts.insertPreContact(anyString(), anyLong(), anyInt(), anyString(), anyString(), anyInt()))
            .thenAnswer(call -> "attempt-" + call.getArgument(2));
        when(attempts.writeOutcome(anyString(), anyLong(), anyString(), isNull(), anyBoolean(), any(), isNull(), isNull())).thenReturn(true);
        when(repository.publish(anyString(), anyLong(), anyList(), anyString())).thenReturn(true);
        doAnswer(call -> {
            var pool = java.util.concurrent.Executors.newFixedThreadPool(2);
            var ready = new java.util.concurrent.CountDownLatch(2);
            try {
                var futures = new ArrayList<java.util.concurrent.Future<Void>>();
                for (int i = 0; i < 2; i++) futures.add(pool.submit(PolicyCollectionTrace.worker(() -> {
                    PolicyCollectionTrace.step("synthetic-page", "opaque-ref");
                    ready.countDown();
                    assertTrue(ready.await(5, java.util.concurrent.TimeUnit.SECONDS));
                    PolicyCollectionTrace.result(System.nanoTime(), 1, "Completed");
                    return null;
                })));
                for (var future : futures) future.get(5, java.util.concurrent.TimeUnit.SECONDS);
            } finally { pool.shutdownNow(); }
            return List.of();
        }).when(collector).collect(any(), any(), any(), any(), any(), any());
        var executor = new PolicyCollectionJobExecutor(leases, attempts, runs, repository, collector, key -> List.of());
        assertInstanceOf(JobOutcome.Completed.class, executor.execute("job-1", 1, "run-1"));
        for (int step = 1; step <= 2; step++) verify(attempts).writeOutcome("attempt-" + step, 1,
            "MATCHED", null, true, 1L, null, null);
    }

    @Test void cancellationFinishesCancelledAndKeepsAlreadyPublishedUnits() {
        var leases = mock(JobLeaseRepository.class);
        var attempts = mock(JobStepAttemptRepository.class);
        var runs = mock(DiscoveryRunRepository.class);
        var repository = mock(PolicyCollectionRepository.class);
        var collector = mock(CheckPointPolicyCollector.class);
        var cancelled = new java.util.concurrent.atomic.AtomicBoolean();
        var run = new DiscoveryRun("run-1", "check_point", "192.0.2.10", "synthetic-ref", "synthetic-actor",
            DiscoveryRunState.FINISHED, Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty());
        when(runs.findRun("run-1")).thenReturn(Optional.of(run));
        when(repository.request("job-1")).thenReturn(Optional.of(new PolicyCollectionRepository.Request("mds-1", "", false)));
        when(repository.eligible("mds-1", "run-1")).thenReturn(true);
        when(leases.transitionState(anyString(), anyLong(), any(), any(), anyString(), anyString())).thenReturn(true);
        when(leases.transitionState(anyString(), anyLong(), any(), any(), anyString(), anyString(), anyString())).thenReturn(true);
        when(leases.cancellationRequested("job-1", 1)).thenAnswer(call -> cancelled.get());
        when(attempts.insertPreContact(anyString(), anyLong(), anyInt(), anyString(), anyString(), anyInt())).thenReturn("attempt-1");
        when(attempts.writeOutcome(anyString(), anyLong(), anyString(), isNull(), anyBoolean(), nullable(Long.class), isNull(), isNull())).thenReturn(true);
        when(repository.checkpoint(anyString(), anyLong(), any(), anyString())).thenReturn(true);
        var metadata = new com.securityexpert.nexus.ui2.policy.PolicySnapshot.Metadata("policy-1", "mds-1", "MGR-BRAVO-01", "CP",
            "domain-1", "DOM-TANGO-01", "OBJ-POLICY-01", "2026-10-02T00:00:00Z", "", List.of());
        var snapshot = new com.securityexpert.nexus.ui2.policy.PolicySnapshot(metadata, List.of(), Map.of());
        doAnswer(call -> {
            java.util.function.Consumer<com.securityexpert.nexus.ui2.policy.PolicySnapshot> publish = call.getArgument(3);
            publish.accept(snapshot);
            cancelled.set(true);
            throw PolicyCollectionTrace.failure("CANCELLED");
        }).when(collector).collect(any(), any(), any(), any(), any(), any());
        var executor = new PolicyCollectionJobExecutor(leases, attempts, runs, repository, collector, key -> List.of());
        assertInstanceOf(JobOutcome.Cancelled.class, executor.execute("job-1", 1, "run-1"));
        verify(repository).checkpoint(eq("job-1"), eq(1L), any(), anyString());
        verify(leases).transitionState("job-1", 1, JobState.EXECUTING, JobState.CANCELLED, "system:worker", "job_cancel_finish", "CANCELLED");
        verify(repository, never()).publish(anyString(), anyLong(), anyList(), anyString());
        verify(repository, never()).publish(anyString(), anyLong(), anyList(), anyString(), anyString());
    }

    @Test void partialFailureRetainsSnapshotAndLedgerContainsOnlySafeClass() {
        var leases = mock(JobLeaseRepository.class);
        var attempts = mock(JobStepAttemptRepository.class);
        var runs = mock(DiscoveryRunRepository.class);
        var repository = mock(PolicyCollectionRepository.class);
        var collector = mock(CheckPointPolicyCollector.class);
        var run = new DiscoveryRun("run-1", "check_point", "192.0.2.10", "synthetic-ref", "synthetic-actor",
            DiscoveryRunState.FINISHED, Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty());
        when(runs.findRun("run-1")).thenReturn(Optional.of(run));
        when(repository.request("job-1")).thenReturn(Optional.of(new PolicyCollectionRepository.Request("mds-1", "", false)));
        when(repository.eligible("mds-1", "run-1")).thenReturn(true);
        when(leases.transitionState(anyString(), anyLong(), any(), any(), anyString(), anyString())).thenReturn(true);
        when(attempts.insertPreContact(anyString(), anyLong(), anyInt(), anyString(), anyString(), anyInt())).thenReturn("attempt-1");
        when(attempts.writeOutcome(anyString(), anyLong(), anyString(), isNull(), anyBoolean(), nullable(Long.class), isNull(), isNull())).thenReturn(true);
        when(repository.publish(anyString(), anyLong(), anyList(), anyString(), anyString())).thenReturn(true);
        when(collector.collect(any(), any(), any(), any(), any(), any())).thenThrow(new IllegalStateException("synthetic private detail"));
        var executor = new PolicyCollectionJobExecutor(leases, attempts, runs, repository, collector, key -> List.of());
        assertInstanceOf(JobOutcome.Failed.class, executor.execute("job-1", 1, "run-1"));
        verify(repository, never()).publish(anyString(), anyLong(), anyList(), anyString());
        verify(repository).publish(eq("job-1"), eq(1L), eq(List.of()), anyString(),
                eq("preflight target=run-1: FAILED_IllegalStateException"));
        when(repository.eligible("mds-1", "run-1")).thenReturn(false);
        assertInstanceOf(JobOutcome.Rejected.class, executor.execute("job-1", 1, "run-1"));
        verify(collector, times(1)).collect(any(), any(), any(), any(), any(), any());
    }
    @Test void successfulDiscoveryQueuesOnlyMatchingMdsAndMissingGatesBlockIt() {
        var repository = mock(PolicyCollectionRepository.class);
        when(repository.sources()).thenReturn(List.of(new PolicyCollectionRepository.Source("mds-1", "run-1"),
                new PolicyCollectionRepository.Source("mds-2", "another-run")));
        var run = new DiscoveryRun("run-1", "check_point", "192.0.2.10", "synthetic-ref", "synthetic-actor",
            DiscoveryRunState.FINISHED, Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty());
        GateRegistryPort gates = key -> GateRegistryFixtureLoader.loadFromStream(getClass().getResourceAsStream("/capabilities/gate_registry_fixture.yaml"))
            .stream().filter(row -> row.key().equals(key)).toList();
        var executor = new PolicyCollectionJobExecutor(null, null, null, repository, null, gates);
        executor.afterDiscovery(run);
        verify(repository).enqueue(eq("mds-1"), eq(""), eq(true), anyString(), eq(PolicyCollectionRepository.Mode.CHANGED_ONLY));
        verify(repository, never()).enqueue(eq("mds-2"), anyString(), anyBoolean(), anyString(), any());
        new PolicyCollectionJobExecutor(null, null, null, repository, null, key -> List.of()).afterDiscovery(run);
        verify(repository, times(1)).enqueue(anyString(), anyString(), anyBoolean(), anyString(), any());
    }    @Test void panoramaFailureDoesNotPublishAndDiscoveryUsesOnlyApprovedGates() {
        var leases = mock(JobLeaseRepository.class);
        var attempts = mock(JobStepAttemptRepository.class);
        var runs = mock(DiscoveryRunRepository.class);
        var repository = mock(PolicyCollectionRepository.class);
        var collector = mock(PanoramaPolicyCollector.class);
        var run = new DiscoveryRun("run-pan", "palo_alto", "192.0.2.10", "synthetic-ref", "synthetic-actor",
            DiscoveryRunState.FINISHED, Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty());
        when(runs.findRun("run-pan")).thenReturn(Optional.of(run));
        when(repository.request("job-pan")).thenReturn(Optional.of(new PolicyCollectionRepository.Request("pan-1", "", false)));
        when(repository.eligible("pan-1", "run-pan")).thenReturn(true);
        when(repository.sources()).thenReturn(List.of(new PolicyCollectionRepository.Source("pan-1", "run-pan", "palo_alto")));
        when(leases.transitionState(anyString(), anyLong(), any(), any(), anyString(), anyString())).thenReturn(true);
        when(attempts.insertPreContact(anyString(), anyLong(), anyInt(), anyString(), anyString(), anyInt())).thenReturn("attempt-pan");
        when(attempts.writeOutcome(anyString(), anyLong(), anyString(), isNull(), anyBoolean(), nullable(Long.class), isNull(), isNull())).thenReturn(true);
        when(repository.publish(anyString(), anyLong(), anyList(), anyString(), anyString())).thenReturn(true);
        when(collector.collect(any(), any(), any(), any(), any())).thenThrow(new IllegalStateException("synthetic incomplete page"));
        GateRegistryPort gates = key -> GateRegistryFixtureLoader.loadFromStream(getClass().getResourceAsStream("/capabilities/gate_registry_fixture.yaml"))
            .stream().filter(row -> row.key().equals(key)).toList();
        var executor = new PolicyCollectionJobExecutor(leases, attempts, runs, repository, null, gates).withPanorama(collector);
        executor.afterDiscovery(run);
        verify(repository).enqueue(eq("pan-1"), eq(""), eq(true), anyString(), eq(PolicyCollectionRepository.Mode.CHANGED_ONLY));
        assertInstanceOf(JobOutcome.Failed.class, executor.execute("job-pan", 1, "run-pan"));
        verify(repository, never()).publish(anyString(), anyLong(), anyList(), anyString());
        verify(attempts).insertPreContact(eq("job-pan"), eq(1L), eq(0), eq("PAN_POLICY_READ"), eq("read"), eq(1));
    }
    @Test void bothVendorsShareIncrementalWarningAndFatalOutcomes() {
        for (String vendor : List.of("check_point", "palo_alto")) {
            var leases = mock(JobLeaseRepository.class);
            var attempts = mock(JobStepAttemptRepository.class);
            var runs = mock(DiscoveryRunRepository.class);
            var repository = mock(PolicyCollectionRepository.class);
            var cp = mock(CheckPointPolicyCollector.class);
            var pan = mock(PanoramaPolicyCollector.class);
            var run = new DiscoveryRun("run-1", vendor, "192.0.2.10", "synthetic-ref", "synthetic-actor",
                DiscoveryRunState.FINISHED, Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty());
            when(runs.findRun("run-1")).thenReturn(Optional.of(run));
            when(repository.request("job-1")).thenReturn(Optional.of(new PolicyCollectionRepository.Request("manager-1", "", false)));
            when(repository.eligible("manager-1", "run-1")).thenReturn(true);
            when(leases.transitionState(anyString(), anyLong(), any(), any(), anyString(), anyString())).thenReturn(true);
            when(attempts.insertPreContact(anyString(), anyLong(), anyInt(), anyString(), anyString(), anyInt())).thenReturn("attempt-1");
            when(attempts.writeOutcome(anyString(), anyLong(), anyString(), isNull(), anyBoolean(), nullable(Long.class), isNull(), isNull())).thenReturn(true);
            when(repository.checkpoint(anyString(), anyLong(), any(), anyString())).thenReturn(true);
            when(repository.publishWithWarnings(anyString(), anyLong(), anyList(), anyString(), anyString())).thenReturn(true);
            when(repository.publish(anyString(), anyLong(), anyList(), anyString())).thenReturn(true);
            when(repository.publish(anyString(), anyLong(), anyList(), anyString(), anyString())).thenReturn(true);
            String[] failure = {"XML_PARSE_OR_SIZE_FAILED"};
            org.mockito.stubbing.Answer<Object> collect = call -> {
                var metadata = new com.securityexpert.nexus.ui2.policy.PolicySnapshot.Metadata("policy-1", "manager-1", "MGR-BRAVO-01",
                    vendor.equals("check_point") ? "CP" : "PAN", "unit-1", "OBJ-UNIT-01", "OBJ-POLICY-01", "2026-10-02T03:39:00Z", "", List.of());
                var failures = failure[0].isEmpty() ? List.<com.securityexpert.nexus.ui2.policy.PolicySnapshot.CollectionFailure>of()
                    : List.of(new com.securityexpert.nexus.ui2.policy.PolicySnapshot.CollectionFailure("unit-2", "policy: " + failure[0]));
                if (vendor.equals("check_point")) {
                    java.util.function.Consumer<com.securityexpert.nexus.ui2.policy.PolicySnapshot.CollectionFailure> domainFailure = call.getArgument(4);
                    failures.forEach(domainFailure);
                }
                var snapshot = new com.securityexpert.nexus.ui2.policy.PolicySnapshot(metadata, List.of(), Map.of(),
                    vendor.equals("check_point") ? List.of() : failures);
                java.util.function.Consumer<com.securityexpert.nexus.ui2.policy.PolicySnapshot> publish = call.getArgument(3);
                publish.accept(snapshot);
                if (PolicyCollectionTrace.fatal(new PolicyCollectionTrace.Failure("policy: " + failure[0])))
                    throw PolicyCollectionTrace.failure(failure[0]);
                return vendor.equals("check_point") ? List.of(snapshot) : failures;
            };
            doAnswer(collect).when(cp).collect(any(), any(), any(), any(), any(), any());
            doAnswer(collect).when(pan).collect(any(), any(), any(), any(), any());
            var executor = new PolicyCollectionJobExecutor(leases, attempts, runs, repository, cp, key -> List.of()).withPanorama(pan);
            assertInstanceOf(JobOutcome.Completed.class, executor.execute("job-1", 1, "run-1"));
            verify(attempts).insertPreContact(eq("job-1"), eq(1L), eq(-1),
                eq("POLICY_PROGRESS_GAP_XML_PARSE_OR_SIZE_FAILED"), eq("read"), eq(1));
            var order = inOrder(repository);
            order.verify(repository).request("job-1");
            order.verify(repository).eligible("manager-1", "run-1");
            order.verify(repository).checkpoint(eq("job-1"), eq(1L), any(), anyString());
            order.verify(repository).publishWithWarnings(eq("job-1"), eq(1L), anyList(), anyString(), startsWith("PARTIAL_SNAPSHOT "));
            failure[0] = "THROTTLED";
            assertInstanceOf(JobOutcome.Completed.class, executor.execute("job-1", 1, "run-1"));
            verify(repository).publishWithWarnings(eq("job-1"), eq(1L), anyList(), anyString(),
                eq("PARTIAL_SNAPSHOT unit-2: policy: THROTTLED"));
            verify(attempts).insertPreContact(eq("job-1"), eq(1L), eq(-1),
                eq("POLICY_PROGRESS_GAP_THROTTLED"), eq("read"), eq(1));
            failure[0] = "";
            assertInstanceOf(JobOutcome.Completed.class, executor.execute("job-1", 1, "run-1"));
            verify(repository).publish(eq("job-1"), eq(1L), eq(List.of()), anyString());
            for (String fatal : List.of("JOB_DEADLINE", "POLICY_GATE_UNAVAILABLE", "INTERRUPTED", "AUTHENTICATION_FAILURE")) {
                failure[0] = fatal;
                var outcome = assertInstanceOf(JobOutcome.Failed.class, executor.execute("job-1", 1, "run-1"));
                assertTrue(outcome.terminalReason().startsWith("PARTIAL_SNAPSHOT "));
                assertTrue(outcome.terminalReason().endsWith(": " + fatal));
                verify(repository).publish(eq("job-1"), eq(1L), eq(List.of()), anyString(), endsWith(": " + fatal));
            }
            failure[0] = "LEASE_LOST";
            assertInstanceOf(JobOutcome.ZombieStopped.class, executor.execute("job-1", 1, "run-1"));
            failure[0] = "";
            when(repository.checkpoint(anyString(), anyLong(), any(), anyString())).thenReturn(false);
            assertInstanceOf(JobOutcome.ZombieStopped.class, executor.execute("job-1", 1, "run-1"));
        }
    }
    private static DiscoveryRun refresh(String vendor, String actor, String startedAt) {
        return new DiscoveryRun("run-1", vendor, "192.0.2.10", "synthetic-ref", actor, DiscoveryRunState.FINISHED, Optional.empty(),
            Optional.ofNullable(startedAt).map(java.time.Instant::parse), Optional.empty(), Optional.empty());
    }
    @Test void nightlyDiscoveryQueuesFullWhileDaytimeKeepsChangedOnly() {
        var repository = mock(PolicyCollectionRepository.class);
        when(repository.sources()).thenReturn(List.of(new PolicyCollectionRepository.Source("mds-1", "run-1")));
        GateRegistryPort gates = key -> GateRegistryFixtureLoader.loadFromStream(getClass().getResourceAsStream("/capabilities/gate_registry_fixture.yaml"))
            .stream().filter(row -> row.key().equals(key)).toList();
        var executor = new PolicyCollectionJobExecutor(null, null, null, repository, null, gates);
        // 00:02 Europe/Istanbul (UTC+3) is the daily full window.
        executor.afterDiscovery(refresh("check_point", "system:discovery-refresh", "2026-10-18T21:02:00Z"));
        verify(repository).enqueue(eq("mds-1"), eq(""), eq(true), anyString(), eq(PolicyCollectionRepository.Mode.FULL));
        // 06:03 is a changed-only window for the scheduled Check Point run.
        executor.afterDiscovery(refresh("check_point", "system:discovery-refresh", "2026-10-19T03:03:00Z"));
        verify(repository).enqueue(eq("mds-1"), eq(""), eq(true), anyString(), eq(PolicyCollectionRepository.Mode.CHANGED_ONLY));
    }
    @Test void automaticModeIsFullAtMidnightChangedOnlyOtherwiseAndPanoramaAlwaysFull() {
        var now = java.time.Instant.parse("2026-10-19T09:00:00Z");
        String refresh = PolicyCollectionRepository.SCHEDULED_REFRESH_ACTOR;
        // Slot starts in Europe/Istanbul: 00, 06, 12, 18 (UTC+3: 21, 03, 09, 15 UTC).
        assertEquals(PolicyCollectionRepository.Mode.FULL, PolicyCollectionJobExecutor.automaticMode(refresh("check_point", refresh, "2026-10-18T21:00:00Z"), now));
        assertEquals(PolicyCollectionRepository.Mode.FULL, PolicyCollectionJobExecutor.automaticMode(refresh("check_point", refresh, "2026-10-19T02:59:00Z"), now));
        for (String started : List.of("2026-10-19T03:00:00Z", "2026-10-19T09:05:00Z", "2026-10-19T15:10:00Z", "2026-10-19T20:59:00Z"))
            assertEquals(PolicyCollectionRepository.Mode.CHANGED_ONLY, PolicyCollectionJobExecutor.automaticMode(refresh("check_point", refresh, started), now), started);
        // Without a start time the admission time decides (09:00 UTC = 12:00 Istanbul).
        assertEquals(PolicyCollectionRepository.Mode.CHANGED_ONLY, PolicyCollectionJobExecutor.automaticMode(refresh("check_point", refresh, null), now));
        assertEquals(PolicyCollectionRepository.Mode.FULL, PolicyCollectionJobExecutor.automaticMode(refresh("palo_alto", refresh, "2026-10-19T09:05:00Z"), now));
        // Any other discovery keeps the throttled changed-only request.
        assertEquals(PolicyCollectionRepository.Mode.CHANGED_ONLY, PolicyCollectionJobExecutor.automaticMode(refresh("check_point", "operator-1", "2026-10-18T21:00:00Z"), now));
        assertEquals(PolicyCollectionRepository.Mode.CHANGED_ONLY, PolicyCollectionJobExecutor.automaticMode(refresh("palo_alto", "operator-1", "2026-10-18T21:00:00Z"), now));
    }
}
