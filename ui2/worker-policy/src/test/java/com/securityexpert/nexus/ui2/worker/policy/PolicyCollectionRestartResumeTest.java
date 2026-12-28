package com.securityexpert.nexus.ui2.worker.policy;

import com.securityexpert.nexus.ui2.testsupport.ScaledTimeout;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;
import java.time.Duration;
import java.util.*;
import java.util.concurrent.*;
import java.util.stream.IntStream;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.capability.*;
import com.securityexpert.nexus.ui2.jobs.executor.JobOutcome;
import com.securityexpert.nexus.ui2.jobs.lease.JobLeaseRepository;
import com.securityexpert.nexus.ui2.jobs.stepattempt.StepAttempt;
import com.securityexpert.nexus.ui2.jobs.stepattempt.JobStepAttemptRepository;
import com.securityexpert.nexus.ui2.jobs.transport.*;
import com.securityexpert.nexus.ui2.persistence.discovery.*;
import com.securityexpert.nexus.ui2.persistence.policy.*;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime;

/**
 * A deploy restarts the policy worker in the middle of a read (2026-12-26): the same job, taken over with a later lease
 * epoch, does not read again a package it already stored completely, as long as the domain's published session did not
 * change. The executor and the collector are real; the store is an in-memory fake keyed as the tables are.
 */
@ScaledTimeout(60)
class PolicyCollectionRestartResumeTest {
    private static final int PACKAGES = 5;
    private static final ObjectMapper JSON = new ObjectMapper();

    @BeforeEach void rulesOnly() { System.setProperty("ui2.policy.cp.collect-objects", "false"); }
    @AfterEach void restoreObjects() { System.clearProperty("ui2.policy.cp.collect-objects"); }

    private static final class Store {
        final Map<String, PolicyCollectionRepository.DomainRun> domains = new ConcurrentHashMap<>();
        final Map<String, String[]> units = new ConcurrentHashMap<>();
        final Map<String, PolicySnapshot> snapshots = new ConcurrentHashMap<>();
        final List<String> steps = new CopyOnWriteArrayList<>();

        void save(PolicySnapshotRepository.Stored stored) {
            try {
                var snapshot = JSON.readValue(stored.snapshotJson(), PolicySnapshot.class);
                // As the table: an incomplete collection never replaces a rule-complete snapshot.
                snapshots.merge(stored.id(), snapshot, (old, next) -> old.ruleComplete() && !next.ruleComplete() ? old : next);
            } catch (java.io.IOException invalid) { throw new AssertionError(invalid); }
        }
    }

    /** One synthetic management domain with five packages of one layer and one rule each. */
    private static final class Fixture {
        final Store store = new Store();
        final List<String> reads = new CopyOnWriteArrayList<>();
        final int sessions;
        final CountDownLatch storedBeforeStop = new CountDownLatch(3);
        volatile String published = "published-001";
        /** While set, the layer reads of packages 4 and 5 meet the deploy drain, after packages 1 to 3 are stored. */
        volatile boolean drain;
        /** Whether that wait comes from a release; false is a wait for a busy manager. */
        volatile boolean release;
        final List<String> marks = new CopyOnWriteArrayList<>();
        final List<String> publishedReasons = new CopyOnWriteArrayList<>();

        Fixture(int sessions) { this.sessions = sessions; }

        JobOutcome run(String jobId, long epoch) {
            var leases = mock(JobLeaseRepository.class);
            var attempts = mock(JobStepAttemptRepository.class);
            var runs = mock(DiscoveryRunRepository.class);
            var repository = repository(jobId);
            var transport = mock(DeviceTransport.class);
            var gates = (GateRegistryPort) key -> GateRegistryFixtureLoader.loadFromStream(
                    PolicyCollectionRestartResumeTest.class.getResourceAsStream("/capabilities/gate_registry_fixture.yaml"))
                .stream().filter(r -> r.key().equals(key) && !r.gateId().equals("cp_policy_access_rulebase_hits")).toList();
            when(runs.findRun("run-1")).thenReturn(Optional.of(new DiscoveryRun("run-1", "check_point", "192.0.2.10", "synthetic-ref",
                "synthetic-actor", DiscoveryRunState.FINISHED, Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty())));
            when(leases.transitionState(anyString(), anyLong(), any(), any(), anyString(), anyString())).thenReturn(true);
            when(leases.heartbeat(anyString(), anyLong(), any())).thenReturn(true);
            when(attempts.insertPreContact(anyString(), anyLong(), anyInt(), anyString(), anyString(), anyInt())).thenAnswer(call -> {
                store.steps.add(call.getArgument(1) + " " + call.getArgument(3));
                return "attempt-1";
            });
            when(attempts.writeOutcome(anyString(), anyLong(), anyString(), any(), anyBoolean(), any(), any(), any())).thenReturn(true);
            when(attempts.findByJobAndStep(anyString(), eq(PolicyCollectionJobExecutor.RELEASE_REQUEUE_STEP))).thenAnswer(call ->
                marks.stream().filter(call.getArgument(0)::equals).map(job -> mock(StepAttempt.class)).toList());
            when(attempts.insertPreContact(anyString(), anyLong(), eq(PolicyCollectionJobExecutor.RELEASE_REQUEUE_STEP), anyString(),
                    anyString(), anyInt())).thenAnswer(call -> {
                marks.add(call.getArgument(0));
                return "attempt-mark";
            });
            doAnswer(call -> {
                TransportSession session = () -> "synthetic-session";
                return new ConnectResult.Authenticated(session);
            }).when(transport).connect(any(), any(), any());
            doAnswer(call -> answer(((ExecSpec) call.getArgument(1)).command())).when(transport).execInteractive(any(), any(), any());
            var collector = new CheckPointPolicyCollector(transport, gates, repository, Duration.ofHours(2), sessions);
            return new PolicyCollectionJobExecutor(leases, attempts, runs, repository, collector, gates)
                .withReleaseStop(() -> release).execute(jobId, epoch, "run-1");
        }

        private PolicyCollectionRepository repository(String jobId) {
            var repository = mock(PolicyCollectionRepository.class);
            when(repository.request(jobId)).thenReturn(Optional.of(new PolicyCollectionRepository.Request("mds-1", "", false,
                PolicyCollectionRepository.Mode.FULL, jobId, 0)));
            when(repository.eligible("mds-1", "run-1")).thenReturn(true);
            when(repository.beginDomain(any(PolicyCollectionRepository.Request.class), anyString())).thenReturn(true);
            when(repository.targets(anyString(), anyString(), anyString())).thenReturn(List.of());
            when(repository.domainForRequest(any(), anyString())).thenAnswer(call -> Optional.ofNullable(
                store.domains.get(((PolicyCollectionRepository.Request) call.getArgument(0)).jobId() + " " + call.getArgument(1))));
            when(repository.saveDomain(any(), anyString(), anyString(), anyBoolean(), nullable(String.class), anyString(), anyInt(),
                    nullable(String.class), anyString())).thenAnswer(call -> {
                store.domains.put(((PolicyCollectionRepository.Request) call.getArgument(0)).jobId() + " " + call.getArgument(1),
                    new PolicyCollectionRepository.DomainRun(call.getArgument(3), call.getArgument(4), call.getArgument(5)));
                return true;
            });
            when(repository.saveUnit(any(), anyString(), anyString(), anyString())).thenAnswer(call -> {
                store.units.put(((PolicyCollectionRepository.Request) call.getArgument(0)).jobId() + " " + call.getArgument(1),
                    new String[] {call.getArgument(2), call.getArgument(3)});
                storedBeforeStop.countDown();
                return true;
            });
            when(repository.resumedUnit(any(), anyString(), anyString())).thenAnswer(call -> Optional.ofNullable(
                    store.units.get(((PolicyCollectionRepository.Request) call.getArgument(0)).jobId() + " " + call.getArgument(1)))
                .filter(unit -> unit[0].equals(call.getArgument(2))).map(unit -> unit[1]));
            when(repository.ruleFacts(anyString())).thenAnswer(call -> Optional.ofNullable(store.snapshots.get((String) call.getArgument(0)))
                .map(s -> new PolicySnapshotRepository.RuleFacts(s.ruleCount(), s.ruleComplete())));
            when(repository.checkpoint(anyString(), anyLong(), any(), anyString())).thenAnswer(call -> {
                store.save(call.getArgument(2));
                return true;
            });
            when(repository.publish(anyString(), anyLong(), anyList(), anyString())).thenReturn(true);
            when(repository.publish(anyString(), anyLong(), anyList(), anyString(), anyString())).thenAnswer(call -> {
                publishedReasons.add(call.getArgument(4));
                return true;
            });
            when(repository.publishWithWarnings(anyString(), anyLong(), anyList(), anyString(), anyString())).thenReturn(true);
            return repository;
        }

        private ExecResult answer(String command) throws InterruptedException {
            if (command.contains("show-access-layers")) return ok("{\"from\":0,\"to\":0,\"total\":0,\"access-layers\":[]}");
            if (command.contains("show-domains")) return ok("{\"total\":1,\"objects\":[{\"uid\":\"domain-01\",\"name\":\"DOM-TANGO-01\"}]}");
            if (command.contains("show-last-published-session")) return ok("{\"uid\":\"" + published
                + "\",\"publish-time\":{\"posix\":1791158400000,\"iso-8601\":\"2026-10-05T00:00Z\"}}");
            if (command.contains("show-packages")) return ok("{\"from\":1,\"to\":" + PACKAGES + ",\"total\":" + PACKAGES + ",\"packages\":["
                + IntStream.rangeClosed(1, PACKAGES).mapToObj(i -> "{\"uid\":\"pkg-" + i + "\",\"name\":\"Package-" + i
                    + "\",\"access-layers\":[{\"uid\":\"layer-" + i + "\",\"name\":\"Layer " + i + "\"}],\"installation-targets\":[]}")
                    .collect(java.util.stream.Collectors.joining(",")) + "]}");
            if (command.contains("show-nat-rulebase")) return ok("{\"uid\":\"nat\",\"name\":\"Layer\",\"from\":1,\"to\":0,\"total\":0,"
                + "\"rulebase\":[],\"objects-dictionary\":[]}");
            var layer = java.util.regex.Pattern.compile("uid 'layer-([0-9])'").matcher(command);
            assertTrue(layer.find(), command);
            int number = Integer.parseInt(layer.group(1));
            if (drain && number > 3) {
                assertTrue(storedBeforeStop.await(10, TimeUnit.SECONDS), "packages 1 to 3 were not stored before the drain");
                throw new EndpointRuntime.AdmissionWait();
            }
            reads.add("layer-" + number);
            return ok("{\"uid\":\"layer-" + number + "\",\"name\":\"Layer\",\"from\":1,\"to\":1,\"total\":1,"
                + "\"rulebase\":[{\"uid\":\"rule-" + number + "\",\"type\":\"access-rule\"}],\"objects-dictionary\":[]}");
        }

        /** The first attempt: stopped by the drain with packages 1 to 3 stored. */
        void stopAfterThree(String jobId) {
            drain = true;
            assertThrows(EndpointRuntime.AdmissionWait.class, () -> run(jobId, 1));
            drain = false;
            assertEquals(Set.of("layer-1", "layer-2", "layer-3"), new HashSet<>(reads));
            assertEquals(3, store.units.keySet().stream().filter(key -> key.startsWith(jobId + " ")).count());
            reads.clear();
            store.steps.clear();
        }

        String runRecord(String prefix) {
            return store.steps.stream().map(step -> step.substring(step.indexOf(' ') + 1)).filter(step -> step.startsWith(prefix))
                .findFirst().orElseThrow();
        }

        void assertAllCurrent() {
            assertEquals(PACKAGES, store.snapshots.size());
            assertTrue(store.snapshots.values().stream().allMatch(s -> s.ruleComplete() && s.ruleCount() == 1), store.snapshots::toString);
        }
    }

    private static ExecResult ok(String json) { return new ExecResult.Completed(json, 0); }

    private static List<String> sorted(List<String> values) { return values.stream().sorted().toList(); }

    @Test void aRestartedJobReadsOnlyThePackagesItHadNotStored() {
        for (int sessions : List.of(1, 4)) {
            var fixture = new Fixture(sessions);
            fixture.stopAfterThree("job-a");
            assertInstanceOf(JobOutcome.Completed.class, fixture.run("job-a", 2), "sessions=" + sessions);
            assertEquals(List.of("layer-4", "layer-5"), sorted(fixture.reads), "sessions=" + sessions);
            fixture.assertAllCurrent();
            assertTrue(fixture.runRecord("POLICY_DOMAIN_").endsWith("_RESUMED_3_2"), fixture.runRecord("POLICY_DOMAIN_"));
            assertTrue(fixture.runRecord("POLICY_RUN_").startsWith("POLICY_RUN_FULL_MANUAL_0_1_3_2_"), fixture.runRecord("POLICY_RUN_"));
        }
    }

    @Test void aChangePublishedBeforeTheRestartReadsEveryPackageAgain() {
        for (int sessions : List.of(1, 4)) {
            var fixture = new Fixture(sessions);
            fixture.stopAfterThree("job-a");
            fixture.published = "published-002";
            assertInstanceOf(JobOutcome.Completed.class, fixture.run("job-a", 2));
            assertEquals(List.of("layer-1", "layer-2", "layer-3", "layer-4", "layer-5"), sorted(fixture.reads), "sessions=" + sessions);
            assertTrue(fixture.runRecord("POLICY_DOMAIN_").endsWith("_RESUMED_SIGNAL_CHANGED_RECOLLECT_0_5"));
            fixture.assertAllCurrent();
        }
    }

    @Test void anotherJobsStoredPackagesAreNeverTakenOverAndANewJobReadsEverything() {
        var fixture = new Fixture(1);
        assertInstanceOf(JobOutcome.Completed.class, fixture.run("job-a", 1));
        assertEquals(PACKAGES, fixture.reads.size());
        fixture.reads.clear();
        // A new job, same published session: reads everything.
        assertInstanceOf(JobOutcome.Completed.class, fixture.run("job-b", 1));
        assertEquals(PACKAGES, fixture.reads.size());
        fixture.reads.clear();
        // A third job that stored nothing before its restart takes nothing from the two earlier jobs.
        assertInstanceOf(JobOutcome.Completed.class, fixture.run("job-c", 2));
        assertEquals(PACKAGES, fixture.reads.size());
    }

    @Test void aReleasePutsAReadBackOnceAndASecondReleaseEndsIt() {
        for (int sessions : List.of(1, 4)) {
            var fixture = new Fixture(sessions);
            fixture.release = true;
            fixture.stopAfterThree("job-a");
            assertEquals(List.of("job-a"), fixture.marks, "sessions=" + sessions);
            assertTrue(fixture.publishedReasons.isEmpty(), "the first stop leaves the job to be put back");
            fixture.drain = true;
            var failed = assertInstanceOf(JobOutcome.Failed.class, fixture.run("job-a", 2), "sessions=" + sessions);
            assertTrue(failed.terminalReason().startsWith("PARTIAL_SNAPSHOT "), failed.terminalReason());
            assertTrue(failed.terminalReason().contains("stopped-by-a-second-release"), failed.terminalReason());
            assertTrue(failed.terminalReason().endsWith(": INTERRUPTED"), failed.terminalReason());
            assertEquals(List.of(failed.terminalReason()), fixture.publishedReasons);
            assertEquals(List.of("job-a"), fixture.marks);
        }
    }

    @Test void aWaitForABusyManagerIsNotCountedAsARelease() {
        var fixture = new Fixture(1);
        fixture.stopAfterThree("job-a");
        fixture.drain = true;
        assertThrows(EndpointRuntime.AdmissionWait.class, () -> fixture.run("job-a", 2));
        assertTrue(fixture.marks.isEmpty());
        fixture.drain = false;
        assertInstanceOf(JobOutcome.Completed.class, fixture.run("job-a", 3));
    }

    @Test void aHeldSharpDropIsReadAgain() {
        var fixture = new Fixture(1);
        String second = PolicySnapshot.ref("mds-1", "domain-01", "pkg-2");
        var rules = IntStream.range(0, 100).mapToObj(i -> new PolicySnapshot.Rule("r" + i, "u" + i, i + 1, "RULE-TEST-" + i, true,
            null, null, null, null, "Accept", "Log", "", Map.of())).toList();
        fixture.store.snapshots.put(second, new PolicySnapshot(new PolicySnapshot.Metadata(second, "mds-1", "MGR-TANGO-01", "CP",
            PolicySnapshot.ref("mds-1", "domain-01"), "DOM-TANGO-01", "Package-2", "2026-10-01T00:00:00Z", "", List.of()),
            List.of(new PolicySnapshot.Section("s1", "Section A", "CP access layer", null, rules)), Map.of()));
        fixture.stopAfterThree("job-a");
        var outcome = fixture.run("job-a", 2);
        assertInstanceOf(JobOutcome.Failed.class, outcome);
        assertEquals("POLICY_RULE_DROP_UNCONFIRMED packages=1 rules=100->1", ((JobOutcome.Failed) outcome).terminalReason());
        assertEquals(List.of("layer-2", "layer-4", "layer-5"), sorted(fixture.reads));
        assertEquals(100, fixture.store.snapshots.get(second).ruleCount(), "the held snapshot was not made current");
    }

    @Test void aCompletedDomainDoesNotHandBackAHeldSnapshotToTheResumedJob() throws Exception {
        var repository = mock(PolicyCollectionRepository.class);
        var request = new PolicyCollectionRepository.Request("mds-1", "", false, PolicyCollectionRepository.Mode.FULL, "job-a", 2);
        var signal = JSON.readTree("{\"uid\":\"published-001\",\"publish-time\":{\"posix\":1791158400000,\"iso-8601\":\"2026-10-05T00:00Z\"}}");
        var held = one("policy-held");
        var kept = one("policy-kept");
        when(repository.domainForRequest(request, "domain-1")).thenReturn(Optional.of(new PolicyCollectionRepository.DomainRun(true,
            JSON.writeValueAsString(CpDomainReuse.signal(signal)), JSON.writeValueAsString(List.of(held, kept)))));
        when(repository.saveDomain(any(), anyString(), anyString(), anyBoolean(), any(), anyString(), anyInt(), any(), anyString())).thenReturn(true);
        when(repository.ruleFacts("policy-held")).thenReturn(Optional.of(new PolicySnapshotRepository.RuleFacts(100, true)));
        when(repository.ruleFacts("policy-kept")).thenReturn(Optional.of(new PolicySnapshotRepository.RuleFacts(1, true)));
        when(repository.resumedUnit(eq(request), eq("policy-held"), anyString())).thenReturn(Optional.of(JSON.writeValueAsString(held)));
        var reuse = new CpDomainReuse(repository, request);
        reuse.begin("domain-1");
        assertNull(reuse.decide("domain-1", signal), "the domain is listed again");
        assertNull(reuse.resumedPackage("domain-1", "policy-held"));
        assertEquals(kept, reuse.resumedPackage("domain-1", "policy-kept"));
    }

    private static PolicySnapshot one(String id) {
        return new PolicySnapshot(new PolicySnapshot.Metadata(id, "mds-1", "MGR-TANGO-01", "CP", "domain-1", "DOM-TANGO-01",
            "OBJ-POLICY-01", "2026-10-05T00:00:00Z", "", List.of()), List.of(new PolicySnapshot.Section("s1", "Section A",
            "CP access layer", null, List.of(new PolicySnapshot.Rule("r1", "u1", 1, "RULE-TEST-1", true, null, null, null, null,
                "Accept", "Log", "", Map.of())))), Map.of());
    }
}
