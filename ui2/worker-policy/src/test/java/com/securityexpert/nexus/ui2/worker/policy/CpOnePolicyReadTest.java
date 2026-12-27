package com.securityexpert.nexus.ui2.worker.policy;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import java.time.Duration;
import java.util.*;
import java.util.concurrent.atomic.AtomicBoolean;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import com.securityexpert.nexus.ui2.capability.GateRegistryFixtureLoader;
import com.securityexpert.nexus.ui2.capability.GateRegistryPort;
import com.securityexpert.nexus.ui2.jobs.transport.*;
import com.securityexpert.nexus.ui2.persistence.discovery.DiscoveryRun;
import com.securityexpert.nexus.ui2.persistence.discovery.DiscoveryRunState;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyCollectionRepository;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.worker.discovery.cp.MgmtCliCommands;

/**
 * One chosen Check Point policy is read alone: its own package, layers and NAT with the commands of the domain read, and
 * nothing of the domain or of the other policies is written. Synthetic data only.
 */
class CpOnePolicyReadTest {
    private static final String SOURCE = "mds-1", DOMAIN = "DOM-TANGO-01";
    private static final String CONTAINER = PolicySnapshot.ref(SOURCE, "domain-01");
    private static final String CHOSEN = PolicySnapshot.ref(SOURCE, "domain-01", "pkg-01");
    private static final String SIGNAL = "{\"uid\":\"published-002\",\"publish-time\":{\"posix\":1791244800000,\"iso-8601\":\"2026-10-06T00:00Z\"}}";

    private final DeviceTransport transport = mock(DeviceTransport.class);
    private final TransportSession session = () -> "synthetic-session";
    private final PolicyCollectionRepository repository = mock(PolicyCollectionRepository.class);
    private final GateRegistryPort gates = key -> GateRegistryFixtureLoader.loadFromStream(
        getClass().getResourceAsStream("/capabilities/gate_registry_fixture.yaml")).stream()
        .filter(r -> r.key().equals(key) && !r.gateId().equals("cp_policy_access_rulebase_hits")).toList();
    private final DiscoveryRun run = new DiscoveryRun("run-1", "check_point", "192.0.2.10", "synthetic-ref", "synthetic-actor",
        DiscoveryRunState.FINISHED, Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty());

    /** Objects collection stays enabled: a one-policy read must skip the domain inventory by itself. */
    @BeforeEach void defaults() { System.clearProperty("ui2.policy.cp.collect-objects"); }
    @AfterEach void restore() { System.clearProperty("ui2.policy.cp.collect-objects"); }

    private static PolicyCollectionRepository.Request one(String policyId) {
        return new PolicyCollectionRepository.Request(SOURCE, CONTAINER, false, PolicyCollectionRepository.Mode.CHANGED_ONLY,
            "job-1", 1, false, policyId);
    }

    private final List<String> commands = Collections.synchronizedList(new ArrayList<>());

    private void answering(java.util.function.Consumer<String> before) {
        when(transport.connect(any(), any(), any())).thenReturn(new ConnectResult.Authenticated(session));
        when(transport.execInteractive(eq(session), any(), any())).thenAnswer(call -> {
            String command = ((ExecSpec) call.getArgument(1)).command();
            commands.add(command);
            before.accept(command);
            return answer(command);
        });
        when(repository.beginDomain(any(PolicyCollectionRepository.Request.class), anyString())).thenReturn(true);
        when(repository.lastDomainSignal(anyString(), anyString())).thenReturn(Optional.empty());
        when(repository.saveDomain(any(), anyString(), anyString(), anyBoolean(), nullable(String.class), anyString(), anyInt(),
            nullable(String.class), anyString())).thenReturn(true);
        when(repository.saveUnit(any(), anyString(), anyString(), anyString())).thenReturn(true);
    }

    private CheckPointPolicyCollector collector(int sessions) {
        return new CheckPointPolicyCollector(transport, gates, repository, Duration.ofHours(2), sessions);
    }

    /** Two packages of one domain; both use the layer "shared". */
    private static ExecResult answer(String command) {
        if (command.equals(MgmtCliCommands.domainList())) return ok("{\"total\":1,\"objects\":[{\"uid\":\"domain-01\",\"name\":\"DOM-TANGO-01\"}]}");
        if (command.equals(MgmtCliCommands.showLastPublishedSession(DOMAIN))) return ok(SIGNAL);
        if (command.contains("show-access-layers")) return ok("{\"from\":0,\"to\":0,\"total\":0,\"access-layers\":[]}");
        if (command.contains("show-packages")) return ok("""
            {"from":1,"to":2,"total":2,"packages":[
              {"uid":"pkg-01","name":"Package-01","access-layers":[{"uid":"shared","name":"Shared"}],"installation-targets":"all"},
              {"uid":"pkg-02","name":"Package-02","access-layers":[{"uid":"shared","name":"Shared"},{"uid":"other","name":"Other"}],
               "installation-targets":"all"}]}
            """);
        if (command.contains("show-access-rulebase")) {
            String layer = command.contains("uid 'shared'") ? "shared" : "other";
            return ok(page(layer, "{\"uid\":\"rule-" + layer + "\",\"type\":\"access-rule\"}"));
        }
        if (command.contains("show-nat-rulebase")) return ok("{\"from\":0,\"to\":0,\"total\":0,\"rulebase\":[],\"objects-dictionary\":[]}");
        return ok("{\"total\":0,\"objects\":[]}");
    }

    private static String page(String uid, String rule) {
        return "{\"uid\":\"" + uid + "\",\"from\":1,\"to\":1,\"total\":1,\"rulebase\":[" + rule + "],\"objects-dictionary\":[]}";
    }

    private static ExecResult ok(String body) { return new ExecResult.Completed(body, 0); }

    @Test void theChosenPolicyIsReadAloneInSerialAndParallelAndNothingOfTheDomainIsWritten() {
        for (int sessions : List.of(1, 4)) {
            reset(transport, repository);
            commands.clear();
            answering(command -> {});
            List<PolicySnapshot> published = Collections.synchronizedList(new ArrayList<>());
            var snapshots = collector(sessions).collect(run, one(CHOSEN), () -> true, published::add);

            assertEquals(List.of(CHOSEN), snapshots.stream().map(s -> s.metadata().id()).toList());
            assertTrue(snapshots.get(0).failures().isEmpty());
            assertTrue(published.stream().allMatch(s -> s.metadata().id().equals(CHOSEN)), "no other policy is stored");
            assertEquals(1, commands.stream().filter(c -> c.contains("show-access-rulebase")).count(), "the shared layer only");
            assertTrue(commands.stream().noneMatch(c -> c.contains("uid 'other'") || c.contains("Package-02")));
            assertEquals(1, commands.stream().filter(c -> c.contains("show-nat-rulebase") && c.contains("Package-01")).count());
            // Domain list, layer settings, published session, packages, one layer, NAT: no inventory read.
            assertEquals(6, commands.size(), commands.toString());
            verify(repository, never()).saveDomain(any(), anyString(), anyString(), anyBoolean(), nullable(String.class),
                anyString(), anyInt(), nullable(String.class), anyString());
            verify(repository, never()).saveUnit(any(), anyString(), anyString(), anyString());
            verify(repository, never()).saveInventory(anyString(), anyString(), anyString(), anyString(), anyString(), anyString());
            verify(repository, never()).saveTargetBindings(argThat(id -> !CHOSEN.equals(id)), anyList(), anyString());
        }
    }

    @Test void theDomainReadStillReadsEveryPackageAndWritesTheDomainRun() {
        for (int sessions : List.of(1, 4)) {
            reset(transport, repository);
            commands.clear();
            answering(command -> {});
            var domain = new PolicyCollectionRepository.Request(SOURCE, CONTAINER, false,
                PolicyCollectionRepository.Mode.CHANGED_ONLY, "job-1", 1);
            var snapshots = collector(sessions).collect(run, domain, () -> true);

            assertEquals(2, snapshots.size());
            assertTrue(commands.stream().anyMatch(c -> c.contains("uid 'other'")));
            assertTrue(commands.stream().anyMatch(c -> c.contains("show-nat-rulebase") && c.contains("Package-02")));
            assertTrue(commands.size() > 8, "the domain object inventory is still read");
            verify(repository, atLeastOnce()).saveDomain(any(), eq(CONTAINER), anyString(), anyBoolean(), nullable(String.class),
                anyString(), anyInt(), nullable(String.class), anyString());
        }
    }

    @Test void aPolicyTheManagerNoLongerListsIsANamedFailureAndReadsNoRulebase() {
        for (int sessions : List.of(1, 4)) {
            reset(transport, repository);
            commands.clear();
            answering(command -> {});
            String gone = PolicySnapshot.ref(SOURCE, "domain-01", "pkg-99");
            List<PolicySnapshot.CollectionFailure> failures = Collections.synchronizedList(new ArrayList<>());
            var snapshots = collector(sessions).collect(run, one(gone), () -> true, snapshot -> fail("nothing to store"), failures::add);

            assertTrue(snapshots.isEmpty());
            assertEquals(List.of("POLICY_NOT_ON_MANAGER"), failures.stream().map(PolicySnapshot.CollectionFailure::reason).toList());
            assertEquals(gone, failures.get(0).layerRef());
            assertTrue(commands.stream().noneMatch(c -> c.contains("rulebase")));
        }
    }

    @Test void cancelStopsTheOnePolicyReadWithoutDomainWrites() {
        for (int sessions : List.of(1, 4)) {
            reset(transport, repository);
            commands.clear();
            var cancelled = new AtomicBoolean();
            answering(command -> { if (command.contains("show-packages")) cancelled.set(true); });
            try (var scope = new com.securityexpert.nexus.ui2.worker.JobCancellationScope(cancelled::get)) {
                var failure = assertThrows(PolicyCollectionTrace.Failure.class,
                    () -> collector(sessions).collect(run, one(CHOSEN), () -> true));
                assertTrue(failure.getMessage().endsWith(": CANCELLED"), failure.getMessage());
            }
            assertTrue(commands.stream().noneMatch(c -> c.contains("rulebase")));
            verify(transport, atLeastOnce()).disconnect(session);
            verify(repository, never()).saveDomain(any(), anyString(), anyString(), anyBoolean(), nullable(String.class),
                anyString(), anyInt(), nullable(String.class), anyString());
        }
    }

    @Test void onlyADifferentPublishedSessionThanTheDomainRunsIsProofOfAPublication() {
        String earlier = "{\"uid\":\"published-001\",\"posix\":1791158400000,\"iso8601\":\"2026-10-05T00:00Z\","
            + "\"publishTime\":\"2026-10-05T00:00:00Z\"}";
        String same = "{\"uid\":\"published-002\",\"posix\":1791244800000,\"iso8601\":\"2026-10-06T00:00Z\","
            + "\"publishTime\":\"2026-10-06T00:00:00Z\"}";
        for (var last : Arrays.asList(earlier, same, null, "not json")) {
            reset(transport, repository);
            commands.clear();
            answering(command -> {});
            when(repository.lastDomainSignal(SOURCE, CONTAINER)).thenReturn(Optional.ofNullable(last));
            var observations = new PolicyObservations();
            collector(1).collect(run, one(CHOSEN), () -> true, snapshot -> {}, failure -> {}, observations);

            assertEquals(earlier.equals(last), observations.wasPublishedSinceDomainRead(CONTAINER), String.valueOf(last));
            assertTrue(observations.isEmpty(), "no revision row is written for the domain");
        }
    }
}
