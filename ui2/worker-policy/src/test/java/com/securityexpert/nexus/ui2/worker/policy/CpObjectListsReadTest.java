package com.securityexpert.nexus.ui2.worker.policy;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.capability.*;
import com.securityexpert.nexus.ui2.jobs.executor.JobOutcome;
import com.securityexpert.nexus.ui2.jobs.lease.JobLeaseRepository;
import com.securityexpert.nexus.ui2.jobs.policy.CpPolicyGates;
import com.securityexpert.nexus.ui2.jobs.stepattempt.JobStepAttemptRepository;
import com.securityexpert.nexus.ui2.jobs.transport.*;
import com.securityexpert.nexus.ui2.persistence.discovery.*;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyCollectionRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyCollectionRepository.Mode;
import com.securityexpert.nexus.ui2.policy.*;
import com.securityexpert.nexus.ui2.worker.discovery.cp.MgmtCliCommands;
import java.time.Duration;
import java.util.*;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/** The short read of one domain's object lists (Mode.OBJECTS, PO 2026-12-28). Synthetic names and addresses only. */
class CpObjectListsReadTest {
    private static final String SOURCE = "mds-1";
    private static final String CONTAINER = PolicySnapshot.ref(SOURCE, "domain-2");
    private static final String DOMAIN = "DOM-TANGO-02";
    private final GateRegistryPort gates = key -> GateRegistryFixtureLoader.loadFromStream(
        getClass().getResourceAsStream("/capabilities/gate_registry_fixture.yaml")).stream().filter(r -> r.key().equals(key)).toList();
    private final ObjectMapper json = new ObjectMapper();
    private final DeviceTransport transport = mock(DeviceTransport.class);
    private final PolicyCollectionRepository repository = mock(PolicyCollectionRepository.class);
    private final DiscoveryRun run = new DiscoveryRun("run-1", "check_point", "192.0.2.10", "synthetic-ref", "synthetic-actor",
        DiscoveryRunState.FINISHED, Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty());
    private final List<String> sent = Collections.synchronizedList(new ArrayList<>());
    private final List<CpObjectInventory> stored = new ArrayList<>();
    private final AtomicInteger sessions = new AtomicInteger();

    private static PolicyCollectionRepository.Request request(String domain) {
        return new PolicyCollectionRepository.Request(SOURCE, domain, false, Mode.OBJECTS, "job-1", 1);
    }

    private static ExecResult ok(String body) { return new ExecResult.Completed(body, 0); }

    private static ExecResult answer(String command) {
        if (command.equals(MgmtCliCommands.domainList())) return ok("{\"total\":2,\"objects\":["
            + "{\"uid\":\"domain-1\",\"name\":\"DOM-TANGO-01\"},{\"uid\":\"domain-2\",\"name\":\"" + DOMAIN + "\"}]}");
        return ok("{\"from\":0,\"to\":0,\"total\":0,\"objects\":[]}");
    }

    private CheckPointPolicyCollector collector(int maximum, java.util.function.Function<String, ExecResult> answers) throws Exception {
        when(transport.connect(any(), any(), any())).thenAnswer(call -> {
            String id = "synthetic-session-" + sessions.incrementAndGet();
            TransportSession session = () -> id;
            return new ConnectResult.Authenticated(session);
        });
        when(transport.execInteractive(any(), any(), any())).thenAnswer(call -> {
            String command = ((ExecSpec) call.getArgument(1)).command();
            sent.add(command);
            return answers.apply(command);
        });
        // Every stored list is young: any other read mode would not ask for it again.
        when(repository.inventoryFresh(anyString(), anyString(), anyString(), any())).thenReturn(true);
        doAnswer(call -> { stored.add(json.readValue(call.getArgument(4, String.class), CpObjectInventory.class)); return null; })
            .when(repository).saveInventory(anyString(), anyString(), anyString(), anyString(), anyString(), anyString());
        return new CheckPointPolicyCollector(transport, gates, repository, Duration.ofHours(2), maximum, System::nanoTime);
    }

    private static Set<String> listCommands(String domain) {
        Set<String> expected = new LinkedHashSet<>();
        expected.add(MgmtCliCommands.domainList());
        for (String type : CpPolicyGates.OBJECT_TYPES) expected.add(MgmtCliCommands.showPolicyObjects(domain, type, 0));
        return expected;
    }

    @ParameterizedTest @ValueSource(ints = {1, 4})
    void youngListsAreReadAgainOnOneSessionAndNothingElseIsSentOrWritten(int maximum) throws Exception {
        var snapshots = collector(maximum, CpObjectListsReadTest::answer).collect(run, request(CONTAINER), () -> true);

        assertTrue(snapshots.isEmpty());
        assertEquals(listCommands(DOMAIN), new LinkedHashSet<>(sent), "only the domain list and that domain's object lists");
        assertEquals(1 + CpPolicyGates.OBJECT_TYPES.size(), sent.size());
        assertEquals(1, sessions.get());
        assertEquals(CpPolicyGates.OBJECT_TYPES, stored.stream().map(CpObjectInventory::type).toList());
        assertTrue(stored.stream().allMatch(i -> i.status().equals("RESOLVED") && i.containerId().equals(CONTAINER)));
        // No snapshot, domain run, "last read" stamp, change signal or placement: the list writes are the only writes.
        verify(repository, times(CpPolicyGates.OBJECT_TYPES.size()))
            .saveInventory(eq(SOURCE), eq(CONTAINER), anyString(), anyString(), anyString(), anyString());
        verifyNoMoreInteractions(repository);
    }

    @Test void anIncompleteTypeNeverReplacesAListReadWholeAndIsStoredWhereNoneWas() throws Exception {
        var collector = collector(4, command -> command.equals(MgmtCliCommands.showPolicyObjects(DOMAIN, "hosts", 0))
            || command.equals(MgmtCliCommands.showPolicyObjects(DOMAIN, "networks", 0))
            ? ok("{\"code\":\"synthetic-error\",\"message\":\"unsupported\"}") : answer(command));
        when(repository.inventoryResolved(SOURCE, CONTAINER, "hosts")).thenReturn(true);

        var read = collector.readObjectLists(run, request(CONTAINER), () -> true);

        assertEquals(CpPolicyGates.OBJECT_TYPES.size() - 2, read.read());
        assertEquals(List.of("hosts", "networks"), read.unread().stream().map(PolicySnapshot.CollectionFailure::layerRef).toList());
        assertTrue(read.unread().stream().allMatch(f -> f.reason().equals("TYPE_INCOMPLETE")));
        assertTrue(stored.stream().noneMatch(i -> i.type().equals("hosts")), "the whole list stays");
        assertEquals("TYPE_INCOMPLETE", stored.stream().filter(i -> i.type().equals("networks")).findFirst().orElseThrow().status());
    }

    @Test void theGlobalDomainHasNoGatewayListAndSkippedCollectionReadsNothing() throws Exception {
        String global = PolicySnapshot.ref(SOURCE, "domain-9");
        var collector = collector(1, command -> command.equals(MgmtCliCommands.domainList())
            ? ok("{\"total\":1,\"objects\":[{\"uid\":\"domain-9\",\"name\":\"Global\"}]}") : answer(command));

        var read = collector.readObjectLists(run, request(global), () -> true);

        assertEquals(CpPolicyGates.OBJECT_TYPES.size() - 1, read.read());
        assertTrue(read.unread().isEmpty());
        assertTrue(sent.stream().noneMatch(c -> c.contains("show-gateways-and-servers")));
        sent.clear(); stored.clear();
        try {
            System.setProperty("ui2.policy.cp.collect-objects", "false");
            var skipped = collector.readObjectLists(run, request(global), () -> true);
            assertEquals(0, skipped.read());
            assertEquals(CpPolicyGates.OBJECT_TYPES.size() - 1, skipped.unread().size());
            assertEquals(List.of(MgmtCliCommands.domainList()), sent);
            assertTrue(stored.isEmpty(), "a skipped read replaces nothing");
        } finally { System.clearProperty("ui2.policy.cp.collect-objects"); }
    }

    @Test void aDomainTheManagerDoesNotListFailsBeforeAnyObjectRead() throws Exception {
        var collector = collector(1, CpObjectListsReadTest::answer);
        assertThrows(PolicyCollectionTrace.Failure.class,
            () -> collector.readObjectLists(run, request(PolicySnapshot.ref(SOURCE, "domain-unknown")), () -> true));
        assertEquals(List.of(MgmtCliCommands.domainList()), sent);
        assertThrows(PolicyCollectionTrace.Failure.class, () -> collector.readObjectLists(run, request(""), () -> true));
    }

    @Test void aDomainReadStillReusesYoungLists() throws Exception {
        var collector = collector(1, CpObjectListsReadTest::answer);
        collector.collectObjects(null, SOURCE, CONTAINER, DOMAIN, Long.MAX_VALUE, () -> true);
        assertTrue(sent.isEmpty());
        verify(repository, never()).saveInventory(anyString(), anyString(), anyString(), anyString(), anyString(), anyString());
    }

    private record Ended(JobOutcome outcome, PolicyCollectionRepository repository) {}

    private Ended execute(CheckPointPolicyCollector.ObjectListRead result) throws Exception {
        var leases = mock(JobLeaseRepository.class);
        var attempts = mock(JobStepAttemptRepository.class);
        var runs = mock(DiscoveryRunRepository.class);
        var records = mock(PolicyCollectionRepository.class);
        var cp = mock(CheckPointPolicyCollector.class);
        when(runs.findRun("run-1")).thenReturn(Optional.of(run));
        when(records.request("job-1")).thenReturn(Optional.of(request(CONTAINER)));
        when(records.eligible(SOURCE, "run-1")).thenReturn(true);
        when(leases.transitionState(anyString(), anyLong(), any(), any(), anyString(), anyString())).thenReturn(true);
        when(attempts.insertPreContact(anyString(), anyLong(), anyInt(), anyString(), anyString(), anyInt())).thenReturn("synthetic-attempt");
        when(attempts.writeOutcome(anyString(), anyLong(), anyString(), isNull(), anyBoolean(), nullable(Long.class), isNull(), isNull())).thenReturn(true);
        when(records.finishWithResult(anyString(), anyLong(), anyString(), anyString(), anyBoolean())).thenReturn(true);
        when(cp.readObjectLists(any(), any(), any())).thenReturn(result);
        var coordinator = mock(PolicyCompletenessCoordinator.class);
        var outcome = new PolicyCollectionJobExecutor(leases, attempts, runs, records, cp, ignored -> List.of())
            .withCompleteness(coordinator).execute("job-1", 1, "run-1");
        verify(cp, never()).collect(any(), any(), any(), any(), any(), any());
        verify(coordinator, never()).afterCollection(any(), any(), any(), any(), any(), anyBoolean());
        verify(records, never()).publish(anyString(), anyLong(), anyList(), anyString());
        verify(records, never()).checkpoint(anyString(), anyLong(), any(), anyString());
        return new Ended(outcome, records);
    }

    private static List<PolicySnapshot.CollectionFailure> unread(String... types) {
        return Arrays.stream(types).map(type -> new PolicySnapshot.CollectionFailure(type, "TYPE_INCOMPLETE")).toList();
    }

    @Test void theJobSaysHowManyTypesWereReadAndFailsOnlyWhenNoneWas() throws Exception {
        var whole = execute(new CheckPointPolicyCollector.ObjectListRead(22, List.of()));
        assertInstanceOf(JobOutcome.Completed.class, whole.outcome());
        verify(whole.repository()).finishWithResult(eq("job-1"), eq(1L), anyString(),
            eq("OBJECT_LISTS_READ typesRead=22 typesUnread=0"), eq(false));

        var partial = execute(new CheckPointPolicyCollector.ObjectListRead(20, unread("hosts", "networks")));
        assertInstanceOf(JobOutcome.Completed.class, partial.outcome());
        verify(partial.repository()).finishWithResult(eq("job-1"), eq(1L), anyString(),
            eq("OBJECT_LISTS_PARTIAL typesRead=20 typesUnread=2"), eq(false));

        var none = execute(new CheckPointPolicyCollector.ObjectListRead(0, unread("hosts")));
        assertInstanceOf(JobOutcome.Failed.class, none.outcome());
        verify(none.repository()).finishWithResult(eq("job-1"), eq(1L), anyString(),
            eq("OBJECT_LISTS_NOT_READ typesRead=0 typesUnread=1"), eq(true));
    }
}
