package com.securityexpert.nexus.ui2.worker.policy;

import static com.securityexpert.nexus.ui2.policy.PolicySnapshot.ref;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.capability.*;
import com.securityexpert.nexus.ui2.jobs.policy.CpPolicyGates;
import com.securityexpert.nexus.ui2.jobs.transport.*;
import com.securityexpert.nexus.ui2.persistence.discovery.*;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyCollectionRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyDatabaseFailure;
import com.securityexpert.nexus.ui2.policy.*;
import java.io.StringReader;
import java.time.*;
import java.util.*;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Consumer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * A domain's object lists are read and stored before its policies are mapped, the Global domain's before any customer
 * policy, with the same requests as before. Synthetic values only.
 */
class CpInventoryFirstTest {
    private static final String SOURCE = "mds-1";
    private static final String CUSTOMER = ref(SOURCE, "domain-1");
    private static final String GLOBAL = ref(SOURCE, "domain-global");

    private final GateRegistryPort gates = key -> GateRegistryFixtureLoader.loadFromStream(
        getClass().getResourceAsStream("/capabilities/gate_registry_fixture.yaml")).stream().filter(r -> r.key().equals(key)).toList();
    private final ObjectMapper json = new ObjectMapper();
    private final DeviceTransport transport = mock(DeviceTransport.class);
    private final PolicyCollectionRepository repository = mock(PolicyCollectionRepository.class);
    /** Every command, store and publication in the order it happened. */
    private final List<String> events = Collections.synchronizedList(new ArrayList<>());
    private final Map<String, CpObjectInventory> stored = new java.util.concurrent.ConcurrentHashMap<>();
    private final List<PolicySnapshot> published = new ArrayList<>();
    private final AtomicLong clock = new AtomicLong();

    @BeforeEach void defaults() throws Exception {
        System.clearProperty("ui2.policy.cp.collect-objects");
        when(transport.connect(any(), any(), any())).thenAnswer(call -> {
            String id = "synthetic-session-" + UUID.randomUUID();
            TransportSession session = () -> id;
            return new ConnectResult.Authenticated(session);
        });
        when(repository.beginDomain(any(PolicyCollectionRepository.Request.class), anyString())).thenReturn(true);
        when(repository.targets(anyString(), anyString(), anyString())).thenReturn(List.of());
        doAnswer(call -> {
            var inventory = json.readValue(call.getArgument(4, String.class), CpObjectInventory.class);
            stored.put(call.getArgument(1) + "/" + inventory.type(), inventory);
            events.add("STORE " + call.getArgument(1) + " " + inventory.type() + " " + inventory.status());
            return null;
        }).when(repository).saveInventory(anyString(), anyString(), anyString(), anyString(), anyString(), anyString());
        doAnswer(call -> {
            String domain = call.getArgument(1);
            Consumer<PolicyCollectionRepository.InventoryDocument> consume = call.getArgument(2);
            for (var entry : new TreeMap<>(stored).entrySet()) if (entry.getKey().startsWith(domain + "/"))
                consume.accept(new PolicyCollectionRepository.InventoryDocument(entry.getValue().type(),
                    Instant.parse(entry.getValue().collectedAt()), new StringReader(json.writeValueAsString(entry.getValue()))));
            return null;
        }).when(repository).readInventories(eq(SOURCE), anyString(), any());
    }
    @AfterEach void restore() { System.clearProperty("ui2.policy.cp.collect-objects"); }

    /** A stored hosts list of the customer domain, holding {@code host-01} under an old name. */
    private void storedHosts(Duration age) {
        stored.put(CUSTOMER + "/hosts", new CpObjectInventory(SOURCE, CUSTOMER, "hosts", Instant.now().minus(age).toString(),
            "RESOLVED", "", List.of(new CpObjectInventory.Item(ref(SOURCE, CUSTOMER, "object", "host-01"), "host-01",
                "FW-TANGO-OLD", "host", List.of(), List.of("ipv4-address: 192.0.2.99"), null, List.of())), 1, 0.1));
    }
    private static ExecResult ok(String body) { return new ExecResult.Completed(body, 0); }
    private static ExecResult objects(String uid, String name, String address) {
        return ok("{\"from\":1,\"to\":1,\"total\":1,\"objects\":[{\"uid\":\"" + uid + "\",\"name\":\"" + name
            + "\",\"type\":\"host\",\"ipv4-address\":\"" + address + "\"}]}");
    }
    /** The customer domain is listed before Global; its one rule refers to a host of its own and to a Global one. */
    private ExecResult answer(String command) {
        if (command.contains("show-domains")) return ok("""
            {"total":2,"objects":[{"uid":"domain-1","name":"DOM-TANGO-01"},{"uid":"domain-global","name":"Global"}]}""");
        if (command.contains("show-access-layers")) return ok("{\"from\":0,\"to\":0,\"total\":0,\"access-layers\":[]}");
        if (command.contains("show-packages")) return command.contains("'Global'") ? ok("{\"from\":0,\"to\":0,\"total\":0,\"packages\":[]}")
            : ok("""
                {"from":1,"to":1,"total":1,"packages":[{"uid":"pkg-1","name":"OBJ-POLICY-01",
                 "access-layers":[{"uid":"layer-1","name":"OBJ-LAYER-01"}],"installation-targets":[]}]}""");
        if (command.contains("show-access-rulebase")) return ok("""
            {"uid":"layer-1","name":"OBJ-LAYER-01","from":1,"to":1,"total":1,"objects-dictionary":[],
             "rulebase":[{"uid":"rule-1","type":"access-rule","rule-number":1,"source":["host-01"],"destination":["global-01"]}]}""");
        if (command.contains("show-nat-rulebase")) return ok("{\"total\":0,\"rulebase\":[],\"objects-dictionary\":[]}");
        if (command.contains("show-hosts")) return command.contains("'Global'")
            ? objects("global-01", "FW-GLOBAL-01", "192.0.2.20") : objects("host-01", "FW-TANGO-04", "192.0.2.10");
        return ok("{\"from\":0,\"to\":0,\"total\":0,\"objects\":[]}");
    }
    private List<PolicySnapshot> collect(int sessions, java.util.function.Function<String, ExecResult> answers) {
        when(transport.execInteractive(any(), any(), any())).thenAnswer(call -> {
            String command = ((ExecSpec) call.getArgument(1)).command();
            events.add("READ " + command);
            return answers.apply(command);
        });
        var run = new DiscoveryRun("run-1", "check_point", "192.0.2.10", "synthetic-ref", "synthetic-actor",
            DiscoveryRunState.FINISHED, Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty());
        var request = new PolicyCollectionRepository.Request(SOURCE, "", false, PolicyCollectionRepository.Mode.FULL, "", 0);
        return new CheckPointPolicyCollector(transport, gates, repository, Duration.ofHours(2), sessions, clock::get)
            .collect(run, request, () -> true, snapshot -> { events.add("PUBLISH " + snapshot.failures().size()); published.add(snapshot); });
    }
    private int first(String... parts) {
        for (int i = 0; i < events.size(); i++) if (Arrays.stream(parts).allMatch(events.get(i)::contains)) return i;
        return fail("no event with " + String.join(" ", parts));
    }
    private int last(String... parts) {
        for (int i = events.size() - 1; i >= 0; i--) if (Arrays.stream(parts).allMatch(events.get(i)::contains)) return i;
        return fail("no event with " + String.join(" ", parts));
    }
    /** Each object type once per domain (the Global domain has no gateway list), plus the reads of the policies. */
    private void assertSameRequestsAsBefore() {
        List<String> reads = events.stream().filter(e -> e.startsWith("READ ")).toList();
        int types = CpPolicyGates.OBJECT_TYPES.size();
        // Domain list; layer settings and packages of both domains; one access and one NAT rulebase.
        assertEquals(1 + 2 + 2 + 2 + types + (types - 1), reads.size(), reads.toString());
        assertEquals(reads.size(), new HashSet<>(reads).size(), reads.toString());
    }
    private String name(PolicySnapshot snapshot, String uid) {
        return snapshot.objects().get(ref(snapshot.metadata().id(), "object", uid)).name();
    }

    @ParameterizedTest @ValueSource(ints = {1, 4})
    void theObjectsOfTheDomainAndOfGlobalAreReadBeforeTheFirstRulebaseAndResolveIt(int sessions) {
        storedHosts(Duration.ofHours(72));
        var snapshot = collect(sessions, this::answer).get(0);
        int rulebase = first("READ ", "show-access-rulebase");
        assertTrue(last("STORE " + CUSTOMER) < rulebase, events.toString());
        assertTrue(last("STORE " + GLOBAL, "RESOLVED") < rulebase, events.toString());
        assertTrue(first("STORE " + CUSTOMER, "hosts") < first("READ ", "show-nat-rulebase"));
        assertEquals("FW-TANGO-04", name(snapshot, "host-01"));
        assertEquals("FW-GLOBAL-01", name(snapshot, "global-01"));
        assertEquals(2, snapshot.metadata().inventoryProvenance().resolvedObjects());
        assertSameRequestsAsBefore();
    }

    @ParameterizedTest @ValueSource(ints = {1, 4})
    void aFailedTypeLeavesThePoliciesCollectedFromTheStoredListAndIsRecordedAfterThem(int sessions) {
        storedHosts(Duration.ofHours(30));
        var snapshot = collect(sessions, command -> command.contains("show-hosts") && !command.contains("'Global'")
            ? new ExecResult.TimedOut() : answer(command)).get(0);
        assertEquals("FW-TANGO-OLD", name(snapshot, "host-01"));
        assertEquals("FW-GLOBAL-01", name(snapshot, "global-01"));
        assertTrue(snapshot.failures().isEmpty());
        assertTrue(last("PUBLISH 0") < first("STORE " + CUSTOMER + " hosts TYPE_INCOMPLETE"), events.toString());
        assertEquals("TYPE_INCOMPLETE", stored.get(CUSTOMER + "/hosts").status());
        assertSameRequestsAsBefore();
    }

    @ParameterizedTest @ValueSource(ints = {1, 4})
    void anInventoryThatCannotBeStoredLeavesThePoliciesCollected(int sessions) throws Exception {
        doThrow(new PolicyDatabaseFailure("synthetic", "INVENTORY_UPSERT", 100))
            .when(repository).saveInventory(anyString(), anyString(), anyString(), anyString(), anyString(), anyString());
        var gaps = new ArrayList<PolicySnapshot.CollectionFailure>();
        when(transport.execInteractive(any(), any(), any())).thenAnswer(call -> answer(((ExecSpec) call.getArgument(1)).command()));
        var run = new DiscoveryRun("run-1", "check_point", "192.0.2.10", "synthetic-ref", "synthetic-actor",
            DiscoveryRunState.FINISHED, Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty());
        var request = new PolicyCollectionRepository.Request(SOURCE, "", false, PolicyCollectionRepository.Mode.FULL, "", 0);
        var snapshots = new CheckPointPolicyCollector(transport, gates, repository, Duration.ofHours(2), sessions, clock::get)
            .collect(run, request, () -> true, published::add, gaps::add);
        assertEquals(1, snapshots.size());
        assertTrue(snapshots.get(0).failures().isEmpty());
        assertFalse(gaps.isEmpty());
        assertTrue(gaps.stream().allMatch(gap -> gap.reason().equals("POLICY_DB_INVENTORY_WRITE_FAILED")));
    }

    @ParameterizedTest @ValueSource(ints = {1, 4})
    void slowObjectReadsGetHalfOfTheRunThenWaitUntilThePoliciesAreRead(int sessions) {
        var snapshot = collect(sessions, command -> {
            // The first object read takes 61 of the run's 120 minutes.
            if (command.contains("show-times")) clock.compareAndSet(0, Duration.ofMinutes(61).toNanos());
            return answer(command);
        }).get(0);
        int rulebase = first("READ ", "show-access-rulebase");
        assertTrue(rulebase < first("READ ", "show-hosts", "DOM-TANGO-01"), events.toString());
        assertEquals("UNRESOLVED", snapshot.objects().get(ref(snapshot.metadata().id(), "object", "host-01")).status());
        assertSameRequestsAsBefore();
    }

    @Test void aFreshTypeIsStillNotReadAgain() {
        when(repository.inventoryFresh(anyString(), anyString(), anyString(), any())).thenReturn(true);
        storedHosts(Duration.ofHours(1));
        var snapshot = collect(1, this::answer).get(0);
        assertEquals("FW-TANGO-OLD", name(snapshot, "host-01"));
        assertTrue(events.stream().noneMatch(e -> e.startsWith("STORE ")));
    }
}
