package com.securityexpert.nexus.ui2.worker.rulechange.cp;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.capability.CanonicalCommandKey;
import com.securityexpert.nexus.ui2.capability.GateRegistryPort;
import com.securityexpert.nexus.ui2.capability.GateRow;
import com.securityexpert.nexus.ui2.capability.SignOffState;
import com.securityexpert.nexus.ui2.jobs.lease.ClaimedJob;
import com.securityexpert.nexus.ui2.jobs.lease.JobLeaseRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyRuleIndexRepository;
import com.securityexpert.nexus.ui2.persistence.rulechange.RuleChangeSettingsRepository.Acceptance;
import com.securityexpert.nexus.ui2.platform.JobWindowPolicy;
import com.securityexpert.nexus.ui2.platform.policyedit.CellTerm;
import com.securityexpert.nexus.ui2.platform.policyedit.EditOperation;
import com.securityexpert.nexus.ui2.platform.policyedit.EditOrder;
import com.securityexpert.nexus.ui2.platform.policyedit.MergeOrder;
import com.securityexpert.nexus.ui2.platform.policyedit.NameFormats;
import com.securityexpert.nexus.ui2.platform.policyedit.Place;
import com.securityexpert.nexus.ui2.platform.policyedit.RuleWriteJobs;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeLock;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeRequestLine;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeVendor;
import com.securityexpert.nexus.ui2.policy.CpObjectInventory;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.RuleComparison;
import com.securityexpert.nexus.ui2.policy.StoredRuleContent;
import com.securityexpert.nexus.ui2.service.change.RuleChangeJobApi;
import com.securityexpert.nexus.ui2.service.change.RuleChangeJobService;
import com.securityexpert.nexus.ui2.service.change.RuleChangeRunService;
import com.securityexpert.nexus.ui2.service.change.RuleChangeWriteService;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import com.securityexpert.nexus.ui2.testsupport.TestTimeouts;
import com.securityexpert.nexus.ui2.testsupport.rulechange.CheckPointSimulator;
import com.securityexpert.nexus.ui2.testsupport.rulechange.CpBehaviour;
import com.securityexpert.nexus.ui2.testsupport.rulechange.RuleChangeRequestKind;
import com.securityexpert.nexus.ui2.testsupport.rulechange.SimulatedManager;
import com.securityexpert.nexus.ui2.worker.rulechange.DatabaseRunRecords;
import com.securityexpert.nexus.ui2.worker.rulechange.ManagerCertificateTrust;
import com.securityexpert.nexus.ui2.worker.rulechange.RuleChangeRequestGate;
import com.securityexpert.nexus.ui2.worker.rulechange.WriteJobStores;
import com.securityexpert.nexus.ui2.worker.rulechange.run.RuleChangeRun;
import com.securityexpert.nexus.ui2.worker.rulechange.run.RunFrame;

/**
 * A write job from end to end: the service makes it from a stored plan and takes its approval, the change program runs it
 * against the simulated management server, and the service reads it back. The four stores are kept in memory; the database
 * itself is proven by the Postgres tests, which may not depend on a worker module.
 */
class RuleWritingEndToEndTest {

    private static final String POLICY = "policy-1";
    private static final String MANAGER = "manager-1";
    private static final String DOMAIN_ID = "domain-uid-1";
    private static final String DOMAIN = "DOM-TANGO";
    private static final String ACCOUNT = "svc-change";
    private static final String PASSWORD = "p-" + UUID.randomUUID();
    private static final String CREDENTIAL = "credential-1";
    private static final String PERSON = "synthetic-person";
    /** 01:00 in Istanbul: outside business hours. */
    private static final Instant NOW = Instant.parse("2026-12-27T22:00:00Z");

    private final CheckPointSimulator manager = new CheckPointSimulator(new CpBehaviour(CpBehaviour.Comment.ANY_LENGTH,
            40, CpBehaviour.LogoutWithChanges.SESSION_AND_LOCKS_STAY));
    private final WriteJobStores stores = new WriteJobStores(MANAGER, DOMAIN, CREDENTIAL, NOW);
    private String layer;
    private String anchor;
    private String sourceNet;
    private String destinationNet;
    private String https;
    private String alternative;

    @AfterEach
    void stop() {
        manager.close();
    }

    @Test
    void theRehearsalPublishesNothingThenTheRealRunPublishesAndTheSameOrderAgainFindsItWritten() {
        world();
        var write = new RuleChangeWriteService(stores.jobs, stores.settings, () -> Map.of(POLICY, "DELIVERED"),
                Clock.fixed(NOW, ZoneOffset.UTC));
        var jobs = new RuleChangeJobService(stores.jobs, mock(PolicyRuleIndexRepository.class), Map::of,
                id -> Optional.empty(), new TopologyNamePseudonymizer(new byte[32]));
        var service = new RuleChangeRunService(jobs, stores.jobs, stores.runs, stores.settings, null,
                packages -> List.of(), new TopologyNamePseudonymizer(new byte[32]),
                new JobWindowPolicy(Clock.fixed(NOW, ZoneOffset.UTC), 360), new RuleChangeLock(true));
        List<String> before = names();

        // Before a rehearsal there is no real run.
        assertEquals("REHEARSAL_REQUIRED", create(write, false).body().get("code"));

        // The rehearsal: every step, then discard.
        String rehearsal = made(create(write, true));
        var ended = approveAndRun(service, rehearsal);
        assertEquals("DONE", ended.state(), ended.toString());
        assertEquals("REHEARSAL_NOT_PUBLISHED", ended.reason());
        assertEquals(0, count(RuleChangeRequestKind.CP_PUBLISH));
        assertEquals(1, count(RuleChangeRequestKind.CP_DISCARD));
        assertEquals(before, names());
        assertEquals(3, manager.candidate(layer).size());
        assertEquals("", running("rule-wide").comments());
        assertFalse(manager.locked(anchor));
        assertNull(manager.publishedObject("H_192.0.2.10"));
        assertTrue(ended.rules().stream().noneMatch(row -> "PROVEN".equals(row.state())), ended.rules().toString());

        // The real run of the same order.
        String real = made(create(write, false));
        var published = approveAndRun(service, real);
        assertEquals("DONE", published.state(), published.toString());
        assertEquals("PUBLISHED_NOT_INSTALLED", published.reason());
        assertEquals(1, count(RuleChangeRequestKind.CP_PUBLISH));
        String rule = published.rules().stream().filter(row -> "RULE".equals(row.kind())).findFirst().orElseThrow()
                .name();
        assertEquals(List.of("rule-above", rule, "rule-wide", "rule-below"), names());
        assertEquals("TO-NARROW", running("rule-wide").comments());
        assertTrue(manager.publishedObject("H_192.0.2.10") != null);
        assertTrue(published.rules().stream().allMatch(row -> "PROVEN".equals(row.state())),
                published.rules().toString());

        // The same order once more: everything stands there already.
        int changed = changing().size();
        String again = made(create(write, false));
        var found = approveAndRun(service, again);
        assertEquals("DONE", found.state(), found.toString());
        assertEquals("ALREADY_THERE", found.reason());
        assertEquals(changed, changing().size(), "nothing that changes is sent");
        assertEquals(List.of("rule-above", rule, "rule-wide", "rule-below"), names());
    }

    /**
     * docs/design/RULE_MERGE_WRITE_CONTRACT_2026_12_30.md from end to end: the rehearsal leaves nothing, the real run writes
     * the merged rule and disables the old ones, and the take back puts everything back.
     */
    @Test
    void aMergeIsRehearsedPublishedAndTakenBack() {
        world();
        String below = manager.running(layer).get(2).uid();
        String hostA = manager.host("host-tango-a", "192.0.2.11");
        String hostB = manager.host("host-tango-b", "192.0.2.12");
        for (var cells : Map.of(anchor, hostA, below, hostB).entrySet()) {
            manager.references(layer, cells.getKey(), "source", cells.getValue());
            manager.references(layer, cells.getKey(), "destination", destinationNet);
            manager.references(layer, cells.getKey(), "service", https);
        }
        manager.comment(layer, below, "opened for juliet");
        var stored = mergeSnapshot(below, hostA, hostB);
        var write = new RuleChangeWriteService(stores.jobs, stores.settings, () -> Map.of(POLICY, "DELIVERED"),
                Clock.fixed(NOW, ZoneOffset.UTC));
        var jobs = new RuleChangeJobService(stores.jobs, mock(PolicyRuleIndexRepository.class), Map::of,
                id -> Optional.empty(), new TopologyNamePseudonymizer(new byte[32]));
        var service = new RuleChangeRunService(jobs, stores.jobs, stores.runs, stores.settings, null,
                packages -> List.of(), new TopologyNamePseudonymizer(new byte[32]),
                new JobWindowPolicy(Clock.fixed(NOW, ZoneOffset.UTC), 360), new RuleChangeLock(true));
        List<String> before = names();
        assertEquals("REHEARSAL_REQUIRED", merge(write, stored, false).body().get("code"));

        String rehearsal = made(merge(write, stored, true));
        var ended = approveAndRun(service, rehearsal);
        assertEquals("REHEARSAL_NOT_PUBLISHED", ended.reason(), ended.toString());
        assertEquals(0, count(RuleChangeRequestKind.CP_PUBLISH));
        assertEquals(before, names());
        assertEquals(before.size(), manager.candidate(layer).size());
        assertTrue(running("rule-wide").enabled() && running("rule-below").enabled());

        // The finished rehearsal job cannot become the real run.
        assertEquals("NOT_CHECKED", assertThrows(RuntimeException.class, () -> service.followUp(rehearsal,
                new RuleChangeJobApi.FollowUpRequest("REAL_RUN", null), PERSON)).getMessage());
        // The same merge shown again, same request number, default name: a new job, and "Real run" on its page counts the
        // finished rehearsal of the first one.
        String again = made(merge(write, stored, true));
        assertNotEquals(rehearsal, again);
        String real = service.followUp(again, new RuleChangeJobApi.FollowUpRequest("REAL_RUN", null), PERSON).jobId();
        var published = approveAndRun(service, real);
        assertEquals("PUBLISHED_NOT_INSTALLED", published.reason(), published.toString());
        assertEquals(1, count(RuleChangeRequestKind.CP_PUBLISH));
        assertTrue(published.rules().stream().allMatch(row -> "PROVEN".equals(row.state())), published.rules().toString());
        String merged = published.rules().get(0).name();
        assertEquals(List.of("rule-above", merged, "rule-wide", "rule-below"), names());
        assertEquals(Set.of(hostA, hostB), Set.copyOf(running(merged).source()));
        assertFalse(running("rule-wide").enabled() || running("rule-below").enabled());
        assertEquals("opened for juliet Disabled by Overwatch job Merge rules OCO123456", running("rule-below").comments());

        String back = service.followUp(real, new RuleChangeJobApi.FollowUpRequest("TAKE_BACK", null), PERSON).jobId();
        var returned = approveAndRun(service, back, "not wanted");
        assertEquals("DONE", returned.state(), returned.toString());
        assertEquals(before, names());
        assertTrue(running("rule-wide").enabled() && running("rule-below").enabled());
        assertEquals("", running("rule-wide").comments());
        assertEquals("opened for juliet", running("rule-below").comments());
        assertTrue(service.run(real, false).rules().stream().allMatch(row -> "TAKEN_BACK".equals(row.state())));
        assertEquals(0, count(RuleChangeRequestKind.CP_SHOW_OBJECTS), "a merge searches no object by name");
    }

    private static RuleWriteJobs.Answer merge(RuleChangeWriteService write, PolicySnapshot stored, boolean rehearsal) {
        return write.createMerge(new MergeOrder(List.of("rule-2", "rule-3"), "source", "OCO123456"), stored, List.of(),
                NameFormats.DEFAULTS, new RuleWriteJobs.Settings(null, null, rehearsal, PERSON));
    }

    // ---- the job ------------------------------------------------------------------------------------------------

    private RuleChangeJobApi.RunView approveAndRun(RuleChangeRunService service, String jobId) {
        return approveAndRun(service, jobId, null);
    }

    private RuleChangeJobApi.RunView approveAndRun(RuleChangeRunService service, String jobId, String reason) {
        var preview = service.preview(jobId, CREDENTIAL);
        assertFalse(preview.blockers().contains("REHEARSAL_REQUIRED"), preview.blockers().toString());
        var approved = service.approve(jobId, new RuleChangeJobApi.ApproveRequest(preview.digest(), preview.ruleCount(),
                CREDENTIAL, false, reason), PERSON);
        assertEquals("APPROVED", approved.state());
        execute(approved.engineJobId());
        return service.run(jobId, false);
    }

    private static String made(RuleWriteJobs.Answer answer) {
        assertEquals(201, answer.status(), answer.body()::toString);
        return (String) answer.body().get("jobId");
    }

    private RuleWriteJobs.Answer create(RuleChangeWriteService write, boolean rehearsal) {
        var snapshot = snapshot();
        String digest = RuleComparison.digest(StoredRuleContent.of(snapshot,
                snapshot.sections().get(0).rules().get(0)).orElseThrow());
        assertEquals(liveDigestAtFirst, digest, "the stored policy reads as the manager's rule does");
        var order = new EditOrder(MANAGER, DOMAIN_ID, EditOrder.Basis.NARROWING,
                new EditOrder.Origin("order-1", "OCO123456", PERSON, Optional.empty()), List.of(
                        new EditOperation.AddRule(new Place(anchor, digest),
                                List.of(new CellTerm.Address("192.0.2.10")),
                                List.of(new CellTerm.Address("198.51.100.20")),
                                List.of(new CellTerm.Port(CellTerm.Protocol.TCP, 443)), Optional.empty()),
                        new EditOperation.SetComment(anchor, digest, EditOperation.CommentKind.LABEL, "narrowed")));
        return write.create(order, snapshot, lists(), NameFormats.DEFAULTS, Map.of("narrowed", "TO-NARROW"),
                new RuleWriteJobs.Settings(null, "EXACT", rehearsal, PERSON));
    }

    // ---- the manager and the policy stored from it --------------------------------------------------------------

    private String liveDigestAtFirst;

    private void world() {
        manager.account(ACCOUNT, PASSWORD, true);
        layer = manager.layer(DOMAIN, "Network");
        manager.policyPackage(DOMAIN, "Standard", layer);
        manager.rule(layer, "Servers", "rule-above");
        anchor = manager.rule(layer, "Servers", "rule-wide");
        manager.rule(layer, "Servers", "rule-below");
        sourceNet = manager.network("net-tango", "192.0.2.0", 24);
        destinationNet = manager.network("net-juliet", "198.51.100.0", 24);
        https = manager.service("svc-https", "service-tcp", "443");
        alternative = manager.service("svc-alternative", "service-tcp", "8443");
        manager.references(layer, anchor, "source", sourceNet);
        manager.references(layer, anchor, "destination", destinationNet);
        manager.references(layer, anchor, "service", https, alternative);
        CpRuleChangeClient client = client();
        CpSession session = client.login(ACCOUNT, PASSWORD.toCharArray(), "policy", "policy", true).accepted()
                .orElseThrow();
        liveDigestAtFirst = client.showAccessRule(session, layer, anchor).accepted()
                .flatMap(CpRule::comparisonDigest).orElseThrow();
        client.logout(session);
    }

    private String named(String name) {
        return String.valueOf(manager.publishedObject(name).get("uid"));
    }

    private static String ref(String uid) {
        return PolicySnapshot.ref(POLICY, "object", uid);
    }

    private PolicySnapshot snapshot() {
        String any = named("Any");
        String targets = named("Policy Targets");
        Map<String, PolicySnapshot.PolicyObject> objects = new LinkedHashMap<>();
        object(objects, any, "ANY", "any");
        object(objects, targets, "Policy Targets", "gateway");
        object(objects, sourceNet, "net-tango", "address", "subnet4: 192.0.2.0", "mask-length4: 24");
        object(objects, destinationNet, "net-juliet", "address", "subnet4: 198.51.100.0", "mask-length4: 24");
        object(objects, https, "svc-https", "service", "protocol: tcp", "port: 443");
        object(objects, alternative, "svc-alternative", "service", "protocol: tcp", "port: 8443");
        Map<String, List<String>> extras = new LinkedHashMap<>();
        extras.put("install-on", List.of(ref(targets)));
        extras.put("time", List.of(ref(any)));
        extras.put("vpn", List.of(ref(any)));
        extras.put("content", List.of(ref(any)));
        extras.put("layer-name", List.of("Network"));
        extras.put("track-accounting", List.of("false"));
        extras.put("track-alert", List.of("none"));
        extras.put("track-per-connection", List.of("true"));
        extras.put("track-per-session", List.of("false"));
        var rule = new PolicySnapshot.Rule("rule-2", anchor, 2, "rule-wide", true, cell(sourceNet), cell(destinationNet),
                new PolicySnapshot.Cell(List.of(ref(https), ref(alternative)), false),
                new PolicySnapshot.Cell(List.of(), false), "Accept", "Log", "", extras);
        var metadata = new PolicySnapshot.Metadata(POLICY, MANAGER, "manager", "CP", DOMAIN_ID, DOMAIN, "Standard",
                NOW.minusSeconds(3600).toString(), "artefact", List.of());
        return new PolicySnapshot(metadata,
                List.of(new PolicySnapshot.Section("section-1", "Network", "CP access layer", null, List.of(rule))),
                objects);
    }

    /** The stored policy with the two rules of the merge as they stand on the manager. */
    private PolicySnapshot mergeSnapshot(String below, String hostA, String hostB) {
        var stored = snapshot();
        var objects = new LinkedHashMap<>(stored.objects());
        object(objects, hostA, "host-tango-a", "address", "ipv4-address: 192.0.2.11");
        object(objects, hostB, "host-tango-b", "address", "ipv4-address: 192.0.2.12");
        var section = stored.sections().get(0);
        var wide = section.rules().get(0);
        return new PolicySnapshot(stored.metadata(), List.of(new PolicySnapshot.Section(section.id(), section.name(),
                section.source(), section.parentRuleId(), List.of(
                        merging(wide, "rule-2", anchor, 2, "rule-wide", hostA, ""),
                        merging(wide, "rule-3", below, 3, "rule-below", hostB, "opened for juliet")))), objects);
    }

    private PolicySnapshot.Rule merging(PolicySnapshot.Rule like, String id, String uid, int number, String name,
            String source, String comment) {
        return new PolicySnapshot.Rule(id, uid, number, name, true, cell(source), cell(destinationNet), cell(https),
                like.application(), like.action(), like.log(), comment, like.extras());
    }

    private static void object(Map<String, PolicySnapshot.PolicyObject> objects, String uid, String name, String type,
            String... values) {
        objects.put(ref(uid), new PolicySnapshot.PolicyObject(ref(uid), name, type, List.of(), List.of(values),
                "RESOLVED"));
    }

    private static PolicySnapshot.Cell cell(String uid) {
        return new PolicySnapshot.Cell(List.of(ref(uid)), false);
    }

    /** The object lists as collected before the job: no object a run of this order makes is in them. */
    private List<CpObjectInventory> lists() {
        List<CpObjectInventory.Item> items = List.of(
                listed(sourceNet, "net-tango", "network", "subnet4: 192.0.2.0", "mask-length4: 24"),
                listed(destinationNet, "net-juliet", "network", "subnet4: 198.51.100.0", "mask-length4: 24"),
                listed(https, "svc-https", "service-tcp", "port: 443"),
                listed(alternative, "svc-alternative", "service-tcp", "port: 8443"));
        return Map.of("hosts", "host", "networks", "network", "address-ranges", "address-range", "services-tcp",
                "service-tcp", "services-udp", "service-udp", "gateways-and-servers", "simple-gateway").entrySet()
                .stream().map(list -> new CpObjectInventory(MANAGER, DOMAIN_ID, list.getKey(),
                        NOW.minusSeconds(3600).toString(), "RESOLVED", "",
                        items.stream().filter(item -> item.type().equals(list.getValue())).toList(), 1, 0))
                .toList();
    }

    private static CpObjectInventory.Item listed(String uid, String name, String type, String... values) {
        return new CpObjectInventory.Item(PolicySnapshot.ref(MANAGER, DOMAIN_ID, "object", uid), uid, name, type,
                List.of(), List.of(values), null, List.of());
    }

    // ---- the change program -------------------------------------------------------------------------------------

    private static GateRegistryPort gates() {
        return (CanonicalCommandKey key) -> Stream.of(RuleChangeRequestLine.values())
                .filter(line -> line.gateId().equals(key.commandKey()))
                .map(line -> new GateRow(line.gateId(), line.vendor().value(), line.platformRoleScope(),
                        RuleChangeRequestLine.SHELL_CONTEXT, line.transportKind(), line.gateId(), line.actionClass(),
                        SignOffState.SIGNED_OFF, 60, "none", "test", "test", "test", "test", List.of(), "test"))
                .collect(Collectors.toList());
    }

    private static RuleChangeRequestGate gate() {
        return new RuleChangeRequestGate(new RuleChangeLock(true), new RuleChangeRequestGate.Switches() {
            @Override
            public boolean vendorEnabled(RuleChangeVendor vendor) {
                return true;
            }

            @Override
            public boolean managerReadsPaused(String managerDeviceId) {
                return false;
            }

            @Override
            public boolean targetAllowed(String managerDeviceId, String targetName) {
                return true;
            }

            @Override
            public boolean accountAllowed(String credentialReferenceId, String managerDeviceId) {
                return true;
            }
        }, gates());
    }

    private CpRuleChangeClient client() {
        String pinned = manager.certificate().fingerprintSha256();
        ManagerCertificateTrust trust = new ManagerCertificateTrust((id, shown, actor) ->
                pinned.equals(shown.fingerprintSha256()) ? Acceptance.ACCEPTED : Acceptance.CHANGED);
        Duration bound = TestTimeouts.scaled(Duration.ofSeconds(30));
        return new CpRuleChangeClient(gate(), trust,
                new RuleChangeRequestGate.Scope(RuleChangeVendor.CHECK_POINT, MANAGER, DOMAIN, CREDENTIAL),
                manager.host(), manager.port(), new CpRuleChangeClient.Timeouts(bound, bound, bound), time -> {
                });
    }

    private void execute(String engineJobId) {
        JobLeaseRepository leases = mock(JobLeaseRepository.class);
        when(leases.heartbeat(anyString(), anyLong(), any())).thenReturn(true);
        when(leases.transitionState(anyString(), anyLong(), any(), any(), any(), any())).thenReturn(true);
        DatabaseRunRecords records = new DatabaseRunRecords(stores.runs, stores.copies);
        CpConnector connector = (job, domain) -> new CpConnector.Connection(client(), ACCOUNT, PASSWORD.toCharArray(),
                layerUid -> List.of("Standard"));
        new RuleChangeRun(leases, gate(), records, records, records, records,
                List.of(new CpRunDriver(connector, records)), id -> event -> {
                }, new RunFrame.Pace(Duration.ofMillis(20), Duration.ofMillis(200)))
                .execute(new ClaimedJob(engineJobId, 1), () -> false);
    }

    private List<String> names() {
        return manager.running(layer).stream().map(CheckPointSimulator.Rule::name).toList();
    }

    private CheckPointSimulator.Rule running(String name) {
        return manager.running(layer).stream().filter(rule -> name.equals(rule.name())).findFirst().orElseThrow();
    }

    private List<SimulatedManager.Request> changing() {
        return manager.requests().stream().filter(request -> request.kind().changes()).toList();
    }

    private long count(RuleChangeRequestKind kind) {
        return manager.kinds().stream().filter(kind::equals).count();
    }
}
