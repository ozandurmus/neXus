package com.securityexpert.nexus.ui2.service.pathanalysis.query;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.device.inventory.ClusterMemberRun;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyCollectionRepository;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.service.pathanalysis.engine.HopPolicySource;
import com.securityexpert.nexus.ui2.service.pathanalysis.engine.PathGoldenAccess;
import com.securityexpert.nexus.ui2.service.pathanalysis.engine.PathReasons;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyGraph;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyInput;
import com.securityexpert.nexus.ui2.service.policy.ClusterMemberBounds;
import com.securityexpert.nexus.ui2.service.policy.HopPolicyEvaluator;

/**
 * Stage A5a policy binding over stored snapshots (synthetic catalog): context mapping, one snapshot per unit, the
 * staleness rule (24 h, OUT_OF_SYNC, unreadable time), bindings and serials handed to the A2 evaluator, and the prepared
 * view reused while the parse cache hands out the same snapshot.
 */
class PathPolicyBinderTest {

    private static final Instant NOW = Instant.parse("2026-11-04T08:00:00Z");

    private static TopologyGraph.Node node(String vendor, String context, String deviceId) {
        return new TopologyGraph.Node("node-" + deviceId + "-" + context, TopologyGraph.NodeKind.ROUTING_CONTEXT, vendor,
                Optional.empty(), context, Optional.of("main"),
                List.of(new TopologyGraph.Member(deviceId, Optional.of("FW-TANGO-04"), Optional.empty(), Optional.empty(),
                        Optional.empty())),
                Optional.ofNullable(deviceId), Set.of(), List.of());
    }

    private static PolicySnapshot with(PolicySnapshot s, String id, String collectedAt, List<PolicySnapshot.Target> targets) {
        var m = s.metadata();
        return new PolicySnapshot(new PolicySnapshot.Metadata(id, m.sourceId(), m.sourceName(), m.vendor(), m.containerId(),
                m.containerName(), m.name(), collectedAt, m.artefactRef(), targets), s.sections(), s.objects(), s.failures());
    }

    private static HopPolicySource.HopPolicy bind(InMemoryPathPolicyCatalog catalog, TopologyGraph.Node node, Instant now) {
        return new PathPolicyBinder(catalog).forQuery(now).policyFor(node);
    }

    @Test
    void contextsMapPhysicalToNoVirtualSystemAndPanVsysExactlyAndRefuseACheckPointVsid() {
        assertEquals(Optional.of(""), PathPolicyBinder.policyContext(TopologyInput.VENDOR_CHECK_POINT, "physical"));
        assertEquals(Optional.of(""), PathPolicyBinder.policyContext(TopologyInput.VENDOR_PALO_ALTO, "physical"));
        assertEquals(Optional.of("vsys2"), PathPolicyBinder.policyContext(TopologyInput.VENDOR_PALO_ALTO, "vsys2"));
        assertEquals(Optional.empty(), PathPolicyBinder.policyContext(TopologyInput.VENDOR_CHECK_POINT, "2"));
        assertEquals(Optional.empty(), PathPolicyBinder.policyContext(TopologyInput.VENDOR_CHECK_POINT, ""));

        var catalog = new InMemoryPathPolicyCatalog().add(PathGoldenAccess.cpChain("dev-t04"));
        var vs = bind(catalog, node(TopologyInput.VENDOR_CHECK_POINT, "2", "dev-t04"), NOW);
        assertEquals(new HopPolicySource.Unbound(PathReasons.POLICY_CONTEXT_UNPROVEN), vs);
        // A Panorama-style target listed without a vsys is not equated with vsys1 (unmeasured relation).
        var pan = PathGoldenAccess.panHttpsOnlyWithSourceNat("dev-b02");
        var noVsys = new InMemoryPathPolicyCatalog().add(with(pan, pan.metadata().id(), pan.metadata().collectedAt(),
                List.of(new PolicySnapshot.Target("dev-b02", "FW-BRAVO-02", "", "IN_SYNC"))));
        assertEquals(new HopPolicySource.Unbound(PathReasons.POLICY_BINDING_UNPROVEN),
                bind(noVsys, node(TopologyInput.VENDOR_PALO_ALTO, "vsys1", "dev-b02"), NOW));
    }

    @Test
    void aFreshSnapshotNamingTheDeviceIsBoundAndOthersAreNot() {
        var catalog = new InMemoryPathPolicyCatalog().add(PathGoldenAccess.cpChain("dev-t04"))
                .add(PathGoldenAccess.panHttpsOnlyWithSourceNat("dev-b02"));
        var cp = assertInstanceOf(HopPolicySource.Bound.class,
                bind(catalog, node(TopologyInput.VENDOR_CHECK_POINT, "physical", "dev-t04"), NOW));
        assertFalse(cp.stale());
        assertEquals(Optional.of(Instant.parse("2026-11-04T05:00:00Z")), cp.collectedAt());
        var pan = assertInstanceOf(HopPolicySource.Bound.class,
                bind(catalog, node(TopologyInput.VENDOR_PALO_ALTO, "vsys1", "dev-b02"), NOW));
        assertFalse(pan.stale());
        // No snapshot names this device; a vendor mismatch never binds; no active member or a cloud binds nothing.
        assertEquals(new HopPolicySource.Unbound(PathReasons.POLICY_BINDING_UNPROVEN),
                bind(catalog, node(TopologyInput.VENDOR_CHECK_POINT, "physical", "dev-x99"), NOW));
        assertEquals(new HopPolicySource.Unbound(PathReasons.POLICY_BINDING_UNPROVEN),
                bind(catalog, node(TopologyInput.VENDOR_PALO_ALTO, "physical", "dev-t04"), NOW));
        assertEquals(new HopPolicySource.Unbound(PathReasons.POLICY_BINDING_UNPROVEN),
                bind(catalog, node(TopologyInput.VENDOR_CHECK_POINT, "physical", null), NOW));
        assertEquals(new HopPolicySource.Unbound(PathReasons.UNSUPPORTED_NODE_VENDOR),
                bind(catalog, node("radware", "physical", "dev-t04"), NOW));
    }

    @Test
    void twoSnapshotsNamingTheSameDeviceAndContextBindNeither() {
        var a = PathGoldenAccess.cpChain("dev-t04");
        var catalog = new InMemoryPathPolicyCatalog().add(a)
                .add(with(a, "policy-synthetic-cp-02", a.metadata().collectedAt(), a.metadata().targets()));
        assertEquals(new HopPolicySource.Unbound(PathReasons.POLICY_BINDING_AMBIGUOUS),
                bind(catalog, node(TopologyInput.VENDOR_CHECK_POINT, "physical", "dev-t04"), NOW));
    }

    @Test
    void stalenessIs24HoursOutOfSyncOrAnUnreadableCollectionTime() {
        var cp = PathGoldenAccess.cpChain("dev-t04");
        var t04 = node(TopologyInput.VENDOR_CHECK_POINT, "physical", "dev-t04");
        var catalog = new InMemoryPathPolicyCatalog().add(cp);
        assertFalse(((HopPolicySource.Bound) bind(catalog, t04, Instant.parse("2026-11-05T05:00:00Z"))).stale(),
                "exactly 24 h is still current");
        assertTrue(((HopPolicySource.Bound) bind(catalog, t04, Instant.parse("2026-11-05T05:00:01Z"))).stale());

        for (String unreadable : new String[] {"", "yesterday", "2026-11-04"}) {
            var odd = new InMemoryPathPolicyCatalog().add(with(cp, cp.metadata().id(), unreadable, cp.metadata().targets()));
            var bound = (HopPolicySource.Bound) bind(odd, t04, NOW);
            assertTrue(bound.stale(), unreadable);
            assertEquals(Optional.empty(), bound.collectedAt());
        }
        var pan = PathGoldenAccess.panHttpsOnlyWithSourceNat("dev-b02");
        var outOfSync = new InMemoryPathPolicyCatalog().add(with(pan, pan.metadata().id(), pan.metadata().collectedAt(),
                List.of(new PolicySnapshot.Target("dev-b02", "FW-BRAVO-02", "vsys1", "OUT_OF_SYNC"))));
        assertTrue(((HopPolicySource.Bound) bind(outOfSync, node(TopologyInput.VENDOR_PALO_ALTO, "vsys1", "dev-b02"), NOW))
                .stale());
    }

    @Test
    void aPolicyConfirmedUnchangedWithinTheLimitIsNotStaleAndAnOlderConfirmationDoesNotHelp() {
        var cp = PathGoldenAccess.cpChain("dev-t04"); // read 2026-11-04T05:00:00Z
        var t04 = node(TopologyInput.VENDOR_CHECK_POINT, "physical", "dev-t04");
        Instant later = Instant.parse("2026-11-08T08:00:00Z");
        var catalog = new InMemoryPathPolicyCatalog().add(cp);
        assertTrue(((HopPolicySource.Bound) bind(catalog, t04, later)).stale(), "nothing confirmed it");

        catalog.confirmed.put(cp.metadata().id(), later.minus(PathPolicyBinder.MAX_POLICY_AGE));
        var confirmed = (HopPolicySource.Bound) bind(catalog, t04, later);
        assertFalse(confirmed.stale(), "confirmed exactly 24 h ago is still current");
        assertEquals(Optional.of(Instant.parse("2026-11-04T05:00:00Z")), confirmed.collectedAt(),
                "the hop still states when the policy was read");

        catalog.confirmed.put(cp.metadata().id(), later.minus(PathPolicyBinder.MAX_POLICY_AGE).minusSeconds(1));
        assertTrue(((HopPolicySource.Bound) bind(catalog, t04, later)).stale(), "an old confirmation is old");
    }

    @Test
    void aConfirmationRepairsNeitherAnOutOfSyncTargetNorAnUnreadableCollectionTime() {
        var cp = PathGoldenAccess.cpChain("dev-t04");
        var t04 = node(TopologyInput.VENDOR_CHECK_POINT, "physical", "dev-t04");
        var unreadable = new InMemoryPathPolicyCatalog().add(with(cp, cp.metadata().id(), "yesterday", cp.metadata().targets()));
        unreadable.confirmed.put(cp.metadata().id(), NOW);
        assertTrue(((HopPolicySource.Bound) bind(unreadable, t04, NOW)).stale());

        var pan = PathGoldenAccess.panHttpsOnlyWithSourceNat("dev-b02");
        var outOfSync = new InMemoryPathPolicyCatalog().add(with(pan, pan.metadata().id(), pan.metadata().collectedAt(),
                List.of(new PolicySnapshot.Target("dev-b02", "FW-BRAVO-02", "vsys1", "OUT_OF_SYNC"))));
        outOfSync.confirmed.put(pan.metadata().id(), NOW);
        assertTrue(((HopPolicySource.Bound) bind(outOfSync, node(TopologyInput.VENDOR_PALO_ALTO, "vsys1", "dev-b02"), NOW))
                .stale());
    }

    @Test
    void checkPointReadsItsBindingsAndPaloAltoItsSerialAndThePreparedViewIsReused() {
        var cp = PathGoldenAccess.cpChain("dev-t04");
        var catalog = new InMemoryPathPolicyCatalog().add(cp).add(PathGoldenAccess.panHttpsOnlyWithSourceNat("dev-b02"));
        catalog.bindings.put(cp.metadata().id(), List.of(new PolicyCollectionRepository.TargetBinding("dev-t04", "",
                cp.metadata().id(), PolicySnapshot.ref(cp.metadata().id(), "object", "gw-t04"))));
        catalog.serials.put("dev-b02", "SERIAL-SYNTHETIC-01");
        var binder = new PathPolicyBinder(catalog);
        var t04 = node(TopologyInput.VENDOR_CHECK_POINT, "physical", "dev-t04");
        var b02 = node(TopologyInput.VENDOR_PALO_ALTO, "vsys1", "dev-b02");
        var source = binder.forQuery(NOW);
        var first = (HopPolicySource.Bound) source.policyFor(t04);
        source.policyFor(b02);
        assertEquals(List.of("catalog", "find:" + cp.metadata().id(), "bindings:" + cp.metadata().id(),
                "find:" + PathGoldenAccess.panHttpsOnlyWithSourceNat("dev-b02").metadata().id(), "serial:dev-b02"),
                catalog.reads, "the catalog is read once per query");
        var again = (HopPolicySource.Bound) binder.forQuery(NOW).policyFor(t04);
        assertSame(first.prepared(), again.prepared(), "same snapshot instance -> the prepared view is reused");
        assertEquals(2, binder.preparedHeld());
        // A new snapshot instance (the parse cache re-read a changed row) is prepared again.
        catalog.add(with(cp, cp.metadata().id(), cp.metadata().collectedAt(), cp.metadata().targets()));
        var changed = (HopPolicySource.Bound) binder.forQuery(NOW).policyFor(t04);
        assertFalse(first.prepared() == changed.prepared());
    }
    @Test
    void thePreparedViewJudgesSchedulesAtTheQueryInstantAndIsRebuiltWhenThatInstantMovesOn() {
        var cp = PathGoldenAccess.cpChain("dev-t04");
        var catalog = new InMemoryPathPolicyCatalog().add(cp);
        var binder = new PathPolicyBinder(catalog);
        var t04 = node(TopologyInput.VENDOR_CHECK_POINT, "physical", "dev-t04");
        var first = (HopPolicySource.Bound) binder.forQuery(NOW).policyFor(t04);
        assertEquals(NOW, first.prepared().asOf(), "the evaluation instant is the query's, not the clock's");
        var soon = (HopPolicySource.Bound) binder.forQuery(NOW.plusSeconds(300)).policyFor(t04);
        assertSame(first.prepared(), soon.prepared(), "within the reuse window the prepared view is kept");
        var later = NOW.plus(PathPolicyBinder.PREPARED_REUSE).plusSeconds(60);
        var rebuilt = (HopPolicySource.Bound) binder.forQuery(later).policyFor(t04);
        assertFalse(first.prepared() == rebuilt.prepared(), "an old view is not reused for a much later query");
        assertEquals(later, rebuilt.prepared().asOf());
    }

    @Test
    void thePreparedViewJudgesWithTheStoredExpiringHorizonAndIsRebuiltWhenTheSettingChanges() {
        var cp = PathGoldenAccess.cpChain("dev-t04");
        var catalog = new InMemoryPathPolicyCatalog().add(cp);
        var binder = new PathPolicyBinder(catalog);
        var t04 = node(TopologyInput.VENDOR_CHECK_POINT, "physical", "dev-t04");
        var byDefault = (HopPolicySource.Bound) binder.forQuery(NOW).policyFor(t04);
        assertEquals(java.time.Duration.ofDays(14), byDefault.prepared().expirySkip().horizon());
        catalog.expiringHorizon = java.time.Duration.ofDays(30);
        var wide = (HopPolicySource.Bound) binder.forQuery(NOW).policyFor(t04);
        assertEquals(java.time.Duration.ofDays(30), wide.prepared().expirySkip().horizon());
        assertFalse(byDefault.prepared() == wide.prepared(), "a view prepared with the old horizon is not answered for the new setting");
        var again = (HopPolicySource.Bound) binder.forQuery(NOW).policyFor(t04);
        assertSame(wide.prepared(), again.prepared(), "an unchanged setting keeps the reuse");
    }

    @Test
    void aViewPreparedAtALaterInstantIsNeverReusedForAnEarlierQuery() {
        var cp = PathGoldenAccess.cpChain("dev-t04");
        var binder = new PathPolicyBinder(new InMemoryPathPolicyCatalog().add(cp));
        var t04 = node(TopologyInput.VENDOR_CHECK_POINT, "physical", "dev-t04");
        var later = (HopPolicySource.Bound) binder.forQuery(NOW.plusSeconds(300)).policyFor(t04);
        var earlier = (HopPolicySource.Bound) binder.forQuery(NOW).policyFor(t04);
        assertFalse(later.prepared() == earlier.prepared(), "a later view would skip rules not yet expired at the earlier instant");
        assertEquals(NOW, earlier.prepared().asOf());
    }

    @Test
    void aCiscoAsaUnitBindsItsOwnConfigurationPolicyInThePhysicalContextOnly() {
        var asa = com.securityexpert.nexus.ui2.policy.asa.AsaPolicyMapper.map("dev-asa-1", "Cisco ASA dev-asa-1",
                "2026-11-04T05:00:00Z", "artefact", com.securityexpert.nexus.ui2.policy.asa.AsaConfigPolicyParser.parse(
                        "ASA Version 9.18(4)22\ninterface GigabitEthernet0/1\n nameif inside\n security-level 100\n"));
        var catalog = new InMemoryPathPolicyCatalog().add(asa).add(PathGoldenAccess.cpChain("dev-t04"));
        assertEquals(Optional.of(""), PathPolicyBinder.policyContext(TopologyInput.VENDOR_CISCO_ASA, "physical"));
        assertEquals(Optional.empty(), PathPolicyBinder.policyContext(TopologyInput.VENDOR_CISCO_ASA, "ctx1"));
        var bound = assertInstanceOf(HopPolicySource.Bound.class,
                bind(catalog, node(TopologyInput.VENDOR_CISCO_ASA, "physical", "dev-asa-1"), NOW));
        assertFalse(bound.stale());
        assertSame(asa, bound.prepared().snapshot());
        // Another vendor's snapshot of the same device id is never bound to an ASA unit, nor an ASA one to it.
        assertEquals(new HopPolicySource.Unbound(PathReasons.POLICY_BINDING_UNPROVEN),
                bind(catalog, node(TopologyInput.VENDOR_CISCO_ASA, "physical", "dev-t04"), NOW));
        assertEquals(new HopPolicySource.Unbound(PathReasons.POLICY_CONTEXT_UNPROVEN),
                bind(catalog, node(TopologyInput.VENDOR_CISCO_ASA, "ctx1", "dev-asa-1"), NOW));
    }

    @Test
    void aFortiGateUnitBindsRootForPhysicalAndEachNamedVdomSnapshot() {
        var snapshots = com.securityexpert.nexus.ui2.policy.fortigate.FortiGatePolicyMapper.map("dev-fgt-1",
                "FortiGate dev-fgt-1", "2026-11-04T05:00:00Z", "artefact",
                com.securityexpert.nexus.ui2.policy.fortigate.FortiGateConfigPolicyParser.parse("""
                        #config-version=FG10E1-7.4.4-FW-build2662-240514:opmode=0:vdom=1
                        config vdom
                        edit root
                        next
                        edit VD-ALPHA
                        next
                        end
                        config vdom
                        edit root
                        config firewall policy
                        end
                        end
                        config vdom
                        edit VD-ALPHA
                        config firewall policy
                        end
                        end
                        """));
        assertEquals(2, snapshots.size());
        var catalog = new InMemoryPathPolicyCatalog().add(snapshots.get(0)).add(snapshots.get(1));
        assertEquals(Optional.of("root"), PathPolicyBinder.policyContext(TopologyInput.VENDOR_FORTINET, "physical"));
        assertEquals(Optional.of("root"), PathPolicyBinder.policyContext(TopologyInput.VENDOR_FORTINET, "root"));
        assertEquals(Optional.of("VD-ALPHA"), PathPolicyBinder.policyContext(TopologyInput.VENDOR_FORTINET, "VD-ALPHA"));
        var rootFromPhysical = assertInstanceOf(HopPolicySource.Bound.class,
                bind(catalog, node(TopologyInput.VENDOR_FORTINET, "physical", "dev-fgt-1"), NOW));
        assertSame(snapshots.get(0), rootFromPhysical.prepared().snapshot());
        var vdomAlpha = assertInstanceOf(HopPolicySource.Bound.class,
                bind(catalog, node(TopologyInput.VENDOR_FORTINET, "VD-ALPHA", "dev-fgt-1"), NOW));
        assertSame(snapshots.get(1), vdomAlpha.prepared().snapshot());
        assertEquals(new HopPolicySource.Unbound(PathReasons.POLICY_BINDING_UNPROVEN),
                bind(catalog, node(TopologyInput.VENDOR_FORTINET, "VD-MISSING", "dev-fgt-1"), NOW));
    }

    @Test
    void theClusterMembersAreReadOncePerQueryAndReachTheHopVerdict() {
        var chain = PathGoldenAccess.cpChain("dev-t04");
        var any = new PolicySnapshot.Cell(List.of("any"), false);
        var extras = Map.of("time", List.of("any"), "install-on", List.of("any"), "layer-name", List.of("LAYER-ALPHA"));
        var stealth = new PolicySnapshot.Rule("r1", "u1", 1, "RULE-1", true, any, new PolicySnapshot.Cell(List.of("cluster"), false),
                any, new PolicySnapshot.Cell(List.of(), false), "Drop", "Log", "", extras);
        var accept = new PolicySnapshot.Rule("r2", "u2", 2, "RULE-2", true, any, any, any,
                new PolicySnapshot.Cell(List.of(), false), "Accept", "Log", "", extras);
        var m = chain.metadata();
        var policy = new PolicySnapshot(m, List.of(new PolicySnapshot.Section("s1", "Network", "CP access layer", null,
                List.of(stealth, accept))), Map.of(
                "any", new PolicySnapshot.PolicyObject("any", "Any", "any", List.of(), List.of(), "RESOLVED"),
                "cluster", new PolicySnapshot.PolicyObject("cluster", "CLS-ROMEO-01", "gateway", List.of(),
                        List.of("ipv4-address: 192.0.2.1"), "RESOLVED")));
        var stored = new InMemoryPathPolicyCatalog().add(policy);
        var reads = new java.util.concurrent.atomic.AtomicInteger();
        var context = new ClusterMemberRun.Context("physical", List.of("192.0.2.1"), List.of("192.0.2.1"));
        var runs = List.of(new ClusterMemberRun("dev-1", NOW, false, List.of(context)),
                new ClusterMemberRun("dev-2", NOW, false, List.of(context)));
        PathPolicyCatalog catalog = new PathPolicyCatalog() {
            @Override public List<PolicySnapshot.Metadata> catalog() { return stored.catalog(); }
            @Override public Optional<PolicySnapshot> find(String id) { return stored.find(id); }
            @Override public List<PolicyCollectionRepository.TargetBinding> bindings(String id) { return stored.bindings(id); }
            @Override public Optional<String> panSerial(String id) { return Optional.empty(); }
            @Override public ClusterMemberBounds clusterBounds(Instant now) {
                return new ClusterMemberBounds(() -> {
                    reads.incrementAndGet();
                    return runs;
                }, now);
            }
        };
        var binder = new PathPolicyBinder(catalog);
        var node = node(TopologyInput.VENDOR_CHECK_POINT, "physical", "dev-t04");
        var source = binder.forQuery(NOW);
        var first = assertInstanceOf(HopPolicySource.Bound.class, source.policyFor(node));
        var again = assertInstanceOf(HopPolicySource.Bound.class, source.policyFor(node));
        assertEquals(1, reads.get());
        assertSame(first.prepared(), again.prepared());
        var other = first.prepared().security(new HopPolicyEvaluator.Tuple("198.51.100.8", "203.0.113.7", "tcp", 443), null, null);
        assertEquals("ALLOWED", other.verdict(), other.toString());
        var cluster = first.prepared().security(new HopPolicyEvaluator.Tuple("198.51.100.8", "192.0.2.1", "tcp", 443), null, null);
        assertEquals("UNKNOWN", cluster.verdict(), cluster.toString());
        assertSame(first.prepared(), assertInstanceOf(HopPolicySource.Bound.class, binder.forQuery(NOW).policyFor(node)).prepared());
        assertEquals(2, reads.get());
    }

}
