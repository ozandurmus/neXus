package com.securityexpert.nexus.ui2.service.pathanalysis.query;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import org.junit.jupiter.api.Test;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.securityexpert.nexus.ui2.persistence.device.DeviceSummaryRecord;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryRun;
import com.securityexpert.nexus.ui2.persistence.device.inventory.VirtualSystemLookup;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyCollectionRepository;
import com.securityexpert.nexus.ui2.platform.DeviceEnrollmentState;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.service.pathanalysis.engine.HopPolicySource;
import com.securityexpert.nexus.ui2.service.pathanalysis.engine.PathEngine;
import com.securityexpert.nexus.ui2.service.pathanalysis.engine.PathGoldenAccess;
import com.securityexpert.nexus.ui2.service.pathanalysis.engine.PathQuery;
import com.securityexpert.nexus.ui2.service.pathanalysis.engine.PathReasons;
import com.securityexpert.nexus.ui2.service.pathanalysis.engine.PathResult;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyBuilder;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyFixtures;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyGraph;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyInput;

/**
 * A Check Point virtual system is tied to its policy by the exact name its gateways report (PO 2026-12-26, §5 amendment):
 * the tie, each refusal, the target's own device id for the rest of the binding and one inventory read per query.
 */
class PathPolicyBinderVirtualSystemTest {

    private static final Instant NOW = Instant.parse("2026-11-04T08:00:00Z");
    private static final String NAME = "synthetic-vs-alpha";
    private static final String POLICY = PathGoldenAccess.cpChain("dev-t04").metadata().id();
    private static final PolicySnapshot.Target VS_TARGET =
            new PolicySnapshot.Target("vs-obj", NAME, "vs-ref-1", "IN_SYNC");

    /** Gateways and their latest runs; a gateway reports the virtual systems text, or has no run at all. */
    private static final class Gateways {
        private final List<DeviceSummaryRecord> devices = new ArrayList<>();
        private final Map<String, InventoryRun> runs = new HashMap<>();

        Gateways add(String id, String cluster, String virtualSystems) {
            devices.add(new DeviceSummaryRecord(id, "gateway", "check_point", DeviceEnrollmentState.ENROLLED,
                    Optional.of("FW-" + id), Optional.empty(), Optional.empty(), Optional.empty(),
                    Optional.ofNullable(cluster), Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty(),
                    Optional.empty(), Optional.empty(), true, false));
            if (virtualSystems != null) {
                runs.put(id, new InventoryRun("run-" + id, id, "job-" + id, NOW.minusSeconds(3600), 1, List.of(),
                        List.of(), Optional.of(virtualSystems)));
            }
            return this;
        }

        VirtualSystemTie.Estate estate() {
            return new VirtualSystemTie.Estate(
                    new VirtualSystemLookup(devices, id -> Optional.ofNullable(runs.get(id))), runs::get);
        }
    }

    private static Gateways oneGateway() {
        return new Gateways().add("dev-t04", null, NAME + " (VSID 2)");
    }

    private static PolicySnapshot cp(String id, String collectedAt, PolicySnapshot.Target... targets) {
        var s = PathGoldenAccess.cpChain("dev-t04");
        var m = s.metadata();
        return new PolicySnapshot(new PolicySnapshot.Metadata(id, m.sourceId(), m.sourceName(), m.vendor(),
                m.containerId(), m.containerName(), m.name(), collectedAt, m.artefactRef(), List.of(targets)),
                s.sections(), s.objects(), s.failures());
    }

    private static PolicySnapshot cp(PolicySnapshot.Target... targets) {
        return cp(POLICY, "2026-11-04T05:00:00Z", targets);
    }

    private static InMemoryPathPolicyCatalog catalog(Gateways gateways, PolicySnapshot... policies) {
        var catalog = new InMemoryPathPolicyCatalog();
        for (PolicySnapshot policy : policies) catalog.add(policy);
        catalog.estate = gateways.estate();
        return catalog;
    }

    private static TopologyGraph.Node unit(String context, String... members) {
        return new TopologyGraph.Node("node-" + members[0] + "-" + context, TopologyGraph.NodeKind.ROUTING_CONTEXT,
                TopologyInput.VENDOR_CHECK_POINT, Optional.empty(), context, Optional.of("main"),
                java.util.Arrays.stream(members).map(d -> new TopologyGraph.Member(d, Optional.of("FW-" + d),
                        Optional.empty(), Optional.empty(), Optional.empty())).toList(),
                Optional.of(members[0]), Set.of(), List.of());
    }

    private static HopPolicySource.HopPolicy bind(InMemoryPathPolicyCatalog catalog, TopologyGraph.Node node) {
        return new PathPolicyBinder(catalog).forQuery(NOW).policyFor(node);
    }

    private static void assertRefused(String reason, InMemoryPathPolicyCatalog catalog, TopologyGraph.Node node) {
        assertEquals(new HopPolicySource.Unbound(reason), bind(catalog, node));
    }

    /** The chain estate with FW-TANGO-04 read as virtual system VSID 2 of its gateway. */
    private static TopologyGraph virtualChain() {
        JsonNode estate = PathGoldenAccess.estate("chain.json").deepCopy();
        for (JsonNode d : estate.get("devices")) {
            if ("dev-t04".equals(d.get("device_id").asText())) {
                ((ObjectNode) d.get("run").get("contexts").get(0)).put("context", "2");
            }
        }
        return TopologyBuilder.build(new TopologyInput("tps-virtual-system", NOW.minusSeconds(3600),
                TopologyFixtures.devices(estate), List.of(),
                "synthetic-virtual-system-salt-000001".getBytes(StandardCharsets.UTF_8)));
    }

    private static PathResult trace(InMemoryPathPolicyCatalog catalog) {
        return PathEngine.analyze(virtualChain(), new PathPolicyBinder(catalog).forQuery(NOW),
                PathQuery.of("198.51.100.20", "203.0.113.200", "tcp", 443), NOW);
    }

    @Test
    void aVirtualSystemWithOneNameIsBoundEvaluatedAndSaysHowItWasTied() throws Exception {
        var catalog = catalog(oneGateway(), cp(VS_TARGET), PathGoldenAccess.panHttpsOnlyWithSourceNat("dev-b02"));
        PathResult result = trace(catalog);

        assertEquals(PathReasons.ALLOWED, result.verdict(), result.reason());
        PathResult.Hop first = result.branches().get(0).hops().get(0);
        assertEquals("2", first.context());
        assertEquals(PathReasons.ALLOWED, first.ownVerdict());
        assertTrue(first.notes().contains(PathReasons.POLICY_TIED_BY_VIRTUAL_SYSTEM_NAME), first.notes().toString());
        assertTrue(first.security().orElseThrow().decidingRule().isPresent());
        // The Palo Alto hop behind it is tied by device and context and says nothing about names.
        assertFalse(result.branches().get(0).hops().get(1).notes()
                .contains(PathReasons.POLICY_TIED_BY_VIRTUAL_SYSTEM_NAME));
        // The answer (and so its masked projection) holds no virtual system name.
        String body = new ObjectMapper().writeValueAsString(PathResultView.body(result));
        assertTrue(body.contains(PathReasons.POLICY_TIED_BY_VIRTUAL_SYSTEM_NAME));
        assertFalse(body.contains(NAME), body);
    }

    @Test
    void theRestOfTheBindingRunsWithTheTargetsOwnDeviceIdAndContext() {
        var base = cp(VS_TARGET);
        String gatewayObject = PolicySnapshot.ref(POLICY, "object", "gw-vs");
        Map<String, PolicySnapshot.PolicyObject> objects = new HashMap<>(base.objects());
        objects.put(gatewayObject, new PolicySnapshot.PolicyObject(gatewayObject, "OBJ-GW-01", "gateway", List.of(),
                List.of(), "RESOLVED"));
        var sections = base.sections().stream().map(section -> new PolicySnapshot.Section(section.id(), section.name(),
                section.source(), section.parentRuleId(), section.rules().stream().map(r -> {
                    Map<String, List<String>> extras = new LinkedHashMap<>(r.extras());
                    extras.put("install-on", List.of(gatewayObject));
                    return new PolicySnapshot.Rule(r.id(), r.uuid(), r.number(), r.name(), r.enabled(), r.source(),
                            r.destination(), r.service(), r.application(), r.action(), r.log(), r.comment(), extras,
                            r.hitCounts());
                }).toList())).toList();
        var installedOnIt = new PolicySnapshot(base.metadata(), sections, objects, base.failures());
        var pan = PathGoldenAccess.panHttpsOnlyWithSourceNat("dev-b02");

        var catalog = catalog(oneGateway(), installedOnIt, pan);
        assertEquals(PathReasons.UNKNOWN, trace(catalog).verdict(), "no binding row: install-on is not proven");
        catalog.bindings.put(POLICY,
                List.of(new PolicyCollectionRepository.TargetBinding("vs-obj", "vs-ref-1", POLICY, gatewayObject)));
        assertEquals(PathReasons.ALLOWED, trace(catalog).verdict());
    }

    @Test
    void membersOfOneClusterWithTheSameVsidAreOneVirtualSystem() {
        var gateways = new Gateways().add("gw-1", "synthetic-cluster", NAME + " (VSID 2)")
                .add("gw-2", "synthetic-cluster", NAME + " (VSID 2)");
        var bound = assertInstanceOf(HopPolicySource.Bound.class,
                bind(catalog(gateways, cp(VS_TARGET)), unit("2", "gw-1", "gw-2")));
        assertEquals(Optional.of(PathReasons.POLICY_TIED_BY_VIRTUAL_SYSTEM_NAME), bound.tie());
        assertFalse(bound.stale());
    }

    @Test
    void aNameNotReportedIsRefused() {
        var silent = new Gateways().add("gw-1", null, null);
        assertRefused(PathReasons.VIRTUAL_SYSTEM_NAME_NOT_REPORTED, catalog(silent, cp(VS_TARGET)), unit("2", "gw-1"));
        // The gateway reports the name under another VSID than the unit's.
        assertRefused(PathReasons.VIRTUAL_SYSTEM_NAME_NOT_REPORTED, catalog(oneGateway(), cp(VS_TARGET)),
                unit("3", "dev-t04"));
    }

    @Test
    void aNameOfUnrelatedGatewaysOrTwoVsidsOrDisagreeingMembersIsRefused() {
        var unrelated = oneGateway().add("gw-other", null, NAME + " (VSID 2)");
        var twoVsids = new Gateways().add("gw-1", "synthetic-cluster", NAME + " (VSID 2)")
                .add("gw-2", "synthetic-cluster", NAME + " (VSID 3)");
        var disagreeing = new Gateways().add("gw-1", "synthetic-cluster", NAME + " (VSID 2)")
                .add("gw-2", "synthetic-cluster", "synthetic-vs-bravo (VSID 2)");
        assertRefused(PathReasons.VIRTUAL_SYSTEM_NAME_NOT_ONE, catalog(unrelated, cp(VS_TARGET)), unit("2", "dev-t04"));
        assertRefused(PathReasons.VIRTUAL_SYSTEM_NAME_NOT_ONE, catalog(twoVsids, cp(VS_TARGET)), unit("2", "gw-1"));
        assertRefused(PathReasons.VIRTUAL_SYSTEM_NAME_NOT_ONE, catalog(disagreeing, cp(VS_TARGET)),
                unit("2", "gw-1", "gw-2"));
    }

    @Test
    void aNameInNoTargetIsRefusedWithoutAnyPatternOrCaseMatch() {
        for (String other : List.of(NAME.toUpperCase(java.util.Locale.ROOT), NAME + " ", "synthetic-vs")) {
            var target = new PolicySnapshot.Target("vs-obj", other, "vs-ref-1", "IN_SYNC");
            assertRefused(PathReasons.VIRTUAL_SYSTEM_NOT_A_POLICY_TARGET, catalog(oneGateway(), cp(target)),
                    unit("2", "dev-t04"));
        }
        // A physical gateway of the same name (own inventory, no virtual-system reference) is not the virtual system.
        var physical = new PolicySnapshot.Target("gw-same", NAME, "", "IN_SYNC");
        var gateways = oneGateway().add("gw-same", null, "synthetic-vs-bravo (VSID 4)");
        assertRefused(PathReasons.VIRTUAL_SYSTEM_NOT_A_POLICY_TARGET, catalog(gateways, cp(physical)),
                unit("2", "dev-t04"));
    }

    @Test
    void twoPoliciesOrTwoTargetsOfTheNameBindNeither() {
        var second = cp("policy-synthetic-cp-02", "2026-11-04T05:00:00Z", VS_TARGET);
        assertRefused(PathReasons.POLICY_BINDING_AMBIGUOUS, catalog(oneGateway(), cp(VS_TARGET), second),
                unit("2", "dev-t04"));
        var other = new PolicySnapshot.Target("vs-obj-2", NAME, "vs-ref-2", "IN_SYNC");
        assertRefused(PathReasons.POLICY_BINDING_AMBIGUOUS, catalog(oneGateway(), cp(VS_TARGET, other)),
                unit("2", "dev-t04"));
    }

    @Test
    void aStaleOrOutOfSyncVirtualSystemPolicyStaysUnknown() {
        var old = cp(POLICY, "2026-11-01T05:00:00Z", VS_TARGET);
        var outOfSync = cp(new PolicySnapshot.Target("vs-obj", NAME, "vs-ref-1", "OUT_OF_SYNC"));
        for (PolicySnapshot policy : List.of(old, outOfSync)) {
            PathResult result = trace(catalog(oneGateway(), policy));
            PathResult.Hop first = result.branches().get(0).hops().get(0);
            assertEquals(PathReasons.UNKNOWN, first.ownVerdict());
            assertTrue(first.reasons().contains(PathReasons.STALE_OR_OUT_OF_SYNC_POLICY), first.reasons().toString());
        }
    }

    @Test
    void vsidZeroAndACatalogWithoutInventoryStayUnproven() {
        var catalog = catalog(oneGateway(), cp(VS_TARGET));
        assertRefused(PathReasons.POLICY_CONTEXT_UNPROVEN, catalog, unit("0", "dev-t04"));
        assertRefused(PathReasons.POLICY_CONTEXT_UNPROVEN, new InMemoryPathPolicyCatalog().add(cp(VS_TARGET)),
                unit("2", "dev-t04"));
        assertEquals(List.of("catalog"), catalog.reads, "VSID 0 reads no inventory");
    }

    @Test
    void theInventoryIsReadOncePerQueryAndOnlyForAVirtualSystem() {
        var gateways = oneGateway().add("gw-1", null, "synthetic-vs-bravo (VSID 3)");
        var catalog = catalog(gateways, cp(VS_TARGET), PathGoldenAccess.panHttpsOnlyWithSourceNat("dev-b02"));
        var source = new PathPolicyBinder(catalog).forQuery(NOW);
        source.policyFor(unit("physical", "dev-t04"));
        assertFalse(catalog.reads.contains("virtualSystems"), "a physical gateway needs no name");
        source.policyFor(unit("2", "dev-t04"));
        source.policyFor(unit("3", "gw-1"));
        assertEquals(1, Collections.frequency(catalog.reads, "virtualSystems"), catalog.reads.toString());
    }

    @Test
    void theRulesOfAVirtualSystemsPolicyAreReadByTheSameTie() {
        var catalog = catalog(oneGateway().add("gw-1", null, "synthetic-vs-bravo (VSID 3)"), cp(VS_TARGET));
        var rules = new PathFirewallRules(catalog).forRun();
        assertEquals("uuid-r1", rules.apply(unit("2", "dev-t04")).get("r1"));
        assertEquals(Map.of(), rules.apply(unit("3", "gw-1")));
        assertEquals(1, Collections.frequency(catalog.reads, "virtualSystems"), catalog.reads.toString());
    }
}
