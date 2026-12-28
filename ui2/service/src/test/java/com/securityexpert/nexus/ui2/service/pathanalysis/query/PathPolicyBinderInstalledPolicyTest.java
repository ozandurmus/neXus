package com.securityexpert.nexus.ui2.service.pathanalysis.query;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Optional;
import java.util.Set;

import org.junit.jupiter.api.Test;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.securityexpert.nexus.ui2.persistence.device.DeviceSummaryRecord;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryRun;
import com.securityexpert.nexus.ui2.persistence.device.inventory.VirtualSystemLookup;
import com.securityexpert.nexus.ui2.persistence.policy.PolicySnapshotRepository.InventoryLink;
import com.securityexpert.nexus.ui2.platform.DeviceEnrollmentState;
import com.securityexpert.nexus.ui2.policy.CpObjectInventory;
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
 * A firewall that is a target of a policy and of its copy takes the one the management reports as installed (PO
 * 2026-12-28), for a physical unit and for a virtual system; every doubt stays {@code POLICY_BINDING_AMBIGUOUS}.
 */
class PathPolicyBinderInstalledPolicyTest {

    private static final Instant NOW = Instant.parse("2026-11-04T08:00:00Z");
    private static final Instant LIST_READ = Instant.parse("2026-11-03T02:00:00Z");
    private static final PolicySnapshot.Metadata BASE = PathGoldenAccess.cpChain("dev-t04").metadata();
    private static final String ORIGINAL = "policy-alpha";
    private static final String COPY = "policy-alpha-second";
    private static final String KEY = BASE.sourceId() + "/" + BASE.containerId();
    private static final String FIREWALL = "FW-TANGO-04";
    private static final String VS_NAME = "synthetic-vs-alpha";
    private static final PolicySnapshot.Target PHYSICAL = new PolicySnapshot.Target("dev-t04", FIREWALL, "", "IN_SYNC");
    private static final PolicySnapshot.Target VIRTUAL =
            new PolicySnapshot.Target("vs-obj", VS_NAME, "vs-ref-1", "IN_SYNC");

    private static PolicySnapshot policy(String id, String domain, PolicySnapshot.Target... targets) {
        var s = PathGoldenAccess.cpChain("dev-t04");
        return new PolicySnapshot(new PolicySnapshot.Metadata(id, BASE.sourceId(), BASE.sourceName(), BASE.vendor(),
                domain, BASE.containerName(), "name-of-" + id, "2026-11-04T05:00:00Z", BASE.artefactRef(),
                List.of(targets)), s.sections(), s.objects(), s.failures());
    }

    private static PolicySnapshot policy(String id, PolicySnapshot.Target... targets) {
        return policy(id, BASE.containerId(), targets);
    }

    private static CpObjectInventory.Installation on(String policyId, Boolean installed) {
        return new CpObjectInventory.Installation("name-of-" + policyId, installed);
    }

    private static CpObjectInventory.Item object(String uid, String name, CpObjectInventory.Installation... installations) {
        return new CpObjectInventory.Item("ref-" + uid, uid, name, "simple-gateway", List.of(), List.of(), null,
                Arrays.asList(installations));
    }

    private static PathPolicyCatalog.GatewayList list(String status, List<InventoryLink> links,
            CpObjectInventory.Item... objects) {
        return new PathPolicyCatalog.GatewayList(new CpObjectInventory(BASE.sourceId(), BASE.containerId(),
                "gateways-and-servers", LIST_READ.toString(), status, "", List.of(objects), 1, 0), links);
    }

    private static PathPolicyCatalog.GatewayList list(CpObjectInventory.Item... objects) {
        return list("RESOLVED", List.of(), objects);
    }

    private static VirtualSystemTie.Estate estate() {
        var device = new DeviceSummaryRecord("dev-t04", "gateway", "check_point", DeviceEnrollmentState.ENROLLED,
                Optional.of(FIREWALL), Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty(),
                Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty(),
                Optional.empty(), true, false);
        var run = new InventoryRun("run-1", "dev-t04", "job-1", NOW.minusSeconds(3600), 1, List.of(), List.of(),
                Optional.of(VS_NAME + " (VSID 2)"));
        return new VirtualSystemTie.Estate(new VirtualSystemLookup(List.of(device), id -> Optional.of(run)),
                id -> "dev-t04".equals(id) ? run : null);
    }

    private static TopologyGraph.Node unit(String context) {
        return new TopologyGraph.Node("node-" + context, TopologyGraph.NodeKind.ROUTING_CONTEXT,
                TopologyInput.VENDOR_CHECK_POINT, Optional.empty(), context, Optional.of("main"),
                List.of(new TopologyGraph.Member("dev-t04", Optional.of(FIREWALL), Optional.empty(), Optional.empty(),
                        Optional.empty())),
                Optional.of("dev-t04"), Set.of(), List.of());
    }

    /** The two entry points: a physical unit (device and context) and a virtual system (its name). */
    private record Entry(String context, PolicySnapshot.Target target, String objectName) {
    }

    private static final List<Entry> ENTRIES =
            List.of(new Entry("physical", PHYSICAL, FIREWALL), new Entry("2", VIRTUAL, VS_NAME));

    private static InMemoryPathPolicyCatalog twins(Entry entry, PathPolicyCatalog.GatewayList list) {
        var catalog = new InMemoryPathPolicyCatalog().add(policy(ORIGINAL, entry.target())).add(policy(COPY, entry.target()));
        catalog.estate = estate();
        if (list != null) catalog.gatewayLists.put(KEY, list);
        return catalog;
    }

    private static HopPolicySource.HopPolicy bind(InMemoryPathPolicyCatalog catalog, Entry entry) {
        return new PathPolicyBinder(catalog).forQuery(NOW).policyFor(unit(entry.context()));
    }

    private static final HopPolicySource.HopPolicy AMBIGUOUS =
            new HopPolicySource.Unbound(PathReasons.POLICY_BINDING_AMBIGUOUS);

    private static void assertBoundTo(String policyId, InMemoryPathPolicyCatalog catalog, Entry entry) {
        var bound = assertInstanceOf(HopPolicySource.Bound.class, bind(catalog, entry), entry.context());
        assertEquals(Optional.of(new HopPolicySource.InstalledOfSeveral(Optional.of(LIST_READ))),
                bound.installedOfSeveral());
        assertTrue(catalog.reads.contains("find:" + policyId), catalog.reads.toString());
    }

    @Test
    void theInstalledOneOfThePolicyAndItsCopyIsBoundByBothEntryPoints() {
        for (Entry entry : ENTRIES) {
            for (String installed : List.of(ORIGINAL, COPY)) {
                String other = installed.equals(ORIGINAL) ? COPY : ORIGINAL;
                var catalog = twins(entry, list(object("u1", entry.objectName(), on(installed, true), on(other, false))));
                assertBoundTo(installed, catalog, entry);
                assertFalse(catalog.reads.contains("find:" + other), catalog.reads.toString());
            }
            // Access and threat policy of one name, both installed, are one installed policy.
            assertBoundTo(ORIGINAL, twins(entry,
                    list(object("u1", entry.objectName(), on(ORIGINAL, true), on(ORIGINAL, true)))), entry);
        }
    }

    @Test
    void everyDoubtStaysAmbiguousForBothEntryPoints() {
        for (Entry entry : ENTRIES) {
            String name = entry.objectName();
            var doubts = Arrays.asList(
                    null, // no stored list
                    list(object("u1", "FW-BRAVO-02", on(ORIGINAL, true))), // no object
                    list(object("u1", name.toLowerCase(java.util.Locale.ROOT) + " ", on(ORIGINAL, true))),
                    list(object("u1", name, on(ORIGINAL, true)), object("u2", name, on(ORIGINAL, true))),
                    list(object("u1", name, on(ORIGINAL, false), on(COPY, false))),
                    list(object("u1", name, on(ORIGINAL, null))),
                    list(object("u1", name)),
                    list(object("u1", name, on("policy-elsewhere", true), on(ORIGINAL, false))),
                    list(object("u1", name, on(ORIGINAL, true), on(COPY, true))),
                    list("TYPE_INCOMPLETE", List.of(), object("u1", name, on(ORIGINAL, true))));
            for (PathPolicyCatalog.GatewayList doubt : doubts) {
                assertEquals(AMBIGUOUS, bind(twins(entry, doubt), entry), entry.context() + " " + doubt);
            }
        }
    }

    @Test
    void theUidOfTheInventoryLinkComesBeforeTheName() {
        for (Entry entry : ENTRIES) {
            var links = List.of(new InventoryLink("u2", "another-name", entry.target().deviceId()));
            // Two objects of the name, one of another name: only the linked one speaks, on a partial list too.
            var catalog = twins(entry, list("TYPE_INCOMPLETE", links,
                    object("u1", entry.objectName(), on(ORIGINAL, true)),
                    object("u2", "another-name", on(COPY, true)),
                    object("u3", entry.objectName(), on(ORIGINAL, true))));
            assertBoundTo(COPY, catalog, entry);
        }
    }

    @Test
    void aSameNamedFirewallOfAnotherDomainIsNotUsed() {
        for (Entry entry : ENTRIES) {
            var catalog = twins(entry, null);
            catalog.gatewayLists.put(BASE.sourceId() + "/other-domain",
                    list(object("u1", entry.objectName(), on(ORIGINAL, true))));
            assertEquals(AMBIGUOUS, bind(catalog, entry));
            assertFalse(catalog.reads.contains("gatewayList:" + BASE.sourceId() + "/other-domain"));
        }
    }

    @Test
    void policiesOfTwoDomainsAreAmbiguousWithoutReadingAList() {
        for (Entry entry : ENTRIES) {
            var catalog = new InMemoryPathPolicyCatalog().add(policy(ORIGINAL, entry.target()))
                    .add(policy(COPY, "other-domain", entry.target()));
            catalog.estate = estate();
            catalog.gatewayLists.put(KEY, list(object("u1", entry.objectName(), on(ORIGINAL, true))));
            assertEquals(AMBIGUOUS, bind(catalog, entry));
            assertFalse(catalog.reads.stream().anyMatch(r -> r.startsWith("gatewayList:")), catalog.reads.toString());
        }
    }

    @Test
    void onePolicyWithTwoTargetsStaysAmbiguousAlsoWhenItIsTheInstalledOne() {
        var second = new PolicySnapshot.Target("vs-obj-2", VS_NAME, "vs-ref-2", "IN_SYNC");
        Entry virtual = ENTRIES.get(1);
        var alone = new InMemoryPathPolicyCatalog().add(policy(ORIGINAL, VIRTUAL, second));
        alone.estate = estate();
        assertEquals(AMBIGUOUS, bind(alone, virtual));
        assertFalse(alone.reads.stream().anyMatch(r -> r.startsWith("gatewayList:")), alone.reads.toString());

        var withCopy = new InMemoryPathPolicyCatalog().add(policy(ORIGINAL, VIRTUAL, second)).add(policy(COPY, VIRTUAL));
        withCopy.estate = estate();
        withCopy.gatewayLists.put(KEY, list(object("u1", VS_NAME, on(ORIGINAL, true))));
        assertEquals(AMBIGUOUS, bind(withCopy, virtual));
    }

    @Test
    void oneMatchingPolicyIsBoundWithoutLookingAtTheList() {
        for (Entry entry : ENTRIES) {
            var catalog = new InMemoryPathPolicyCatalog().add(policy(ORIGINAL, entry.target()));
            catalog.estate = estate();
            // The list would say another policy is installed: with one candidate it is not asked.
            catalog.gatewayLists.put(KEY, list(object("u1", entry.objectName(), on(ORIGINAL, false))));
            var bound = assertInstanceOf(HopPolicySource.Bound.class, bind(catalog, entry));
            assertEquals(Optional.empty(), bound.installedOfSeveral());
            assertFalse(catalog.reads.stream().anyMatch(r -> r.startsWith("gatewayList:")), catalog.reads.toString());
        }
    }

    @Test
    void theListIsReadOncePerQuery() {
        var catalog = twins(ENTRIES.get(0), list(object("u1", FIREWALL, on(ORIGINAL, true))));
        var source = new PathPolicyBinder(catalog).forQuery(NOW);
        source.policyFor(unit("physical"));
        source.policyFor(unit("physical"));
        assertEquals(1, Collections.frequency(catalog.reads, "gatewayList:" + KEY), catalog.reads.toString());
    }

    @Test
    void theRulesBehindAUnitAreReadFromTheInstalledPolicy() {
        for (Entry entry : ENTRIES) {
            var catalog = twins(entry, list(object("u1", entry.objectName(), on(COPY, true))));
            var rules = new PathFirewallRules(catalog).forRun();
            assertEquals("uuid-r1", rules.apply(unit(entry.context())).get("r1"));
            assertEquals("uuid-r1", rules.apply(unit(entry.context())).get("r1"));
            assertEquals(1, Collections.frequency(catalog.reads, "gatewayList:" + KEY), catalog.reads.toString());
        }
    }

    @Test
    void theHopSaysTheInstalledOneWasUsedAndHowOldTheListIs() {
        JsonNode devices = PathGoldenAccess.estate("chain.json").deepCopy();
        for (JsonNode d : devices.get("devices")) {
            if ("dev-t04".equals(d.get("device_id").asText())) {
                ((ObjectNode) d.get("run").get("contexts").get(0)).put("context", "2");
            }
        }
        var graph = TopologyBuilder.build(new TopologyInput("tps-installed", NOW.minusSeconds(3600),
                TopologyFixtures.devices(devices), List.of(),
                "synthetic-installed-policy-salt-0001".getBytes(StandardCharsets.UTF_8)));
        var catalog = twins(ENTRIES.get(1), list(object("u1", VS_NAME, on(ORIGINAL, true))));
        catalog.add(PathGoldenAccess.panHttpsOnlyWithSourceNat("dev-b02"));

        PathResult result = PathEngine.analyze(graph, new PathPolicyBinder(catalog).forQuery(NOW),
                PathQuery.of("198.51.100.20", "203.0.113.200", "tcp", 443), NOW);

        assertEquals(PathReasons.ALLOWED, result.verdict(), result.reason());
        List<PathResult.Hop> hops = new ArrayList<>(result.branches().get(0).hops());
        assertTrue(hops.get(0).notes().containsAll(List.of(PathReasons.POLICY_TIED_BY_VIRTUAL_SYSTEM_NAME,
                PathReasons.POLICY_INSTALLED_ONE_OF_SEVERAL)), hops.get(0).notes().toString());
        assertEquals(Optional.of(LIST_READ), hops.get(0).installedListCollectedAt());
        assertFalse(hops.get(1).notes().contains(PathReasons.POLICY_INSTALLED_ONE_OF_SEVERAL));
        assertEquals(Optional.empty(), hops.get(1).installedListCollectedAt());
        String body = PathResultView.body(result).toString();
        assertTrue(body.contains("policy_installed_list_collected_at=" + LIST_READ), body);
    }
}
