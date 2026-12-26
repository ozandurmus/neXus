package com.securityexpert.nexus.ui2.service.policy;

import static com.securityexpert.nexus.ui2.policy.PolicySnapshot.*;
import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneTest.*;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.device.inventory.ClusterMemberRun;
import com.securityexpert.nexus.ui2.persistence.device.inventory.DeviceInventoryRepository;
import com.securityexpert.nexus.ui2.policy.PolicySchedule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import java.time.Duration;
import java.time.Instant;
import java.util.*;
import org.junit.jupiter.api.Test;

/**
 * A0 amendment section G1 second source in the policy readers: a cluster object bounded by its members' addresses passes a
 * rule over for other traffic and never matches or covers. Documentation addresses and masked names only.
 */
class ClusterMemberBoundReadersTest {
    private static final Instant FRESH = NOW.minus(Duration.ofHours(1));
    private static final String VIRTUAL = "192.0.2.1", MEMBER = "192.0.2.3";

    private static ClusterMemberRun member(String id, String own, Instant at, String... virtual) {
        List<String> all = new ArrayList<>(List.of(virtual));
        all.add(own);
        return new ClusterMemberRun(id, at, false, List.of(new ClusterMemberRun.Context("physical", List.of(virtual), all)));
    }

    private static final ClusterMemberRun ONE = member("dev-1", "192.0.2.2", FRESH, VIRTUAL);
    private static final ClusterMemberRun TWO = member("dev-2", MEMBER, FRESH, VIRTUAL);
    /** One member only, a stale run, unequal virtual address lists. */
    private static final List<List<ClusterMemberRun>> NO_BOUND = List.of(List.of(ONE),
            List.of(ONE, member("dev-2", MEMBER, NOW.minus(Duration.ofHours(49)), VIRTUAL)),
            List.of(ONE, member("dev-2", MEMBER, FRESH, VIRTUAL, "198.51.100.1")));

    private static Map<String, PolicyObject> clusterObjects() {
        var objects = PolicyHygienePartialPriorTest.partialObjects();
        objects.put("cluster", new PolicyObject("cluster", "CLS-ROMEO-01", "gateway", List.of(), List.of("ipv4-address: " + VIRTUAL), "RESOLVED"));
        objects.put("member-host", object("member-host", "host", "ipv4-address: " + MEMBER));
        objects.put("virtual-host", object("virtual-host", "host", "ipv4-address: " + VIRTUAL));
        objects.put("wide", object("wide", "network", "ip-netmask: 192.0.2.0/24"));
        objects.put("far", object("far", "host", "ipv4-address: 203.0.113.7"));
        return objects;
    }

    private static PolicySnapshot policy(Rule... rules) {
        var base = sections("CP", cpSection("s1", null, rules));
        return new PolicySnapshot(base.metadata(), base.sections(), clusterObjects());
    }

    private static Rule stealth() {
        return PolicyHygienePartialPriorTest.cp("r1", 1, "Drop", "any", "cluster", "any");
    }

    private static Rule later(String source, String destination) {
        return PolicyHygienePartialPriorTest.cp("r2", 2, "Accept", source, destination, "any");
    }

    private static Map<String, ClusterMemberBounds.Bound> bounds(PolicySnapshot snapshot, List<ClusterMemberRun> runs) {
        return new ClusterMemberBounds(() -> runs, NOW).of(snapshot);
    }

    private static PolicyHygiene.Assessment shadow(PolicySnapshot snapshot, Map<String, ClusterMemberBounds.Bound> bounds) {
        return PolicyHygiene.analyze(snapshot, 90, NOW, 250000, snapshot.objects(), ZoneUniverse.UNKNOWN,
                PolicySchedule.DEFAULT_EXPIRING_HORIZON, bounds).rules().get("r2");
    }

    private static Set<String> findingsBesidesUnknown(PolicyHygiene.Assessment assessment) {
        return assessment.findings().stream().map(f -> f.findingClass()).filter(c -> !c.equals("unknown"))
                .collect(java.util.stream.Collectors.toSet());
    }

    @Test void shadowingPassesTheStealthRuleOverForOtherTraffic() {
        var snapshot = policy(stealth(), later("any", "far"));
        var bounds = bounds(snapshot, List.of(ONE, TWO));
        assertEquals("NOT_SHADOWED", shadow(snapshot, bounds).shadowStatus());
        assertEquals(findingsBesidesUnknown(shadow(snapshot, Map.of())), findingsBesidesUnknown(shadow(snapshot, bounds)));
        for (var runs : NO_BOUND) {
            var kept = shadow(snapshot, bounds(snapshot, runs));
            assertEquals("UNKNOWN", kept.shadowStatus());
            assertEquals(PolicyHygiene.EARLIER_UNSUPPORTED, kept.shadowReason());
        }
    }

    @Test void shadowingStaysUnknownAtTheClusterAddressesAndTheBoundNeverCovers() {
        for (String destination : List.of("virtual-host", "member-host", "cluster")) {
            var snapshot = policy(stealth(), later("any", destination));
            var result = shadow(snapshot, bounds(snapshot, List.of(ONE, TWO)));
            assertEquals("UNKNOWN", result.shadowStatus(), destination);
            assertNull(result.coveringRuleId(), destination);
            assertEquals(findingsBesidesUnknown(shadow(snapshot, Map.of())), findingsBesidesUnknown(result), destination);
        }
        // A later rule wider than the bound cannot be covered by it: existing non-containment, never a shadow.
        var wider = policy(stealth(), later("any", "wide"));
        var notCovered = shadow(wider, bounds(wider, List.of(ONE, TWO)));
        assertEquals("NOT_SHADOWED", notCovered.shadowStatus());
        assertNull(notCovered.coveringRuleId());
        assertEquals(findingsBesidesUnknown(shadow(wider, Map.of())), findingsBesidesUnknown(notCovered));
        var covered = policy(PolicyHygienePartialPriorTest.cp("r1", 1, "Accept", "any", "any", "any"), later("any", "cluster"));
        var result = shadow(covered, bounds(covered, List.of(ONE, TWO)));
        assertEquals("UNKNOWN", result.shadowStatus());
        assertNull(result.coveringRuleId());
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> lookup(PolicySnapshot snapshot, String destination, Map<String, ClusterMemberBounds.Bound> bounds) {
        return PolicyLookup.evaluate(snapshot, new PolicyLookup.Query("198.51.100.8", destination, "tcp/443", null, null, null, null),
                250000, NOW, null, PolicySchedule.DEFAULT_EXPIRING_HORIZON, bounds).body();
    }

    @Test void theLookupPassesTheStealthRuleOverOnlyOutsideTheClusterAddresses() {
        var snapshot = policy(stealth(), later("any", "any"));
        var bounds = bounds(snapshot, List.of(ONE, TWO));
        assertEquals("ALLOWED", lookup(snapshot, "203.0.113.7", bounds).get("verdict"));
        for (String destination : List.of(VIRTUAL, MEMBER, "192.0.2.0/24")) {
            var body = lookup(snapshot, destination, bounds);
            assertEquals("UNKNOWN", body.get("verdict"), destination);
            assertTrue(body.toString().contains(PolicyHygiene.GATEWAY_ADDRESSES_NOT_COMPLETE), destination);
        }
        for (var runs : NO_BOUND) assertEquals("UNKNOWN", lookup(snapshot, "203.0.113.7", bounds(snapshot, runs)).get("verdict"));
    }

    @Test void theOtherOrderedLayerCheckPassesTheStealthRuleOver() {
        var other = PolicyHygienePartialPriorTest.cp("r3", 1, "Accept", "any", "any", "any");
        var beta = new Rule(other.id(), other.uuid(), 1, other.name(), true, other.source(), other.destination(), other.service(),
                other.application(), other.action(), other.log(), other.comment(),
                Map.of("time", List.of("any"), "install-on", List.of("any"), "layer-name", List.of("LAYER-BRAVO")));
        var base = sections("CP", cpSection("s1", null, stealth(), later("any", "any")), cpSection("s2", null, beta));
        var snapshot = new PolicySnapshot(base.metadata(), base.sections(), clusterObjects());
        var bounded = ZoneMatrixOrderedLayerLookup.build(snapshot, new LinkedHashSet<>(List.of(0, 1)), bounds(snapshot, List.of(ONE, TWO)));
        var plain = ZoneMatrixOrderedLayerLookup.build(snapshot, new LinkedHashSet<>(List.of(0, 1)), Map.of());
        long source = PolicyRuleQuery.interval("198.51.100.8")[0];
        assertEquals(ZoneMatrixPolicyBridge.OtherLayersVerdict.ALL_ALLOWED, bounded.check(1, List.of(), Set.of(), false,
                source, PolicyRuleQuery.interval("203.0.113.7")[0], "tcp/443"));
        assertEquals(ZoneMatrixPolicyBridge.OtherLayersVerdict.UNKNOWN, bounded.check(1, List.of(), Set.of(), false,
                source, PolicyRuleQuery.interval(VIRTUAL)[0], "tcp/443"));
        assertEquals(ZoneMatrixPolicyBridge.OtherLayersVerdict.UNKNOWN, plain.check(1, List.of(), Set.of(), false,
                source, PolicyRuleQuery.interval("203.0.113.7")[0], "tcp/443"));
    }

    @Test void theZoneMatrixCellIsAnUpperBoundOnly() {
        var snapshot = policy(PolicyHygienePartialPriorTest.cp("r1", 1, "Accept", "any", "cluster", "any"));
        var cell = ZoneMatrixPolicyBridge.prepare(snapshot, NOW, bounds(snapshot, List.of(ONE, TWO))).ruleBounds().get("r1").destination();
        long first = PolicyRuleQuery.interval(VIRTUAL)[0];
        assertEquals(List.of(new ZoneMatrixPolicyBridge.IpRange(first, first + 2)), cell.upperIpv4());
        assertTrue(cell.lowerIpv4().isEmpty() && cell.explicitIpv4().isEmpty() && cell.hasIpv6());
        assertEquals(PolicyHygiene.GATEWAY_ADDRESSES_NOT_COMPLETE, cell.notEvaluableReason());
        for (var runs : NO_BOUND) {
            var kept = ZoneMatrixPolicyBridge.prepare(snapshot, NOW, bounds(snapshot, runs)).ruleBounds().get("r1").destination();
            assertTrue(kept.upperIpv4().isEmpty());
            assertEquals(PolicyHygiene.GATEWAY_ADDRESSES_NOT_COMPLETE, kept.notEvaluableReason());
        }
    }

    @Test void thePolicyServiceReadsTheRunsOncePerAnalysisAndAFailedReadGivesNoBound() {
        var service = new PolicyQueryService(mock(TransactionBoundary.class), new ObjectMapper(), new TopologyNamePseudonymizer(new byte[32]));
        var inventory = mock(DeviceInventoryRepository.class);
        Instant now = Instant.now().minus(Duration.ofHours(1));
        when(inventory.findClusterMemberRuns()).thenReturn(List.of(member("dev-1", "192.0.2.2", now, VIRTUAL, "198.51.100.1"),
                member("dev-2", MEMBER, now, VIRTUAL, "198.51.100.1")));
        service.setDeviceInventory(inventory);
        var objects = clusterObjects();
        objects.put("cluster-2", new PolicyObject("cluster-2", "CLS-ROMEO-02", "gateway", List.of(), List.of("ipv4-address: 198.51.100.1"), "RESOLVED"));
        var base = sections("CP", cpSection("s1", null, stealth()));
        var snapshot = new PolicySnapshot(base.metadata(), base.sections(), objects);
        assertEquals(Set.of("cluster", "cluster-2"), service.memberBounds(snapshot).keySet());
        verify(inventory, times(1)).findClusterMemberRuns();

        when(inventory.findClusterMemberRuns()).thenThrow(new IllegalStateException());
        assertTrue(service.memberBounds(snapshot).isEmpty());
    }
}
