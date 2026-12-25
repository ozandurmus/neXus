package com.securityexpert.nexus.ui2.service.report;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.accesspath.sourcereach.SourceReachInput;
import com.securityexpert.nexus.ui2.persistence.device.inventory.ClusterMemberRun;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;

/** When the members' inventory bounds a cluster object, and when it stays unknown. */
class SourceReachClusterBoundsTest {

    private static final Instant NOW = Instant.parse("2026-12-26T12:00:00Z");
    private static final Instant FRESH = Instant.parse("2026-12-25T23:00:00Z");

    private static ClusterMemberRun.Context context(String id, String own, String... virtual) {
        List<String> all = new ArrayList<>(List.of(virtual));
        all.add(own);
        return new ClusterMemberRun.Context(id, List.of(virtual), all);
    }

    private static ClusterMemberRun member(String id, String own, String... virtual) {
        return new ClusterMemberRun(id, FRESH, false, List.of(context("physical", own, virtual)));
    }

    private static PolicySnapshot.PolicyObject object(String id, String... values) {
        return new PolicySnapshot.PolicyObject(id, id, "gateway", List.of(), List.of(values), "RESOLVED");
    }

    private static PolicySnapshot snapshot(String vendor, PolicySnapshot.PolicyObject... objects) {
        Map<String, PolicySnapshot.PolicyObject> map = new LinkedHashMap<>();
        for (var object : objects) map.put(object.id(), object);
        return new PolicySnapshot(new PolicySnapshot.Metadata("p1", "source", "source", vendor, "container", "container",
                "FW-TANGO-04", "2026-12-26T00:00:00Z", "", List.of()), List.of(), map, List.of());
    }

    private static Map<String, SourceReachInput.MemberBound> of(ClusterMemberRun... runs) {
        return new SourceReachClusterBounds(() -> List.of(runs), NOW)
                .of(snapshot("CP", object("cluster", "ipv4-address: 192.0.2.1")));
    }

    private static final ClusterMemberRun ONE = member("dev-1", "192.0.2.2/24", "192.0.2.1", "198.51.100.1");
    private static final ClusterMemberRun TWO = member("dev-2", "192.0.2.3", "192.0.2.1/24", "198.51.100.1/24");

    @Test
    void twoFreshMembersWithTheSameVirtualAddressesBoundTheObject() {
        var older = new ClusterMemberRun("dev-2", Instant.parse("2026-12-24T13:00:00Z"), false, TWO.contexts());

        var bound = of(ONE, older, member("dev-9", "203.0.113.9", "203.0.113.1")).get("cluster");

        assertEquals(List.of("192.0.2.1", "198.51.100.1", "192.0.2.2", "192.0.2.3"), bound.addresses());
        assertEquals(LocalDate.parse("2026-12-24"), bound.readOn(), "the oldest run names the day");
    }

    @Test
    void anythingElseStaysUnknown() {
        assertTrue(of().isEmpty(), "a management server: no device reports its address");
        assertTrue(of(ONE).isEmpty(), "one member only");
        assertTrue(of(ONE, new ClusterMemberRun("dev-2", NOW.minus(Duration.ofHours(49)), false, TWO.contexts())).isEmpty(),
                "stale run");
        assertTrue(of(ONE, member("dev-2", "192.0.2.3", "192.0.2.1")).isEmpty(), "unequal lists");
        assertTrue(of(ONE, new ClusterMemberRun("dev-2", FRESH, true, TWO.contexts())).isEmpty(), "reads not collected");
        assertTrue(of(ONE, member("dev-2", "not-an-address", "192.0.2.1", "198.51.100.1")).isEmpty(), "unreadable address");
        assertTrue(of(ONE, new ClusterMemberRun("dev-2", FRESH, false, List.of(
                context("physical", "192.0.2.3", "192.0.2.1", "198.51.100.1"),
                context("2", "203.0.113.3", "192.0.2.1")))).isEmpty(), "two contexts hold the address");
    }

    @Test
    void aVirtualSystemsContextAloneCounts() {
        List<ClusterMemberRun.Context> first = List.of(context("physical", "203.0.113.2", "203.0.113.1"),
                context("2", "192.0.2.2", "192.0.2.1"));
        List<ClusterMemberRun.Context> second = List.of(context("physical", "203.0.113.3", "203.0.113.1"),
                context("2", "192.0.2.3", "192.0.2.1"));

        var bound = of(new ClusterMemberRun("dev-1", FRESH, false, first),
                new ClusterMemberRun("dev-2", FRESH, false, second)).get("cluster");

        assertEquals(List.of("192.0.2.1", "192.0.2.2", "192.0.2.3"), bound.addresses());
    }

    @Test
    void onlyIncompleteCheckPointGatewayObjectsAreAskedAndTheRunsAreReadOnce() {
        AtomicInteger reads = new AtomicInteger();
        var bounds = new SourceReachClusterBounds(() -> {
            reads.incrementAndGet();
            return List.of(ONE, TWO);
        }, NOW);
        var complete = object("complete", "ipv4-address: 192.0.2.1", "gateway-ipv4: 192.0.2.1",
                "gateway-addresses: complete");
        var withMembers = new PolicySnapshot.PolicyObject("grouped", "grouped", "gateway", List.of("complete"),
                List.of("ipv4-address: 192.0.2.1"), "RESOLVED");

        assertTrue(bounds.of(snapshot("CP", complete, withMembers)).isEmpty());
        assertTrue(bounds.of(snapshot("PAN", object("cluster", "ipv4-address: 192.0.2.1"))).isEmpty());
        assertEquals(0, reads.get());
        assertEquals(Set.of("a", "b"), bounds.of(snapshot("CP", object("a", "ipv4-address: 192.0.2.1"),
                object("b", "ipv4-address: 198.51.100.1"))).keySet());
        bounds.of(snapshot("CP", object("c", "ipv4-address: 192.0.2.1")));
        assertEquals(1, reads.get());
    }
}
