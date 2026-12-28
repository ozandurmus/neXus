package com.securityexpert.nexus.ui2.service.pathanalysis.engine;

import static com.securityexpert.nexus.ui2.service.pathanalysis.engine.PathFixtures.*;
import static com.securityexpert.nexus.ui2.service.pathanalysis.engine.PathReasons.*;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;

import org.junit.jupiter.api.Test;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.service.pathanalysis.query.PathResultView;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyGraph;

/**
 * Both sites hold the same address (PO record 2026-12-28). Synthetic estate, documentation addresses only:
 * FW-TANGO-04 (clients 198.51.100.0/24) -- 192.0.2.0/29 -- FW-BRAVO-02 and its passive-site twin, which hold the same
 * addresses (next hop 192.0.2.3, servers 203.0.113.0/24).
 */
class PathEnginePassiveSiteTest {

    private static final PathQuery TO_SERVER = PathQuery.of("198.51.100.20", "203.0.113.10", "tcp", 443);
    private static final PathQuery FROM_SERVER = PathQuery.of("203.0.113.10", "198.51.100.20", "tcp", 443);

    @Test
    void aNextHopHeldByBothSitesGoesToTheMainSiteWithTheAssumptionThereAndOnTheReply() {
        TopologyGraph g = network(twin("dev-b02", "FW-BRAVO-02"), twin("dev-odm", "FW-BRAVO-02-ODM"));
        PathResult r = run(g.withPassiveSite(Set.of("odm")), TO_SERVER);
        PathResult.Branch branch = r.branches().get(0);
        assertEquals(List.of("dev-t04", "dev-b02"), devices(g, branch), branch.termination());
        assertTrue(branch.hops().get(0).caveats().contains(PASSIVE_SITE_HOLDER_LEFT_OUT));
        assertTrue(r.caveats().contains(PASSIVE_SITE_HOLDER_LEFT_OUT));
        assertEquals("DELIVERED", branch.termination());
        assertEquals(PathReasons.SYMMETRIC, branch.returnPath().status());
        assertEquals(1, branch.returnPath().branches().size());
        assertEquals(ALLOWED, r.verdict());
        assertFalse(r.plain());
        // What draws the map is not touched: the address is still held by two units there.
        assertInstanceOf(TopologyGraph.NextHop.Ambiguous.class, g.withPassiveSite(Set.of("odm"))
                .resolveNextHop(node(g, "FW-TANGO-04").nodeId(), java.util.Optional.of("eth2"), "192.0.2.3"));
    }

    @Test
    void twoMainHoldersBesideAPassiveOneStayAmbiguous() {
        TopologyGraph g = network(twin("dev-b02", "FW-BRAVO-02"), twin("dev-j06", "FW-JULIET-06"),
                twin("dev-odm", "FW-BRAVO-02-ODM")).withPassiveSite(Set.of("odm"));
        PathResult r = run(g, TO_SERVER);
        assertEquals(NEXT_HOP_AMBIGUOUS, r.branches().get(0).termination());
        assertTrue(r.caveats().contains(PASSIVE_SITE_HOLDER_LEFT_OUT));
        assertEquals(UNKNOWN, r.verdict());
    }

    @Test
    void aPassiveHolderAloneIsUsedAsToday() {
        TopologyGraph g = network(twin("dev-odm", "FW-BRAVO-02-ODM"));
        PathResult r = run(g.withPassiveSite(Set.of("odm")), TO_SERVER);
        assertEquals(List.of("dev-t04", "dev-odm"), devices(g, r.branches().get(0)));
        assertFalse(r.caveats().contains(PASSIVE_SITE_HOLDER_LEFT_OUT));
        assertEquals(PathResultView.body(run(g, TO_SERVER)), PathResultView.body(r));
    }

    @Test
    void theStartHeldByBothSitesIsTheMainSite() {
        TopologyGraph g = network(twin("dev-b02", "FW-BRAVO-02"), twin("dev-odm", "FW-BRAVO-02-ODM"));
        PathResult before = run(g, FROM_SERVER);
        assertEquals(2, before.ingress().candidates().size());
        PathResult r = run(g.withPassiveSite(Set.of("odm")), FROM_SERVER);
        assertEquals("RESOLVED", r.ingress().status());
        assertEquals(1, r.ingress().candidates().size());
        assertEquals(List.of("dev-b02", "dev-t04"), devices(g, r.branches().get(0)));
        assertTrue(r.caveats().contains(PASSIVE_SITE_HOLDER_LEFT_OUT));
        assertEquals(ALLOWED, r.verdict());
    }

    @Test
    void twoMainStartsBesideAPassiveOneAreBothTracedAndAPassiveStartAloneStays() {
        TopologyGraph three = network(twin("dev-b02", "FW-BRAVO-02"), twin("dev-j06", "FW-JULIET-06"),
                twin("dev-odm", "FW-BRAVO-02-ODM"));
        PathResult r = run(three.withPassiveSite(Set.of("odm")), FROM_SERVER);
        assertEquals(2, r.ingress().candidates().size());
        assertTrue(r.caveats().contains(PASSIVE_SITE_HOLDER_LEFT_OUT));

        TopologyGraph alone = network(twin("dev-odm", "FW-BRAVO-02-ODM"));
        assertEquals(PathResultView.body(run(alone, FROM_SERVER)),
                PathResultView.body(run(alone.withPassiveSite(Set.of("odm")), FROM_SERVER)));
    }

    @Test
    void aWalkAlreadyOnThePassiveSiteKeepsEveryHolder() {
        TopologyGraph g = networkFrom("FW-TANGO-04-ODM", twin("dev-b02", "FW-BRAVO-02"), twin("dev-odm", "FW-BRAVO-02-ODM"));
        PathResult r = run(g.withPassiveSite(Set.of("odm")), TO_SERVER);
        assertEquals(NEXT_HOP_AMBIGUOUS, r.branches().get(0).termination());
        assertFalse(r.caveats().contains(PASSIVE_SITE_HOLDER_LEFT_OUT));
    }

    @Test
    void aNameWithThePartInsideALongerWordAndNoNamePartsAnswerAsBefore() {
        TopologyGraph longer = network(twin("dev-b02", "FW-BRAVO-02"), twin("dev-odm", "FW-MODMAIN-02"));
        PathResult r = run(longer.withPassiveSite(Set.of("odm")), TO_SERVER);
        assertEquals(NEXT_HOP_AMBIGUOUS, r.branches().get(0).termination());
        assertEquals(PathResultView.body(run(longer, TO_SERVER)), PathResultView.body(r));

        TopologyGraph both = network(twin("dev-b02", "FW-BRAVO-02"), twin("dev-odm", "FW-BRAVO-02-ODM"));
        for (PathQuery query : List.of(TO_SERVER, FROM_SERVER)) {
            assertEquals(PathResultView.body(run(both, query)),
                    PathResultView.body(run(both.withPassiveSite(Set.of()), query)));
        }
    }

    // ---- estate --------------------------------------------------------------------------------------------------

    private static TopologyGraph network(String... twins) {
        return networkFrom("FW-TANGO-04", twins);
    }

    private static TopologyGraph networkFrom(String clientName, String... twins) {
        List<String> devices = new ArrayList<>();
        devices.add("""
                {"device_id": "dev-t04", "vendor": "check_point", "hostname": "%s",
                 "run": {"run_id": "run-t04", "collected_at": "2026-11-04T06:00:00Z", "contexts": [{"context": "physical",
                   "interfaces": [
                     {"name": "eth1", "addresses": [{"address": "198.51.100.1/24", "role": "member"}]},
                     {"name": "eth2", "addresses": [{"address": "192.0.2.1/29", "role": "member"}]}],
                   "routes": [
                     {"destination": "198.51.100.0/24", "interface": "eth1", "protocol": "kernel", "kind": "CONNECTED", "active": true},
                     {"destination": "192.0.2.0/29", "interface": "eth2", "protocol": "kernel", "kind": "CONNECTED", "active": true},
                     {"destination": "203.0.113.0/24", "next_hop": "192.0.2.3", "interface": "eth2", "protocol": "static", "kind": "IP", "active": true}]}]}}
                """.formatted(clientName));
        devices.addAll(List.of(twins));
        try {
            return graph(new ObjectMapper().readTree("{\"devices\": [" + String.join(",", devices) + "]}"));
        } catch (java.io.IOException e) {
            throw new java.io.UncheckedIOException(e);
        }
    }

    private static String twin(String id, String name) {
        return """
                {"device_id": "%s", "vendor": "check_point", "hostname": "%s",
                 "run": {"run_id": "run-%s", "collected_at": "2026-11-04T06:00:00Z", "contexts": [{"context": "physical",
                   "interfaces": [
                     {"name": "eth1", "addresses": [{"address": "192.0.2.3/29", "role": "member"}]},
                     {"name": "eth2", "addresses": [{"address": "203.0.113.1/24", "role": "member"}]}],
                   "routes": [
                     {"destination": "192.0.2.0/29", "interface": "eth1", "protocol": "kernel", "kind": "CONNECTED", "active": true},
                     {"destination": "203.0.113.0/24", "interface": "eth2", "protocol": "kernel", "kind": "CONNECTED", "active": true},
                     {"destination": "198.51.100.0/24", "next_hop": "192.0.2.1", "interface": "eth1", "protocol": "static", "kind": "IP", "active": true}]}]}}
                """.formatted(id, name, id);
    }

    private static PathResult run(TopologyGraph g, PathQuery query) {
        Policies policies = new Policies();
        for (String device : List.of("dev-t04", "dev-b02", "dev-j06", "dev-odm")) {
            policies.bind(device, checkPoint(List.of(cpAccess("r1", 1, "any", "any", "any", "Accept")), List.of(), device),
                    cpDevice(device));
        }
        return PathEngine.analyze(g, policies, query, COMPUTED_AT);
    }

    private static List<String> devices(TopologyGraph g, PathResult.Branch branch) {
        return branch.hops().stream().map(h -> g.node(h.nodeId()).orElseThrow().members().get(0).deviceId()).toList();
    }
}
