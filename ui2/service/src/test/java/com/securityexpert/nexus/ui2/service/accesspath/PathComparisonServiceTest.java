package com.securityexpert.nexus.ui2.service.accesspath;

import static com.securityexpert.nexus.ui2.service.accesspath.PathCheckFixtures.BEHIND_SWITCH;
import static com.securityexpert.nexus.ui2.service.accesspath.PathCheckFixtures.CLIENT;
import static com.securityexpert.nexus.ui2.service.accesspath.PathCheckFixtures.SERVER;
import static com.securityexpert.nexus.ui2.service.accesspath.PathCheckFixtures.B02;
import static com.securityexpert.nexus.ui2.service.accesspath.PathCheckFixtures.T04;
import static com.securityexpert.nexus.ui2.service.accesspath.PathCheckFixtures.bothPermit;
import static com.securityexpert.nexus.ui2.service.accesspath.PathCheckFixtures.pair;
import static com.securityexpert.nexus.ui2.service.accesspath.PathCheckFixtures.route;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.function.Function;

import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.accesspath.AccessPathStore;
import com.securityexpert.nexus.ui2.persistence.accesspath.PathComparisonStore;
import com.securityexpert.nexus.ui2.platform.AuthzOutcome;
import com.securityexpert.nexus.ui2.service.pathanalysis.query.PathFirewallRules;
import com.securityexpert.nexus.ui2.service.pathanalysis.engine.PathEngine;
import com.securityexpert.nexus.ui2.service.pathanalysis.engine.PathQuery;
import com.securityexpert.nexus.ui2.service.pathanalysis.engine.PathResult;
import com.securityexpert.nexus.ui2.service.pathanalysis.query.PathPolicyBinder;
import com.securityexpert.nexus.ui2.service.pathanalysis.query.PathQueryService;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyGraph;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;
import com.securityexpert.nexus.ui2.service.security.RbacEvaluator;

/** A whole comparison run over synthetic stored pairs: summary, two runs compared, masking and the refusals. */
class PathComparisonServiceTest {

    private static final String RUN = "run-synthetic";
    /** Our own hostnames of the two firewalls: synthetic, and not pseudonym shaped so the masked view must change them. */
    private static final String HOST_T04 = "synthetic-edge-alpha";
    private static final String HOST_B02 = "synthetic-edge-bravo";
    private static final String HOST_SWITCH = "synthetic-core-charlie";
    private static final String HOST_FABRIC = "synthetic-apic-delta";

    private final TopologyGraph graph = PathCheckFixtures.graph();
    private final AccessPathStore runs = mock(AccessPathStore.class);
    private final Memory store = new Memory();
    private Map<String, List<NextHopKnowledge.Holder>> holding = Map.of();

    private PathComparisonService service(Function<PathQueryService.Request, PathQueryService.Outcome> query,
            Optional<TopologyGraph> held) {
        Map<String, String> names = Map.of("dev-t04", HOST_T04, "dev-b02", HOST_B02, "dev-sw",
                HOST_SWITCH, "dev-apic", HOST_FABRIC);
        return new PathComparisonService(runs, store, query, () -> held, new PathFirewallRules(PathCheckFixtures.catalog()),
                id -> Optional.ofNullable(names.get(id)), addresses -> holding, new TopologyNamePseudonymizer(new byte[32]),
                new SubnetPreservingIpMasker(new byte[32]));
    }

    private PathComparisonService service() {
        return service(request -> new PathQueryService.Computed(
                PathCheckFixtures.path(graph, request.source(), request.destination()), Map.of()), Optional.of(graph));
    }

    private void stored(String state, List<AccessPathStore.Pair> pairs) {
        when(runs.run(RUN)).thenReturn(Optional.of(new AccessPathStore.Run(RUN, "query-synthetic", "TUFIN", state, null,
                "lines", Instant.EPOCH, Instant.EPOCH, false, pairs.size(), pairs.size(), 0, Map.of(), 0, 0, null, null)));
        when(runs.pairs(anyString(), anyInt(), anyInt())).thenReturn(pairs);
        store.pairs = pairs;
    }

    private static List<AccessPathStore.Pair> baseline(String firstVerdict) {
        return List.of(
                pair(1, CLIENT, SERVER, firstVerdict, route(T04, B02), bothPermit()),
                pair(2, CLIENT, BEHIND_SWITCH, "OPEN_ROUTE", route(T04), List.of()),
                new AccessPathStore.Pair(3, CLIENT, SERVER, "any", "DONE", null, "OPEN_ROUTE", PathCheckFixtures.ANSWERED,
                        route(T04, B02), 0, 0, 0, List.of()),
                new AccessPathStore.Pair(4, CLIENT, SERVER, "tcp:443", "PENDING", null, null, null, null, 0, 0, 0, List.of()),
                pair(5, "198.51.100.010", SERVER, "OPEN_ROUTE", route(), List.of()));
    }

    private static String json(Object value) {
        try {
            return new ObjectMapper().writeValueAsString(value);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException(e);
        }
    }

    @SuppressWarnings("unchecked")
    private static <T> T at(Map<String, Object> body, String... path) {
        Object value = body;
        for (String key : path) value = ((Map<String, Object>) value).get(key);
        return (T) value;
    }

    @Test
    void theSummaryComesFirstAndCountsEachOutcomeAndReason() {
        stored("DONE", baseline("OPEN_ROUTE"));
        Map<String, Object> body = service().compare("operator", RUN, false);

        assertEquals(List.of("comparisonId", "runId", "createdAt", "notCompared", "summary", "changes", "pairs"),
                List.copyOf(body.keySet()));
        assertEquals(List.of("L2_HOP_PLACEMENT", "L4_TRANSLATION"), body.get("notCompared"));
        assertEquals(Map.of("MATCH", 1, "MISMATCH", 0, "OVERWATCH_UNDECIDED", 1, "TUFIN_UNDECIDED", 0, "NOT_EVALUABLE", 3),
                at(body, "summary", "outcomes"));
        assertEquals(Map.of("SERVICE_ANY_NOT_COMPARABLE", 1, "TUFIN_NOT_ASKED", 1, "FLOW_NOT_QUERYABLE", 1),
                at(body, "summary", "reasons", "NOT_EVALUABLE"));
        assertEquals(Map.of("count", 1, "of", 5), at(body, "summary", "bothDecided"));
        assertEquals(Map.of("count", 1, "of", 1), at(body, "summary", "sameVerdictWhereBothDecide"));
        assertEquals((Object) 1, at(body, "summary", "stoppedBeforeAnUnreadDevice"));
        assertNull(body.get("changes"));
        assertTrue(json(body).contains("\"lastFirewall\":\"" + HOST_T04 + "\""));
    }

    @Test
    void twoRunsShowWhichPairsChanged() {
        stored("DONE", baseline("OPEN_ROUTE"));
        service().compare("operator", RUN, false);
        stored("DONE", baseline("BLOCKED"));
        Map<String, Object> body = service().compare("operator", RUN, false);

        assertEquals((Object) 1, at(body, "changes", "changedPairs"));
        assertEquals((Object) 1, at(body, "changes", "matchToMismatch"));
        // Pairs 1 and 4 are the same flow on two lines: each is matched with its own earlier row.
        assertEquals((Object) 0, at(body, "changes", "pairsNotInTheEarlierOne"));
        assertEquals((Object) 0, at(body, "changes", "earlierPairsNotInThisOne"));
        List<Map<String, Object>> changed = at(body, "changes", "changed");
        assertEquals(1, changed.get(0).get("pairNo"));
        assertEquals(Map.of("outcome", "MISMATCH", "reason", "VERDICT_DIFFERS"), changed.get(0).get("is"));
    }

    @Test
    void aiviewStartsAComparisonAndItsAnswerIsMasked() {
        // PO 2026-12-25: the start is open to aiview; the answer is projected like the read of a comparison.
        stored("DONE", baseline("OPEN_ROUTE"));
        var rbac = mock(RbacEvaluator.class);
        when(rbac.evaluateAny(anyString(), any(), any())).thenReturn(new RbacEvaluator.Decision(AuthzOutcome.PERMITTED,
                Optional.empty(), Optional.empty(), Optional.empty()));
        var controller = new PathComparisonController(service(), new ActionRegistry(false), rbac);
        var request = new MockHttpServletRequest();
        request.setAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE, "synthetic-actor");
        request.setAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE, true);

        var response = controller.compare(RUN, request);

        assertEquals(200, response.getStatusCode().value());
        assertTrue(response.getBody().masked());
        String body = json(response.getBody().body());
        for (String raw : List.of(CLIENT, SERVER, BEHIND_SWITCH, HOST_T04, HOST_B02)) {
            assertFalse(body.contains(raw), raw);
        }
        assertTrue(body.contains("dev-t04"), "the opaque device reference stays");
    }

    @Test
    void theMaskedViewHasNoAddressAndNoHostname() {
        stored("DONE", baseline("BLOCKED"));
        service().compare("operator", RUN, false);
        service().compare("operator", RUN, false);
        String id = store.comparisons(10).get(0).comparisonId();
        String masked = json(service().comparison(id, true)) + json(service().list(true));

        for (String raw : List.of(CLIENT, SERVER, BEHIND_SWITCH, HOST_T04, HOST_B02, "synthetic query name")) {
            assertFalse(masked.contains(raw), raw);
        }
        assertTrue(masked.contains("dev-t04"), "the opaque device reference stays");
        assertTrue(masked.contains("OVERWATCH_UNDECIDED"));
    }

    /**
     * The client network served by two start candidates: FW-TANGO-04, whose branch stops at a switch, and a fabric VRF,
     * whose branch stops at itself. The switch and fabric hops are made from a real hop of the engine.
     */
    private PathResult ambiguousStart(String source, String destination) {
        PathResult real = PathCheckFixtures.path(graph, source, destination);
        PathResult.Branch firewallBranch = real.branches().get(0);
        PathResult.Hop template = firewallBranch.hops().get(0);
        PathResult.Hop fabricHop = hop(template, "tn-fabric", "FABRIC_VRF", "dev-apic");
        List<PathResult.Branch> branches = List.of(
                branch(firewallBranch, "b1", "ROUTE_NOT_IN_TABLE", List.of(template,
                        hop(template, "tn-switch", "ROUTER", "dev-sw"))),
                branch(firewallBranch, "b2", "NO_ROUTE", List.of(fabricHop)));
        var ingress = new PathResult.Ingress("INFERRED", "AMBIGUOUS_INGRESS",
                List.of(new PathResult.IngressCandidate(template.nodeId(), Optional.empty(), Optional.empty()),
                        new PathResult.IngressCandidate("tn-fabric", Optional.empty(), Optional.empty())));
        return new PathResult(real.query(), real.topologySnapshotId(), real.computedAt(), "UNKNOWN", "AMBIGUOUS_INGRESS",
                false, List.of(), List.of(), ingress, branches, false, false, Optional.empty(), real.executiveSummary(),
                real.limitations());
    }

    private static PathResult.Branch branch(PathResult.Branch like, String id, String reason, List<PathResult.Hop> hops) {
        return new PathResult.Branch(id, "UNKNOWN", reason, reason, hops, like.returnPath(), List.of(), List.of(),
                Optional.empty());
    }

    private static PathResult.Hop hop(PathResult.Hop like, String nodeId, String kind, String deviceId) {
        return new PathResult.Hop(like.index(), nodeId, kind, like.vendor(), "physical", Optional.empty(),
                Optional.of(deviceId), like.ingress(), like.egress(), like.packetIn(), like.packetOut(), Optional.empty(),
                Optional.empty(), Optional.empty(), Optional.empty(), false, Optional.empty(), "UNKNOWN", "UNKNOWN",
                "NO_ROUTE", List.of("NO_ROUTE"), List.of(), List.of(), Set.of(), Optional.empty(), Optional.empty());
    }

    @Test
    void anAmbiguousStartNamesEveryCandidateAndWhereItsBranchEnds() {
        stored("DONE", List.of(pair(1, CLIENT, SERVER, "OPEN_ROUTE", route(T04, B02), bothPermit()),
                pair(2, CLIENT, SERVER, "BLOCKED", route(T04, B02), bothPermit())));
        PathComparisonService service = service(request -> new PathQueryService.Computed(
                ambiguousStart(request.source(), request.destination()), Map.of()), Optional.of(graph));
        Map<String, Object> body = service.compare("operator", RUN, false);

        assertEquals(Map.of("AMBIGUOUS_INGRESS", 2), at(body, "summary", "reasons", "OVERWATCH_UNDECIDED"));
        assertEquals((Object) 2, at(body, "summary", "ambiguousStart", "pairs"));
        assertEquals((Object) 4, at(body, "summary", "ambiguousStart", "branchEnds"));
        assertEquals(Map.of("ROUTE_NOT_IN_TABLE", 2, "NO_ROUTE", 2),
                at(body, "summary", "ambiguousStart", "branchEndReasons"));
        List<Map<String, Object>> rows = at(body, "pairs");
        assertNull(rows.get(0).get("stoppedAt"), "no candidate is preferred");
        List<Map<String, Object>> starts = at(rows.get(0), "startCandidates");
        assertEquals(List.of("FIREWALL", "FABRIC"),
                starts.stream().map(c -> this.<String>field(c, "start", "kind")).toList());
        assertEquals(List.of("dev-t04", "dev-apic"),
                starts.stream().map(c -> this.<String>field(c, "start", "deviceId")).toList());
        List<Map<String, Object>> first = at(starts.get(0), "ends");
        assertEquals("ROUTE_NOT_IN_TABLE", first.get(0).get("reason"));
        assertEquals("SWITCH", at(first.get(0), "at", "kind"));
        assertEquals(HOST_SWITCH, at(first.get(0), "at", "name"));
        List<Map<String, Object>> second = at(starts.get(1), "ends");
        assertEquals("NO_ROUTE", second.get(0).get("reason"));
        assertEquals("FABRIC", at(second.get(0), "at", "kind"));
        assertEquals(HOST_FABRIC, at(second.get(0), "at", "name"));

        String masked = json(service.comparison(store.comparisons(1).get(0).comparisonId(), true));
        for (String raw : List.of(CLIENT, SERVER, HOST_T04, HOST_SWITCH, HOST_FABRIC)) {
            assertFalse(masked.contains(raw), raw);
        }
        assertTrue(masked.contains("dev-apic"), "references stay");
    }

    private <T> T field(Map<String, Object> body, String... path) {
        return at(body, path);
    }

    @Test
    void pairsThatNeverStartedAreGroupedBySourceNetworkAndCause() {
        String unknown = "192.0.2.77";
        stored("DONE", List.of(pair(1, CLIENT, SERVER, "OPEN_ROUTE", route(T04, B02), bothPermit()),
                pair(2, CLIENT, SERVER, "BLOCKED", route(T04, B02), bothPermit()),
                pair(3, unknown, SERVER, "OPEN_ROUTE", route(T04, B02), bothPermit())));
        PathComparisonService service = service(request -> new PathQueryService.Computed(unknown.equals(request.source())
                ? PathCheckFixtures.path(graph, request.source(), request.destination())
                : ambiguousStart(request.source(), request.destination()), Map.of()), Optional.of(graph));
        Map<String, Object> body = service.compare("operator", RUN, false);

        assertEquals((Object) 3, at(body, "summary", "startProblems", "pairs"));
        assertEquals((Object) 0, at(body, "summary", "startProblems", "pairsNotRecorded"));
        List<Map<String, Object>> rows = at(body, "summary", "startProblems", "rows");
        assertEquals(2, rows.size());
        // The made up answer is ambiguous while the graph holds one attached network for the client.
        assertEquals("198.51.100.0/26", rows.get(0).get("sourceNetwork"));
        assertEquals("SEVERAL_NETWORKS", rows.get(0).get("cause"));
        assertEquals((Object) 2, rows.get(0).get("pairs"));
        List<Map<String, Object>> candidates = at(rows.get(0), "candidates");
        assertEquals(List.of("dev-t04", "dev-apic"), candidates.stream().map(c -> c.get("deviceId")).toList());
        assertEquals("physical", candidates.get(0).get("context"));
        assertEquals("NOT_IN_A_STORED_NETWORK", rows.get(1).get("cause"));
        assertEquals(unknown, rows.get(1).get("sourceNetwork"));
        assertEquals((Object) false, rows.get(1).get("networkKnown"));

        String masked = json(at(service.comparison(store.comparisons(1).get(0).comparisonId(), true),
                "summary", "startProblems"));
        for (String raw : List.of("198.51.100.0/26", unknown, HOST_T04, HOST_FABRIC)) {
            assertFalse(masked.contains(raw), raw);
        }
        assertTrue(store.saved.values().stream().flatMap(List::stream)
                .allMatch(p -> p.startCandidates() == null || !p.startCandidates().contains(CLIENT)), "no address is stored");
    }

    @Test
    void aWalkStoppingAtASwitchNamesTheSwitchAndNoFirewall() {
        stored("DONE", List.of(pair(1, CLIENT, SERVER, "OPEN_ROUTE", route(T04, B02), bothPermit())));
        PathComparisonService service = service(request -> {
            PathResult made = ambiguousStart(request.source(), request.destination());
            PathResult one = new PathResult(made.query(), made.topologySnapshotId(), made.computedAt(), "UNKNOWN",
                    "ROUTE_NOT_IN_TABLE", false, List.of(), List.of(), new PathResult.Ingress("INFERRED", "RESOLVED",
                            made.ingress().candidates().subList(0, 1)), made.branches().subList(0, 1), false, false,
                    Optional.empty(), made.executiveSummary(), made.limitations());
            return new PathQueryService.Computed(one, Map.of());
        }, Optional.of(graph));
        Map<String, Object> body = service.compare("operator", RUN, false);

        List<Map<String, Object>> rows = at(body, "pairs");
        assertNull(rows.get(0).get("startCandidates"));
        assertNull(at(rows.get(0), "stoppedAt", "lastFirewall"));
        assertEquals("SWITCH", at(rows.get(0), "stoppedAt", "lastNode", "kind"));
        assertEquals(HOST_SWITCH, at(rows.get(0), "stoppedAt", "lastNode", "name"));
        assertEquals((Object) 0, at(body, "summary", "ambiguousStart", "pairs"));
        assertFalse(json(body).contains("ssumption"), "without a set-aside fabric nothing new is said");
        assertTrue(store.saved.values().stream().flatMap(List::stream)
                .allMatch(p -> p.startCandidates() == null || !p.startCandidates().contains("setAside")));
    }

    /** The engine's answer with a fabric set aside: decided, and resting on that assumption (PO 2026-12-26). */
    private PathResult assumed(String source, String destination) {
        PathResult real = PathCheckFixtures.path(graph, source, destination);
        var fabric = new PathResult.SetAside("tn-fabric", Optional.empty(), Optional.empty(), Optional.empty(),
                new PathResult.RoutingUnit("dev-apic", Optional.of(HOST_FABRIC), Instant.EPOCH));
        var ingress = new PathResult.Ingress("INFERRED", "RESOLVED_FABRIC_WITHOUT_ROUTE_SET_ASIDE",
                real.ingress().candidates(), List.of(fabric));
        return new PathResult(real.query(), real.topologySnapshotId(), real.computedAt(), real.verdict(), real.reason(),
                false, List.of("INGRESS_FABRIC_WITHOUT_ROUTE_SET_ASIDE"), real.warnings(), ingress, real.branches(),
                real.ecmpTruncated(), real.asymmetric(), real.blockingHop(), real.executiveSummary(), real.limitations());
    }

    @Test
    void aPairDecidedAfterSettingAFabricAsideIsSaidToRestOnThatAssumption() {
        stored("DONE", List.of(pair(1, CLIENT, SERVER, "OPEN_ROUTE", route(T04, B02), bothPermit())));
        PathComparisonService service = service(request -> new PathQueryService.Computed(
                assumed(request.source(), request.destination()), Map.of()), Optional.of(graph));
        Map<String, Object> body = service.compare("operator", RUN, false);

        assertEquals(Map.of("count", 1, "of", 1), at(body, "summary", "decidedWithAnAssumption"));
        assertEquals((Object) 0, at(body, "summary", "ambiguousStart", "pairs"));
        List<Map<String, Object>> rows = at(body, "pairs");
        assertEquals((Object) true, rows.get(0).get("decidedWithAnAssumption"));
        assertNull(rows.get(0).get("startCandidates"), "a set-aside fabric is not a start candidate");
        assertEquals("INGRESS_FABRIC_WITHOUT_ROUTE_SET_ASIDE", at(rows.get(0), "assumption", "code"));
        List<Map<String, Object>> aside = at(rows.get(0), "assumption", "setAside");
        assertEquals("FABRIC", aside.get(0).get("kind"));
        assertEquals("dev-apic", aside.get(0).get("deviceId"));
        assertEquals(HOST_FABRIC, aside.get(0).get("name"));

        String masked = json(service.comparison(store.comparisons(1).get(0).comparisonId(), true));
        assertFalse(masked.contains(HOST_FABRIC), masked);
        assertTrue(masked.contains("dev-apic"), masked);
    }

    @Test
    void theSummaryNamesTheNextHopThatKeepsPairsUndecidedAndWhatIsKnownOfIt() {
        stored("DONE", List.of(pair(1, CLIENT, BEHIND_SWITCH, "OPEN_ROUTE", route(T04), List.of()),
                pair(2, CLIENT, BEHIND_SWITCH, "BLOCKED", route(T04), List.of())));
        Map<String, Object> body = service().compare("operator", RUN, false);

        assertEquals((Object) 2, at(body, "summary", "whatToReadNext", "pairs"));
        assertEquals((Object) 0, at(body, "summary", "whatToReadNext", "pairsNotRecorded"));
        List<Map<String, Object>> rows = at(body, "summary", "whatToReadNext", "rows");
        assertEquals(1, rows.size());
        assertEquals("192.0.2.6", rows.get(0).get("nextHop"));
        assertEquals("KNOWN_NETWORK_NO_DEVICE", rows.get(0).get("known"));
        assertEquals("dev-t04", at(rows.get(0), "lastNode", "deviceId"));
        assertEquals(2, rows.get(0).get("pairs"));
        List<Map<String, Object>> pairRows = at(body, "pairs");
        assertNull(pairRows.get(0).get("startCandidates"), "the kept facts are not a start candidate");
        assertFalse(store.saved.values().iterator().next().get(0).startCandidates().contains("192.0.2.6"),
                "no address is stored");

        holding = Map.of("192.0.2.6", List.of(new NextHopKnowledge.Holder("dev-sw", "cisco_nxos",
                "NO_INVENTORY_READ", null)));
        String id = store.comparisons(1).get(0).comparisonId();
        Map<String, Object> one = service().comparison(id, false);
        List<Map<String, Object>> held = at(one, "summary", "whatToReadNext", "rows");
        assertEquals("DEVICE", held.get(0).get("known"));
        assertEquals((Object) 2, at(one, "summary", "whatToReadNext", "pairsBehindAnUnreadDevice"));
        List<Map<String, Object>> devices = at(held.get(0), "devices");
        assertEquals(HOST_SWITCH, devices.get(0).get("name"));
        assertEquals("NO_INVENTORY_READ", devices.get(0).get("notReadReason"));

        holding = Map.of("192.0.2.6", List.of(
                new NextHopKnowledge.Holder("dev-sw", "cisco_nxos", "NO_INVENTORY_READ", null),
                new NextHopKnowledge.Holder("dev-apic", "cisco_aci", "VENDOR_NOT_IN_PATH_TOPOLOGY", null)));
        Map<String, Object> masked = service().comparison(id, true);
        List<Map<String, Object>> several = at(masked, "summary", "whatToReadNext", "rows");
        assertEquals("SEVERAL_DEVICES", several.get(0).get("known"));
        String summary = json(at(masked, "summary"));
        for (String raw : List.of("192.0.2.6", HOST_T04, HOST_SWITCH, HOST_FABRIC)) {
            assertFalse(summary.contains(raw), raw);
        }
    }

    @Test
    void theSummaryNamesTheOldPolicyThatKeptPairsUndecided() {
        stored("DONE", List.of(pair(1, CLIENT, SERVER, "OPEN_ROUTE", route(T04, B02), bothPermit())));
        Instant later = PathCheckFixtures.NOW.plus(Duration.ofDays(2));
        PathComparisonService service = service(request -> new PathQueryService.Computed(PathEngine.analyze(graph,
                new PathPolicyBinder(PathCheckFixtures.catalog()).forQuery(later),
                PathQuery.of(request.source(), request.destination(), "tcp", 443), later), Map.of()), Optional.of(graph));
        Map<String, Object> body = service.compare("operator", RUN, false);

        assertEquals(Map.of("STALE_OR_OUT_OF_SYNC_POLICY", 1), at(body, "summary", "reasons", "OVERWATCH_UNDECIDED"));
        assertEquals((Object) 1, at(body, "summary", "oldPolicies", "pairs"));
        assertEquals((Object) 0, at(body, "summary", "oldPolicies", "pairsNotRecorded"));
        List<Map<String, Object>> rows = at(body, "summary", "oldPolicies", "rows");
        Map<String, Object> first = rows.stream()
                .filter(r -> "policy-synthetic-t04".equals(r.get("policyId"))).findFirst().orElseThrow();
        assertEquals("OLDER_THAN_LIMIT", first.get("cause"));
        assertEquals("2026-11-04T05:00:00Z", first.get("collectedAt"));
        assertEquals(PathPolicyBinder.MAX_POLICY_AGE.toSeconds(), first.get("limitSeconds"));
        assertEquals("dev-t04", at(first, "unit", "deviceId"));
        assertEquals(1, first.get("pairs"));
        String masked = json(at(service.comparison(store.comparisons(1).get(0).comparisonId(), true), "summary"));
        assertFalse(masked.contains(HOST_T04), masked);
    }

    @Test
    void anUnfinishedRunAMissingTopologyAndAnUnknownRunAreRefused() {
        stored("RUNNING", baseline("OPEN_ROUTE"));
        assertEquals(409, assertThrows(AccessPathService.Refusal.class, () -> service().compare("operator", RUN, false)).status());
        stored("DONE", baseline("OPEN_ROUTE"));
        var noTopology = assertThrows(AccessPathService.Refusal.class,
                () -> service(r -> new PathQueryService.NotBuilt(Map.of()), Optional.empty()).compare("operator", RUN, false));
        assertEquals("TOPOLOGY_NOT_BUILT", noTopology.body().get("error"));
        assertEquals(404,
                assertThrows(AccessPathService.Refusal.class, () -> service().compare("operator", "run-other", false)).status());
        assertTrue(store.saved.isEmpty());
    }

    @Test
    void aTopologyThatKeepsChangingIsSaidNotGuessed() {
        stored("DONE", baseline("OPEN_ROUTE"));
        Map<String, Object> body = service(r -> new PathQueryService.NotBuilt(Map.of()), Optional.of(graph))
                .compare("operator", RUN, false);
        assertEquals((Object) 3, at(body, "summary", "reasons", "NOT_EVALUABLE", "TOPOLOGY_CHANGED_DURING_RUN"));
    }

    private static final class Memory implements PathComparisonStore {
        private final Map<String, List<PairOutcome>> saved = new LinkedHashMap<>();
        private final List<Comparison> made = new ArrayList<>();
        private List<AccessPathStore.Pair> pairs = List.of();

        @Override
        public List<FinishedRun> finishedRuns(int limit) {
            return List.of(new FinishedRun(RUN, "query-synthetic", "synthetic query name", "DONE", Instant.EPOCH, 5, 4));
        }

        @Override
        public String save(String actor, String runId, List<PairOutcome> outcomes) {
            String id = "comparison-" + (made.size() + 1);
            saved.put(id, List.copyOf(outcomes));
            made.add(0, new Comparison(id, runId, "query-synthetic", PathCheckFixtures.NOW.plusSeconds(made.size())));
            return id;
        }

        @Override
        public List<Comparison> comparisons(int limit) {
            return List.copyOf(made);
        }

        @Override
        public Optional<Comparison> comparison(String id) {
            return made.stream().filter(c -> c.comparisonId().equals(id)).findFirst();
        }

        @Override
        public Optional<Comparison> previous(String id) {
            Comparison of = comparison(id).orElseThrow();
            return made.stream().filter(c -> c.createdAt().isBefore(of.createdAt())).findFirst();
        }

        @Override
        public List<StoredPair> pairs(String id) {
            return saved.get(id).stream().map(o -> {
                AccessPathStore.Pair p = pairs.get(o.pairNo() - 1);
                return new StoredPair(o, p.sourceIp(), p.destinationIp(), p.service());
            }).toList();
        }
    }
}
