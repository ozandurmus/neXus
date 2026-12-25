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

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Function;

import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.accesspath.AccessPathStore;
import com.securityexpert.nexus.ui2.persistence.accesspath.PathComparisonStore;
import com.securityexpert.nexus.ui2.platform.AuthzOutcome;
import com.securityexpert.nexus.ui2.service.pathanalysis.query.PathFirewallRules;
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

    private final TopologyGraph graph = PathCheckFixtures.graph();
    private final AccessPathStore runs = mock(AccessPathStore.class);
    private final Memory store = new Memory();

    private PathComparisonService service(Function<PathQueryService.Request, PathQueryService.Outcome> query,
            Optional<TopologyGraph> held) {
        Map<String, String> names = Map.of("dev-t04", HOST_T04, "dev-b02", HOST_B02);
        return new PathComparisonService(runs, store, query, () -> held, new PathFirewallRules(PathCheckFixtures.catalog()),
                id -> Optional.ofNullable(names.get(id)), new TopologyNamePseudonymizer(new byte[32]),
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
        for (String raw : List.of(CLIENT, SERVER, BEHIND_SWITCH, HOST_T04, HOST_B02, "dev-t04")) {
            assertFalse(body.contains(raw), raw);
        }
    }

    @Test
    void theMaskedViewHasNoAddressAndNoHostname() {
        stored("DONE", baseline("BLOCKED"));
        service().compare("operator", RUN, false);
        service().compare("operator", RUN, false);
        String id = store.comparisons(10).get(0).comparisonId();
        String masked = json(service().comparison(id, true)) + json(service().list(true));

        for (String raw : List.of(CLIENT, SERVER, BEHIND_SWITCH, HOST_T04, HOST_B02, "dev-t04", "synthetic query name")) {
            assertFalse(masked.contains(raw), raw);
        }
        assertTrue(masked.contains("OVERWATCH_UNDECIDED"));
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
            made.add(0, new Comparison(id, runId, "query-synthetic", Instant.EPOCH.plusSeconds(made.size())));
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
