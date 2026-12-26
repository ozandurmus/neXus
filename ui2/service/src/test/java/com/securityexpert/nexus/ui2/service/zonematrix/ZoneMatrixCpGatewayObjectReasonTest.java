package com.securityexpert.nexus.ui2.service.zonematrix;

import static com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixEvaluator.*;
import static org.junit.jupiter.api.Assertions.*;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.*;
import com.securityexpert.nexus.ui2.service.policy.ClusterMemberBounds;
import com.securityexpert.nexus.ui2.service.policy.PolicyHygiene;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixEvaluator.*;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixService.*;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.*;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * Amendment 2026-12-09 (gateway object reason) of {@code docs/design/ZONE_MATRIX_CONTRACT.md}: a rule whose address
 * cell names a Check Point gateway or cluster object with no members and no stored {@code gateway-addresses: complete}
 * marker reads NOT_EVALUABLE "gateway object address list not marked complete", not "dynamic or unsupported object
 * type". No outcome, flag or other reason changes. Synthetic names and RFC 5737 documentation ranges only.
 */
class ZoneMatrixCpGatewayObjectReasonTest {
    static final String NEW_REASON = "gateway object address list not marked complete";
    private static final String DYNAMIC = "dynamic or unsupported object type";
    private static final Instant NOW = Instant.parse("2026-12-09T09:00:00Z");
    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final Cell ANY_CELL = new Cell(List.of("obj-any"), false);
    private static final PolicyObject OBJ_ANY = new PolicyObject("obj-any", "ANY", "any", List.of(), List.of("any"), "RESOLVED");
    private static final String GW = "gw-A";

    private final ZoneMatrixServiceTest.Memory store = new ZoneMatrixServiceTest.Memory();
    private final ZoneMatrixService service = new ZoneMatrixService(store, new Principals() {
        @Override public boolean holdsComplianceAdmin(String actor) { return actor.startsWith("compliance"); }
        @Override public boolean isRoot(String actor) { return "root-local".equals(actor); }
    }, MAPPER, Clock.fixed(NOW, ZoneOffset.UTC));

    private String zone(String name, String block) {
        Long rev = store.draft().map(v -> v.revision()).orElse(null);
        return (String) service.createZone("security-1", rev, new ZoneInput(name, "", null, List.of(block))).get("zone_id");
    }

    private ZoneMatrixContent published;

    private ZoneMatrixContent publish() {
        if (published != null) return published;
        zone("Z-USER", "192.0.2.0/25");
        zone("Z-DB", "203.0.113.0/24");
        var draft = store.draft().orElseThrow();
        service.publish("compliance-1", false, new PublishRequest(draft.revision(), draft.contentSha256(), null));
        published = ZoneMatrixContent.parse(store.active().orElseThrow().content(), MAPPER);
        return published;
    }

    private static PolicyObject gateway(String type, List<String> members, String... values) {
        return new PolicyObject("gwobj", "FW-TANGO-04", type, members, List.of(values), "RESOLVED");
    }

    /** One rule gateway-object -> db on https, Accept, on a Check Point access layer. */
    private RuleEvaluation evaluate(PolicyObject sourceObject) {
        return evaluate(sourceObject, Map.of());
    }

    private RuleEvaluation evaluate(PolicyObject sourceObject, Map<String, ClusterMemberBounds.Bound> memberBounds) {
        ZoneMatrixContent content = publish();
        Map<String, PolicyObject> objects = new LinkedHashMap<>();
        objects.put("obj-any", OBJ_ANY);
        objects.put("db", new PolicyObject("db", "DB-NET", "address", List.of(), List.of("ip-netmask: 203.0.113.10/32"), "RESOLVED"));
        objects.put("https", new PolicyObject("https", "HTTPS", "service", List.of(), List.of("protocol/tcp/port: 443"), "RESOLVED"));
        objects.put("gwobj", sourceObject);
        objects.put("net", new PolicyObject("net", "NET", "address", List.of(), List.of("ip-netmask: 192.0.2.0/26"), "RESOLVED"));
        objects.put(GW, new PolicyObject(GW, "FW-TANGO-04", "simple-gateway", List.of(), List.of(), "RESOLVED"));
        Rule rule = new Rule("r-1", "uid-r-1", 1, "r-1", true, new Cell(List.of("gwobj"), false), new Cell(List.of("db"), false),
                new Cell(List.of("https"), false), ANY_CELL, "Accept", "Log", "",
                Map.of("from", List.of("any"), "to", List.of("any"), "time", List.of("obj-any"),
                        "layer-name", List.of("Network"), "install-on", List.of(GW)));
        Metadata meta = new Metadata("pol-gw", "src-1", "FW-TANGO-04", "CP", "dom-1", "DOM-BRAVO-02", "CP-GW",
                "2026-12-09T08:00:00Z", "art-1", List.of(new Target(GW, "FW-TANGO-04", "", "IN_SYNC")));
        PolicySnapshot snap = new PolicySnapshot(meta,
                List.of(new Section("s1", "Network", "CP access layer", null, List.of(rule))), objects);
        EvaluationResult result = ZoneMatrixEvaluator.evaluate(snap, ZoneMatrixEvaluator.compile("v-1", 1, content), NOW,
                memberBounds);
        return result.rules().stream().filter(r -> "r-1".equals(r.ruleId())).findFirst().orElseThrow();
    }

    @Test
    @DisplayName("gateway object without the complete marker: NOT_EVALUABLE with exactly the new sentence")
    void gatewayWithoutMarkerGivesTheNewReason() {
        for (String type : List.of("simple-gateway", "simple-cluster", "gateway", "checkpoint-host", "cluster-member")) {
            RuleEvaluation ev = evaluate(gateway(type, List.of(), "ipv4-address: 192.0.2.10"));
            assertEquals(OUTCOME_NOT_EVALUABLE, ev.outcome(), type);
            assertEquals(NEW_REASON, ev.reason(), type);
            assertNotEquals(DYNAMIC, ev.reason());
            assertEquals(PolicyHygiene.GATEWAY_ADDRESSES_NOT_COMPLETE, ev.reason());
            assertTrue(ev.violatedCells().isEmpty(), "no violation is reported for the rule");
        }
    }

    @Test
    @DisplayName("a cluster object bounded by its members is never compliant and keeps the named reason")
    void clusterMemberBoundStaysNotEvaluableWithTheSameReason() {
        var bound = Map.of("gwobj", new ClusterMemberBounds.Bound(List.of("192.0.2.10", "192.0.2.11"),
                java.time.LocalDate.parse("2026-12-09")));
        RuleEvaluation ev = evaluate(gateway("gateway", List.of(), "ipv4-address: 192.0.2.10"), bound);
        assertEquals(OUTCOME_NOT_EVALUABLE, ev.outcome());
        assertEquals(NEW_REASON, ev.reason());
        assertTrue(ev.violatedCells().isEmpty(), "the bound proves no violation");
        assertEquals(1, ev.touchedPairs().size(), "only the pair the cluster's addresses lie in");
    }

    @Test
    @DisplayName("the production run catalog gives the inventory's cluster bounds; no catalog gives none")
    void theProductionCatalogGivesTheClusterMemberBounds() {
        var policies = org.mockito.Mockito.mock(com.securityexpert.nexus.ui2.service.policy.PolicyQueryService.class);
        var bound = Map.of("gwobj", new ClusterMemberBounds.Bound(List.of("192.0.2.10"), java.time.LocalDate.parse("2026-12-09")));
        org.mockito.Mockito.when(policies.memberBounds(org.mockito.ArgumentMatchers.any())).thenReturn(bound);
        assertEquals(bound, ZoneMatrixService.memberBounds(ZoneMatrixRunService.catalogOf(policies), null));
        assertTrue(ZoneMatrixService.memberBounds(null, null).isEmpty());
    }

    @Test
    @DisplayName("a conflicting gateway-addresses value is no marker: the new sentence")
    void conflictingMarkerValueGivesTheNewReason() {
        RuleEvaluation ev = evaluate(gateway("simple-gateway", List.of(), "gateway-addresses: complete",
                "gateway-addresses: partial", "ipv4-address: 192.0.2.10"));
        assertEquals(OUTCOME_NOT_EVALUABLE, ev.outcome());
        assertEquals(NEW_REASON, ev.reason());
    }

    @Test
    @DisplayName("a gateway object that is marked complete keeps its present zone matrix result")
    void gatewayWithMarkerKeepsItsPresentResult() {
        RuleEvaluation ev = evaluate(gateway("simple-gateway", List.of(), "gateway-addresses: complete",
                "gateway-ipv4: 192.0.2.10"));
        assertNotEquals(NEW_REASON, ev.reason(), "the new sentence is for the unproven address list only");
        assertEquals(OUTCOME_NOT_EVALUABLE, ev.outcome());
        assertEquals(DYNAMIC, ev.reason());
    }

    @Test
    @DisplayName("a gateway object with members keeps its present result")
    void gatewayWithMembersKeepsItsPresentResult() {
        RuleEvaluation ev = evaluate(gateway("simple-cluster", List.of("net"), "ipv4-address: 192.0.2.10"));
        assertNotEquals(NEW_REASON, ev.reason());
        assertEquals(OUTCOME_NOT_EVALUABLE, ev.outcome());
        assertEquals(DYNAMIC, ev.reason());
    }

    @Test
    @DisplayName("a real dynamic object keeps its reason")
    void dynamicObjectKeepsItsReason() {
        RuleEvaluation ev = evaluate(new PolicyObject("gwobj", "DYN-OBJ", "dynamic-object", List.of(), List.of(), "RESOLVED"));
        assertNotEquals(NEW_REASON, ev.reason());
        assertNotEquals(OUTCOME_COMPLIANT, ev.outcome());
        assertTrue(ev.reason() == null || !ev.reason().equals(NEW_REASON));
    }

    @Test
    @DisplayName("the new sentence is a member of the fixed NOT_EVALUABLE vocabulary and of the policy-side reasons")
    void newSentenceIsInTheFixedVocabulary() {
        assertTrue(NOT_EVALUABLE_REASONS.contains(NEW_REASON));
        assertTrue(NOT_EVALUABLE_REASONS.contains(DYNAMIC));
        assertTrue(PolicyHygiene.REASONS.contains(NEW_REASON));
    }
}
