package com.securityexpert.nexus.ui2.worker.policy;

import static org.junit.jupiter.api.Assertions.*;
import static com.securityexpert.nexus.ui2.policy.PolicySnapshot.*;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.time.Instant;
import java.util.*;
import org.junit.jupiter.api.Test;

/**
 * The NAT rulebase is read with fewer details than the access rulebase: its group objects carry no {@code members}. That
 * short copy must neither replace the full one nor read as an empty group. Synthetic values only.
 */
class CpNatGroupMembersTest {
    private static final Instant COLLECTED = Instant.parse("2026-11-04T12:00:00Z");
    private static final String SHORT_GROUP = """
        {"uid":"group-01","type":"group","name":"OBJ-GROUP-01"}""";
    private static final String SHORT_SERVICE_GROUP = """
        {"uid":"svc-group-01","type":"service-group","name":"OBJ-SVC-GROUP-01"}""";
    private final ObjectMapper json = new ObjectMapper();

    private static Metadata metadata() {
        return new Metadata("policy-1", "mds-1", "MDS mds-1", "CP", "domain-01", "DOM-TANGO-01", "OBJ-POLICY-01",
            COLLECTED.toString(), "", List.of());
    }
    private static String id(String uid) { return ref("policy-1", "object", uid); }

    private JsonNode access(String layer, String... dictionary) throws Exception {
        return json.readTree("""
            {"uid":"%s","name":"Synthetic access","from":1,"to":1,"total":1,"objects-dictionary":[%s],
             "rulebase":[{"uid":"rule-%s","type":"access-rule","rule-number":1,"source":["group-01"],"service":["svc-group-01"]}]}
            """.formatted(layer, String.join(",", dictionary), layer));
    }
    private JsonNode nat(String... dictionary) throws Exception {
        return json.readTree("""
            {"total":1,"objects-dictionary":[%s],
             "rulebase":[{"uid":"nat-01","type":"nat-rule","rule-number":1,"original-source":"group-01",
               "original-service":"svc-group-01","method":"hide"}]}
            """.formatted(String.join(",", dictionary)));
    }
    private static CheckPointPolicyMapper.InventoryLookup inventory(Map<String, String> byUid) {
        var mapper = new ObjectMapper();
        return uid -> {
            String body = byUid.get(uid);
            if (body == null) return null;
            try { return new CheckPointPolicyMapper.InventoryObject(uid, mapper.readTree(body), null, COLLECTED); }
            catch (java.io.IOException invalid) { throw new IllegalStateException(invalid); }
        };
    }

    @Test void theShortNatCopyNeverReplacesTheAccessCopyInEitherPageOrder() throws Exception {
        String full = """
            {"uid":"group-01","type":"group","name":"OBJ-GROUP-01","members":["host-01"]},
            {"uid":"svc-group-01","type":"service-group","name":"OBJ-SVC-GROUP-01","members":["svc-01"]},
            {"uid":"host-01","type":"host","name":"FW-TANGO-04","ipv4-address":"192.0.2.10"},
            {"uid":"svc-01","type":"service-tcp","name":"OBJ-HTTPS","port":"443"}""";
        var first = access("layer-01", full);
        var second = access("layer-02");
        var withCopies = nat(SHORT_GROUP, SHORT_SERVICE_GROUP);
        var other = nat();
        for (List<List<JsonNode>> order : List.of(List.of(List.of(first, second), List.of(withCopies, other)),
                List.of(List.of(second, first), List.of(other, withCopies)))) {
            var snapshot = new CheckPointPolicyMapper().map(metadata(), order.get(0), order.get(1));
            var group = snapshot.objects().get(id("group-01"));
            assertEquals("RESOLVED", group.status());
            assertEquals(List.of(id("host-01")), group.members());
            assertEquals(List.of(id("svc-01")), snapshot.objects().get(id("svc-group-01")).members());
        }
    }

    @Test void aGroupOnlyInNatRulesTakesItsMembersFromTheInventoryNestedIncluded() throws Exception {
        var lookup = inventory(Map.of(
            "group-01", """
                {"uid":"group-01","type":"group","name":"OBJ-GROUP-01","members":["group-02"]}""",
            "group-02", """
                {"uid":"group-02","type":"group","name":"OBJ-GROUP-02","members":["host-01"]}""",
            "host-01", """
                {"uid":"host-01","type":"host","name":"FW-TANGO-04","ipv4-address":"192.0.2.10"}""",
            "svc-group-01", """
                {"uid":"svc-group-01","type":"service-group","name":"OBJ-SVC-GROUP-01","members":["svc-01"]}""",
            "svc-01", """
                {"uid":"svc-01","type":"service-tcp","name":"OBJ-HTTPS","port":"443"}"""));
        // The NAT dictionary also holds a short copy of the nested group.
        var snapshot = new CheckPointPolicyMapper().map(metadata(), List.of(), List.of(nat(SHORT_GROUP, SHORT_SERVICE_GROUP, """
            {"uid":"group-02","type":"group","name":"OBJ-GROUP-02"}""")), lookup);
        var objects = snapshot.objects();
        assertEquals("RESOLVED", objects.get(id("group-01")).status());
        assertEquals("OBJ-GROUP-01", objects.get(id("group-01")).name());
        assertEquals(List.of(id("group-02")), objects.get(id("group-01")).members());
        assertEquals(List.of(id("host-01")), objects.get(id("group-02")).members());
        assertEquals(List.of("ipv4-address: 192.0.2.10"), objects.get(id("host-01")).values());
        assertEquals(List.of(id("svc-01")), objects.get(id("svc-group-01")).members());
        // group-01, group-02, host-01, svc-group-01, svc-01
        assertEquals(5, snapshot.metadata().inventoryProvenance().resolvedObjects());
    }

    @Test void aGroupWhoseMembersNeitherSourceTellsIsUnresolvedNotEmpty() throws Exception {
        var pages = List.of(nat(SHORT_GROUP, SHORT_SERVICE_GROUP));
        // Without any lookup, with an empty inventory, and with an inventory entry of the same uid but another type.
        var otherType = inventory(Map.of("group-01", """
            {"uid":"group-01","type":"host","name":"OBJ-HOST-01","ipv4-address":"192.0.2.11"}"""));
        for (var snapshot : List.of(new CheckPointPolicyMapper().map(metadata(), List.of(), pages),
                new CheckPointPolicyMapper().map(metadata(), List.of(), pages, inventory(Map.of())),
                new CheckPointPolicyMapper().map(metadata(), List.of(), pages, otherType))) {
            var group = snapshot.objects().get(id("group-01"));
            assertEquals("UNRESOLVED", group.status());
            assertEquals("group", group.type());
            assertEquals("OBJ-GROUP-01", group.name());
            assertEquals(List.of(), group.members());
            assertEquals("UNRESOLVED", snapshot.objects().get(id("svc-group-01")).status());
        }
    }

    @Test void aReallyEmptyGroupStaysResolvedAndEmpty() throws Exception {
        String empty = """
            {"uid":"group-01","type":"group","name":"OBJ-GROUP-01","members":[]},
            {"uid":"svc-group-01","type":"service-group","name":"OBJ-SVC-GROUP-01","members":[]}""";
        // The inventory disagrees: a member list the rulebase reply did carry is never replaced.
        var lookup = inventory(Map.of("group-01", """
            {"uid":"group-01","type":"group","name":"OBJ-GROUP-01","members":["host-01"]}"""));
        var snapshot = new CheckPointPolicyMapper().map(metadata(), List.of(access("layer-01", empty)),
            List.of(nat(SHORT_GROUP, SHORT_SERVICE_GROUP)), lookup);
        for (String uid : List.of("group-01", "svc-group-01")) {
            assertEquals("RESOLVED", snapshot.objects().get(id(uid)).status());
            assertEquals(List.of(), snapshot.objects().get(id(uid)).members());
        }
        // An inventory entry without members is a complete full-detail listing of an empty group.
        var fromInventory = new CheckPointPolicyMapper().map(metadata(), List.of(), List.of(nat(SHORT_GROUP)),
            inventory(Map.of("group-01", SHORT_GROUP)));
        assertEquals("RESOLVED", fromInventory.objects().get(id("group-01")).status());
        assertEquals(List.of(), fromInventory.objects().get(id("group-01")).members());
    }
}
