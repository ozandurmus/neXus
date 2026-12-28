package com.securityexpert.nexus.ui2.worker.policy;

import static org.junit.jupiter.api.Assertions.*;
import org.junit.jupiter.api.Test;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.worker.discovery.pan.PanoramaPolicyMapper;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.StoredRuleContent;
import static com.securityexpert.nexus.ui2.policy.PolicySnapshot.*;
import java.nio.charset.StandardCharsets;
import java.util.*;

class PolicyMappersTest {
    @Test void checkpointAttachesHitCountsToTheExactRule() throws Exception {
        var json = new ObjectMapper().readTree(fixture("check-point.json"));
        var first = (com.fasterxml.jackson.databind.node.ObjectNode) json.get(0).path("rulebase").get(0).path("rulebase").get(0);
        first.putObject("hits").put("value", 7).put("last-date", "2026-07-01T00:00:00Z");
        var rules = new CheckPointPolicyMapper().map(metadata("CP"), List.of(json.get(0), json.get(1)))
                .sections().stream().flatMap(s -> s.rules().stream()).toList();
        assertEquals(7L, rules.get(0).hitCounts().hits()); assertEquals("mds", rules.get(0).hitCounts().source());
        assertNull(rules.get(1).hitCounts());
    }
    @Test void checkpointKeepsTheRuleCreationTimeBesideItsHitCount() throws Exception {
        var json = new ObjectMapper().readTree(fixture("check-point.json"));
        var first = (com.fasterxml.jackson.databind.node.ObjectNode) json.get(0).path("rulebase").get(0).path("rulebase").get(0);
        first.putObject("hits").put("value", 0);
        first.putObject("meta-info").putObject("creation-time")
                .put("posix", java.time.Instant.parse("2026-09-01T08:00:00Z").toEpochMilli()).put("iso-8601", "2026-09-01T08:00+0000");
        var rules = new CheckPointPolicyMapper().map(metadata("CP"), List.of(json.get(0), json.get(1)))
                .sections().stream().flatMap(s -> s.rules().stream()).toList();
        assertEquals("2026-09-01T08:00:00Z", rules.get(0).hitCounts().createdAt());
        assertFalse(rules.get(0).extras().containsKey("creation-time"), "an extras key would read as a change of every rule");
    }
    /** What the rule change approval binds of the track, the install-on and the time, from the stored form of a rule. */
    @Test void checkpointKeepsTheTrackTheInstallOnAndTheTimeForTheRuleChangeComparison() throws Exception {
        String track = "\"type\":\"log-01\",\"accounting\":false,\"alert\":\"none\",\"per-connection\":true,\"per-session\":false";
        var on = storedRule(track + ",\"enable-firewall-session\":true");
        var off = storedRule(track + ",\"enable-firewall-session\":false");
        assertEquals(List.of("true"), on.rule().extras().get("track-enable-firewall-session"));
        assertFalse(off.rule().extras().containsKey("track-enable-firewall-session"), "an extras key would read as a change of every rule");
        var content = StoredRuleContent.of(off.snapshot(), off.rule()).orElseThrow();
        assertEquals(List.of("type=Log", "accounting=false", "alert=none", "per-connection=true", "per-session=false"), content.log());
        assertEquals(List.of("Policy Targets"), content.appliesTo());
        assertEquals(List.of("Any"), content.time());
        // The masked policy view relies on it: Check Point stores the id of the time object, never its name.
        assertEquals(List.of(ref("policy-1", "object", "any-1")), on.rule().extras().get("time"));
        assertTrue(on.snapshot().objects().containsKey(on.rule().extras().get("time").get(0)));
        assertNotEquals(content.log(), StoredRuleContent.of(on.snapshot(), on.rule()).orElseThrow().log());
        var partial = storedRule("\"type\":\"log-01\"");
        assertTrue(StoredRuleContent.of(partial.snapshot(), partial.rule()).isEmpty(), "a setting that was not given is never equal");
    }
    /** The changed-uid calculation finds rules and objects in the form this mapper stores them. */
    @Test void aStoredCheckPointPolicyIsFoundByTheUidsOfAChange() throws Exception {
        var json = new ObjectMapper();
        String page = """
            {"uid":"layer-01","name":"Synthetic access","from":1,"to":1,"total":1,
             "objects-dictionary":[{"uid":"any-1","type":"CpmiAnyObject","name":"Any"},{"uid":"accept-01","type":"RulebaseAction","name":"Accept"},
               {"uid":"log-01","type":"Track","name":"Log"},{"uid":"targets-01","type":"Global","name":"Policy Targets"},
               {"uid":"group-01","type":"group","name":"g","members":["host-01"]},{"uid":"host-01","type":"host","name":"h"}],
             "rulebase":[{"uid":"%s","type":"access-rule","rule-number":1,"enabled":true,"source":["%s"],"destination":["any-1"],
               "service":["any-1"],"action":"accept-01","track":{"type":"log-01"},"install-on":["targets-01"],"time":["any-1"]}]}
            """;
        var nat = json.readTree("""
            {"objects-dictionary":[{"uid":"host-02","type":"host","name":"h2"}],
             "rulebase":[{"uid":"nat-001","type":"nat-rule","rule-number":1,"enabled":true,"original-source":"host-02",
               "original-destination":"any-1","original-service":"any-1","method":"hide"}]}
            """);
        var domain = new ArrayList<com.securityexpert.nexus.ui2.persistence.policy.CpChangedPolicies.StoredPolicy>();
        for (var policy : List.of(List.of("policy-1", "rule-001", "group-01"), List.of("policy-2", "rule-002", "any-1"))) {
            var metadata = new Metadata(policy.get(0), "manager-1", "Synthetic manager", "CP", "container-1", "Synthetic container",
                    "Synthetic policy", "2026-10-01T12:00:00Z", "", List.of());
            var snapshot = new CheckPointPolicyMapper().map(metadata,
                    List.of(json.readTree(page.formatted(policy.get(1), policy.get(2)))),
                    policy.get(0).equals("policy-1") ? List.of(nat) : List.of(), null);
            String document = json.writeValueAsString(snapshot);
            domain.add(new com.securityexpert.nexus.ui2.persistence.policy.CpChangedPolicies.StoredPolicy(policy.get(0),
                    () -> Optional.of(document)));
        }
        var kinds = Map.of("rule-001", "RULE", "nat-001", "RULE", "host-01", "OBJECT", "group-01", "OBJECT", "host-02", "OBJECT");
        for (var change : kinds.entrySet()) {
            var session = new com.securityexpert.nexus.ui2.persistence.policy.CpChangedPolicies.Session(List.of(
                    new com.securityexpert.nexus.ui2.persistence.policy.CpChangedPolicies.Change(
                            com.securityexpert.nexus.ui2.persistence.policy.CpChangedPolicies.Operation.MODIFY,
                            com.securityexpert.nexus.ui2.persistence.policy.CpChangedPolicies.ObjectKind.valueOf(change.getValue()),
                            change.getKey())), false);
            assertEquals(new com.securityexpert.nexus.ui2.persistence.policy.CpChangedPolicies.Read(List.of("policy-1")),
                    com.securityexpert.nexus.ui2.persistence.policy.CpChangedPolicies.calculate(session, domain), change.getKey());
        }
    }
    private record Stored(PolicySnapshot snapshot, Rule rule) { }
    private Stored storedRule(String track) throws Exception {
        var page = new ObjectMapper().readTree("""
            {"uid":"layer-01","name":"Synthetic access","from":1,"to":1,"total":1,
             "objects-dictionary":[{"uid":"any-1","type":"CpmiAnyObject","name":"Any"},{"uid":"accept-01","type":"RulebaseAction","name":"Accept"},
               {"uid":"log-01","type":"Track","name":"Log"},{"uid":"targets-01","type":"Global","name":"Policy Targets"}],
             "rulebase":[{"uid":"rule-001","type":"access-rule","rule-number":1,"enabled":true,"source":["any-1"],"destination":["any-1"],
               "service":["any-1"],"action":"accept-01","track":{%s},"install-on":["targets-01"],"time":["any-1"]}]}
            """.formatted(track));
        var snapshot = new CheckPointPolicyMapper().map(metadata("CP"), List.of(page));
        return new Stored(snapshot, snapshot.sections().get(0).rules().get(0));
    }
    private Metadata metadata(String vendor) { return new Metadata("policy-1", "manager-1", "Synthetic manager", vendor,
            "container-1", "Synthetic container", "Synthetic policy", "2026-10-01T12:00:00Z", "artifact-1",
            List.of(new Target("device-1", "FW-TANGO-04", "vsys1", "UNKNOWN"), new Target("device-1", "FW-TANGO-04", "vsys2", "UNKNOWN"))); }
    private String fixture(String name) throws Exception {
        try (var input = getClass().getResourceAsStream("/fixtures/policy/" + name)) {
            return new String(Objects.requireNonNull(input).readAllBytes(), StandardCharsets.UTF_8);
        }
    }
    @Test void checkpointMapsNestedSectionsReferencesInlineLayersAndUnknowns() throws Exception {
        var json = new ObjectMapper().readTree(fixture("check-point.json"));
        var snapshot = new CheckPointPolicyMapper().map(metadata("CP"), List.of(json.get(0), json.get(1)));
        var rules = snapshot.sections().stream().flatMap(s -> s.rules().stream()).toList();
        assertEquals(3, rules.size());
        assertEquals("rule-001", rules.get(0).uuid());
        assertEquals(false, rules.get(0).enabled());
        assertTrue(rules.get(0).source().negated());
        assertEquals("Accept", rules.get(0).action()); assertEquals("Log", rules.get(0).log());
        assertEquals("any", snapshot.objects().get(rules.get(0).destination().refs().get(0)).type());
        assertEquals(List.of(ref("policy-1", "object", "target-01")), rules.get(0).extras().get("install-on"));
        assertNull(rules.get(2).enabled()); assertEquals("UNKNOWN", rules.get(2).action()); // no inline layer: stays unknown
        assertEquals("Accept", rules.get(0).action()); // the rule with an inline layer and a named action keeps it
        assertEquals(List.of("rule-001", "rule-003", "rule-002"), rules.stream().map(Rule::uuid).toList());
        assertTrue(snapshot.sections().stream().anyMatch(s -> rules.get(0).id().equals(s.parentRuleId())));
        assertTrue(snapshot.objects().values().stream().anyMatch(o -> o.status().equals("UNRESOLVED")));
        var group = snapshot.objects().get(ref("policy-1", "object", "group-01"));
        assertEquals(2, group.members().size());
        assertNotEquals(ref("x", "01"), ref("x", "1"));
        assertNotEquals(ref("a:b", "c"), ref("a", "b:c"));
    }
    /** G5: dictionary classes the approved reads already return are typed; the rest keep their vendor class, fail closed. */
    @Test void checkpointTypesApprovedDictionaryClassesAndKeepsTheVendorClassOfTheRest() throws Exception {
        var page = new ObjectMapper().readTree("""
            {"uid":"layer-01","name":"Synthetic access","from":1,"to":1,"total":1,
             "objects-dictionary":[
               {"uid":"svc-icmp6","type":"service-icmp6","name":"Synthetic echo6","icmp-type":128},
               {"uid":"svc-other","type":"service-other","name":"Synthetic other"},
               {"uid":"svc-sctp","type":"service-sctp","name":"Synthetic sctp","port":"2905"},
               {"uid":"svc-dce","type":"service-dce-rpc","name":"Synthetic dce"},
               {"uid":"svc-rpc","type":"service-rpc","name":"Synthetic rpc"},
               {"uid":"gw-1","type":"simple-gateway","name":"GW-TANGO-01","ipv4-address":"192.0.2.1"},
               {"uid":"cl-1","type":"CpmiGatewayCluster","name":"CLS-ROMEO-01","ipv4-address":"192.0.2.2"},
               {"uid":"role-1","type":"access-role","name":"Synthetic role"},
               {"uid":"dyn-1","type":"dynamic-object","name":"Synthetic dynamic"},
               {"uid":"dns-1","type":"dns-domain","name":".example.test"},
               {"uid":"zone-1","type":"security-zone","name":"Synthetic zone"},
               {"uid":"upd-1","type":"updatable-object","name":"Synthetic feed"},
               {"uid":"app-1","type":"application-site","name":"Synthetic app"},
               {"uid":"cat-1","type":"application-site-category","name":"Synthetic category"},
               {"uid":"appg-1","type":"application-site-group","name":"Synthetic apps","members":["app-1","cat-1"]},
               {"uid":"accept-01","type":"RulebaseAction","name":"Accept"},
               {"uid":"log-01","type":"Track","name":"Log"},
               {"uid":"targets-01","type":"Global","name":"Policy Targets"},
               {"uid":"odd-1","type":"CpmiSyntheticFuture","name":"Synthetic future"},
               {"uid":"bad-1","type":"bad type;","name":"Synthetic malformed"}],
             "rulebase":[{"uid":"rule-001","type":"access-rule","rule-number":1,"source":["role-1"],"destination":["gw-1"],
               "service":["appg-1"],"action":"accept-01","track":{"type":"log-01"},"install-on":["targets-01"]}]}
            """);
        var objects = new CheckPointPolicyMapper().map(metadata("CP"), List.of(page)).objects();
        java.util.function.Function<String, PolicyObject> object = uid -> objects.get(ref("policy-1", "object", uid));
        for (String uid : List.of("svc-icmp6", "svc-other", "svc-sctp", "svc-dce", "svc-rpc")) {
            assertEquals("service", object.apply(uid).type(), uid); assertEquals("RESOLVED", object.apply(uid).status(), uid);
        }
        assertEquals(List.of("protocol: sctp", "port: 2905"), object.apply("svc-sctp").values());
        for (String uid : List.of("gw-1", "cl-1")) { assertEquals("gateway", object.apply(uid).type()); assertEquals("RESOLVED", object.apply(uid).status()); }
        for (String uid : List.of("role-1", "dyn-1", "dns-1", "zone-1", "upd-1")) assertEquals("DYNAMIC", object.apply(uid).status(), uid);
        assertEquals("access-role", object.apply("role-1").type()); assertEquals("security-zone", object.apply("zone-1").type());
        assertEquals("application", object.apply("app-1").type()); assertEquals("application", object.apply("cat-1").type());
        assertEquals("application-group", object.apply("appg-1").type()); assertEquals(2, object.apply("appg-1").members().size());
        assertEquals("action", object.apply("accept-01").type()); assertEquals("track", object.apply("log-01").type());
        // Policy Targets ("Global") means every package target: it is not an atomic target, so it stays unsupported.
        for (String uid : List.of("targets-01", "odd-1", "bad-1")) {
            assertEquals("unresolved", object.apply(uid).type(), uid); assertEquals("UNSUPPORTED", object.apply(uid).status(), uid);
        }
        assertEquals(List.of("native-type: Global"), object.apply("targets-01").values());
        assertEquals(List.of("native-type: CpmiSyntheticFuture"), object.apply("odd-1").values());
        assertEquals(List.of("native-type: UNKNOWN"), object.apply("bad-1").values());
    }
    /**
     * Check Point represents an address range as ipv4-address-first/-last (and ipv6-address-first/-last); the generic
     * ip-address-first/-last is only an add-address-range request parameter. A multicast address range has the same
     * shape. A wildcard object stays unsupported but keeps its vendor class.
     */
    @Test void checkpointAddressRangesCarryTheirFirstAndLastAddresses() throws Exception {
        var page = new ObjectMapper().readTree("""
            {"uid":"layer-01","name":"Synthetic access","from":1,"to":1,"total":1,
             "objects-dictionary":[
               {"uid":"range-1","type":"address-range","name":"Synthetic range","ipv4-address-first":"192.0.2.10","ipv4-address-last":"192.0.2.20"},
               {"uid":"range-6","type":"address-range","name":"Synthetic range6","ipv6-address-first":"2001:db8::1","ipv6-address-last":"2001:db8::9"},
               {"uid":"mcast-1","type":"multicast-address-range","name":"Synthetic multicast","ipv4-address-first":"233.252.0.1","ipv4-address-last":"233.252.0.9"},
               {"uid":"wild-1","type":"wildcard","name":"Synthetic wildcard","ipv4-address":"192.0.2.0","ipv4-mask-wildcard":"0.0.255.0"},
               {"uid":"accept-01","type":"RulebaseAction","name":"Accept"}],
             "rulebase":[{"uid":"rule-001","type":"access-rule","rule-number":1,"source":["range-1","range-6"],"destination":["mcast-1","wild-1"],
               "service":["range-1"],"action":"accept-01"}]}
            """);
        var objects = new CheckPointPolicyMapper().map(metadata("CP"), List.of(page)).objects();
        java.util.function.Function<String, PolicyObject> object = uid -> objects.get(ref("policy-1", "object", uid));
        assertEquals(List.of("ipv4-address-first: 192.0.2.10", "ipv4-address-last: 192.0.2.20"), object.apply("range-1").values());
        assertEquals(List.of("ipv6-address-first: 2001:db8::1", "ipv6-address-last: 2001:db8::9"), object.apply("range-6").values());
        assertEquals("address", object.apply("mcast-1").type()); assertEquals("RESOLVED", object.apply("mcast-1").status());
        assertEquals(List.of("ipv4-address-first: 233.252.0.1", "ipv4-address-last: 233.252.0.9"), object.apply("mcast-1").values());
        assertEquals("UNSUPPORTED", object.apply("wild-1").status());
        assertTrue(object.apply("wild-1").values().contains("native-type: wildcard"));
    }

    /**
     * An access role's networks component (show-access-role reply field "networks") is kept as opaque object references
     * (networks: <ref>) or networks: any; users, machines and remote access clients are never parsed or stored. Every
     * shape the reference does not pin down stores nothing (no bound). Synthetic documentation addresses only.
     */
    @Test void checkpointAccessRolesKeepOnlyTheirNetworkReferences() throws Exception {
        var page = new ObjectMapper().readTree("""
            {"uid":"layer-01","name":"Synthetic access","from":1,"to":1,"total":1,
             "objects-dictionary":[
               {"uid":"host-1","type":"host","name":"Synthetic host","ipv4-address":"192.0.2.10"},
               {"uid":"net-1","type":"network","name":"Synthetic net","subnet4":"198.51.100.0","mask-length4":24},
               {"uid":"any-1","type":"CpmiAnyObject","name":"Any"},
               {"uid":"role-list","type":"access-role","name":"Synthetic role list",
                "networks":[{"uid":"host-1","name":"Synthetic host","type":"host"},{"uid":"net-1","name":"Synthetic net","type":"network"},
                            {"uid":"net-absent","name":"Synthetic absent","type":"network"}],
                "users":[{"uid":"user-1","name":"OBJ-USER-01","type":"CpmiUser"}],"machines":"any","remote-access-clients":"any"},
               {"uid":"role-any-text","type":"access-role","name":"Synthetic role any","networks":"any","users":"all identified"},
               {"uid":"role-any-object","type":"access-role","name":"Synthetic role any object","networks":[{"uid":"any-x","name":"Any","type":"CpmiAnyObject"}]},
               {"uid":"role-any-ref","type":"access-role","name":"Synthetic role any ref","networks":[{"uid":"any-1","name":"Any"}]},
               {"uid":"role-missing","type":"access-role","name":"Synthetic role missing","users":[{"uid":"user-1","name":"OBJ-USER-01","type":"CpmiUser"}]},
               {"uid":"role-empty","type":"access-role","name":"Synthetic role empty","networks":[]},
               {"uid":"role-null","type":"access-role","name":"Synthetic role null","networks":null},
               {"uid":"role-nouid","type":"access-role","name":"Synthetic role no uid","networks":[{"uid":"net-1"},{"name":"Synthetic net"}]},
               {"uid":"accept-01","type":"RulebaseAction","name":"Accept"}],
             "rulebase":[{"uid":"rule-001","type":"access-rule","rule-number":1,"source":["role-list","role-any-text"],"destination":["host-1"],
               "service":["any-1"],"action":"accept-01","install-on":["any-1"],"time":["any-1"]}]}
            """);
        var objects = new CheckPointPolicyMapper().map(metadata("CP"), List.of(page)).objects();
        java.util.function.Function<String, String> id = uid -> ref("policy-1", "object", uid);
        java.util.function.Function<String, PolicyObject> object = uid -> objects.get(id.apply(uid));
        var list = object.apply("role-list");
        assertEquals("access-role", list.type()); assertEquals("DYNAMIC", list.status()); assertEquals(List.of(), list.members());
        assertEquals(List.of("networks: " + id.apply("host-1"), "networks: " + id.apply("net-1"), "networks: " + id.apply("net-absent")), list.values());
        // A referenced network outside the dictionary is the usual UNRESOLVED stub (no values): shadowing then has no bound.
        assertEquals("UNRESOLVED", object.apply("net-absent").status());
        assertEquals("RESOLVED", object.apply("net-1").status());
        assertEquals(List.of("networks: any"), object.apply("role-any-text").values());
        assertEquals(List.of("networks: any"), object.apply("role-any-object").values());
        assertEquals(List.of("networks: " + id.apply("any-1")), object.apply("role-any-ref").values());
        assertEquals("any", object.apply("any-1").type());
        for (String uid : List.of("role-missing", "role-empty", "role-null", "role-nouid")) {
            assertEquals(List.of(), object.apply(uid).values(), uid); assertEquals("DYNAMIC", object.apply(uid).status(), uid);
        }
        // Identities are not parsed: no user object, no value naming one.
        assertNull(object.apply("user-1"));
        assertTrue(objects.values().stream().flatMap(o -> o.values().stream()).noneMatch(v -> v.contains("OBJ-USER-01") || v.contains("identified")));
        assertTrue(objects.values().stream().noneMatch(o -> o.name().contains("OBJ-USER-01")));
    }
    /**
     * A group with exclusion (Management API type group-with-exclusion, reply fields "include" and "except") keeps its two operands as
     * opaque references and stays UNSUPPORTED for every engine that does not read them. Anything but exactly one reference each
     * stores nothing. Synthetic documentation addresses only.
     */
    @Test void checkpointGroupWithExclusionKeepsItsTwoOperandReferencesAndStaysUnsupported() throws Exception {
        var page = new ObjectMapper().readTree("""
            {"uid":"layer-01","name":"Synthetic access","from":1,"to":1,"total":1,
             "objects-dictionary":[
               {"uid":"net-1","type":"network","name":"Synthetic net","subnet4":"198.51.100.0","mask-length4":24},
               {"uid":"host-1","type":"host","name":"Synthetic host","ipv4-address":"198.51.100.5"},
               {"uid":"excl-ok","type":"group-with-exclusion","name":"Synthetic exclusion","include":{"uid":"net-1","type":"network"},"except":{"uid":"host-1","type":"host"}},
               {"uid":"excl-text","type":"group-with-exclusion","name":"Synthetic exclusion text","include":"net-1","except":"host-1"},
               {"uid":"excl-no-except","type":"group-with-exclusion","name":"Synthetic exclusion one operand","include":{"uid":"net-1"}},
               {"uid":"excl-no-uid","type":"group-with-exclusion","name":"Synthetic exclusion no uid","include":{"uid":"net-1"},"except":{"name":"x"}},
               {"uid":"excl-missing","type":"group-with-exclusion","name":"Synthetic exclusion absent operand","include":{"uid":"net-1"},"except":{"uid":"host-absent"}},
               {"uid":"accept-01","type":"RulebaseAction","name":"Accept"},{"uid":"any-1","type":"CpmiAnyObject","name":"Any"}],
             "rulebase":[{"uid":"rule-001","type":"access-rule","rule-number":1,"source":["excl-ok","excl-text","excl-no-except","excl-no-uid","excl-missing"],"destination":["any-1"],
               "service":["any-1"],"action":"accept-01","install-on":["any-1"],"time":["any-1"]}]}
            """);
        var objects = new CheckPointPolicyMapper().map(metadata("CP"), List.of(page)).objects();
        java.util.function.Function<String, String> id = uid -> ref("policy-1", "object", uid);
        var ok = objects.get(id.apply("excl-ok"));
        assertEquals("group", ok.type()); assertEquals("UNSUPPORTED", ok.status()); assertEquals(List.of(), ok.members());
        assertEquals(List.of("include: " + id.apply("net-1"), "except: " + id.apply("host-1")), ok.values());
        assertEquals(ok.values(), objects.get(id.apply("excl-text")).values());
        for (String uid : List.of("excl-no-except", "excl-no-uid")) { assertEquals(List.of(), objects.get(id.apply(uid)).values(), uid); assertEquals("UNSUPPORTED", objects.get(id.apply(uid)).status(), uid); }
        // An operand outside the dictionary is the usual UNRESOLVED stub: the collection gap stays visible to the analysis.
        assertEquals("UNRESOLVED", objects.get(id.apply("host-absent")).status());
        assertEquals(List.of("include: " + id.apply("net-1"), "except: " + id.apply("host-absent")), objects.get(id.apply("excl-missing")).values());
    }
    @Test void checkpointRejectsMissingPagesAndRetainsRepeatedInlineOccurrences() throws Exception {
        var json = new ObjectMapper().readTree(fixture("check-point.json"));
        var first = (com.fasterxml.jackson.databind.node.ObjectNode) json.get(0);
        var parser = new CheckPointPolicyMapper();
        first.put("total", 3);
        assertThrows(IllegalArgumentException.class, () -> parser.map(metadata("CP"), List.of(first)));
        first.put("total", 2);
        var second = (com.fasterxml.jackson.databind.node.ObjectNode) first.path("rulebase").get(0).path("rulebase").get(1);
        second.put("inline-layer", "layer-02");
        var snapshot = parser.map(metadata("CP"), List.of(first, json.get(1)));
        var occurrences = snapshot.sections().stream().filter(s -> s.parentRuleId() != null).toList();
        assertEquals(2, occurrences.size());
        assertNotEquals(occurrences.get(0).parentRuleId(), occurrences.get(1).parentRuleId());
        assertNotEquals(occurrences.get(0).rules().get(0).id(), occurrences.get(1).rules().get(0).id());
        assertEquals(occurrences.get(0).rules().get(0).uuid(), occurrences.get(1).rules().get(0).uuid());
    }
    @Test void panoramaPreservesManagementOrderInheritanceGroupsAndMultiVsysTargets() throws Exception {
        var parser = new PanoramaPolicyMapper();
        var snapshot = parser.map(metadata("PAN"), fixture("panorama.xml"), "Synthetic child", Map.of("Synthetic child", "Synthetic parent"), false);
        var rules = snapshot.sections().stream().flatMap(s -> s.rules().stream()).toList();
        assertEquals(List.of("uuid-01", "uuid-02", "uuid-03", "uuid-04", "uuid-05", "uuid-06"), rules.stream().map(Rule::uuid).toList());
        assertEquals(2, snapshot.metadata().targets().size());
        assertTrue(rules.get(0).source().negated()); assertEquals(false, rules.get(0).enabled());
        // PAN-OS omits the default: a rule entry without a <disabled> leaf is enabled, never "unknown".
        assertTrue(rules.stream().skip(1).allMatch(r -> Boolean.TRUE.equals(r.enabled())), "absent <disabled> means enabled");
        assertTrue(snapshot.objects().values().stream().anyMatch(o -> o.status().equals("DYNAMIC")));
        assertTrue(snapshot.objects().values().stream().anyMatch(o -> o.type().equals("application-group")));
        assertTrue(snapshot.objects().values().stream().anyMatch(o -> o.type().equals("tag")));
        assertEquals(List.of("ip-netmask: 198.51.100.8/32"), snapshot.objects().get(ref("policy-1", "address", "Synthetic address")).values());
        var ancestor = parser.map(metadata("PAN"), fixture("panorama.xml"), "Synthetic child", Map.of("Synthetic child", "Synthetic parent"), true);
        assertEquals(List.of("ip-netmask: 192.0.2.8/32"), ancestor.objects().get(ref("policy-1", "address", "Synthetic address")).values());
        var shared = parser.map(metadata("PAN"), fixture("panorama.xml"), "", Map.of(), false);
        assertEquals(2, shared.sections().stream().mapToInt(s -> s.rules().size()).sum());
    }
    @Test void panoramaRejectsDtdMissingParentsAndHierarchyCycles() throws Exception {
        var parser = new PanoramaPolicyMapper(); String xml = fixture("panorama.xml");
        assertThrows(RuntimeException.class, () -> parser.map(metadata("PAN"), "<!DOCTYPE config [<!ENTITY x SYSTEM 'file:///never-read'>]><config>&x;</config>", "", Map.of(), false));
        assertThrows(IllegalArgumentException.class, () -> parser.map(metadata("PAN"), xml, "Synthetic child", Map.of("Synthetic child", "missing"), false));
        assertThrows(IllegalArgumentException.class, () -> parser.map(metadata("PAN"), xml, "Synthetic child", Map.of("Synthetic child", "Synthetic child"), false));
    }
    @Test void panoramaScheduleReferencesResolveInSharedAndDeviceGroupScopes() {
        String xml = "<config><shared><schedule><entry name='OBJ-TIME-01'><schedule-type><recurring><daily><member>08:00-18:00</member></daily></recurring></schedule-type></entry></schedule>"
                + "<pre-rulebase><security><rules><entry name='OBJ-RULE-01' uuid='uuid-1'><schedule>OBJ-TIME-01</schedule></entry></rules></security></pre-rulebase></shared>"
                + "<devices><entry><device-group><entry name='DOM-TANGO-01'><schedule><entry name='OBJ-TIME-02'><schedule-type><non-recurring><member>2026/10/01@00:00-2026/10/31@23:59</member></non-recurring></schedule-type></entry></schedule>"
                + "<post-rulebase><security><rules><entry name='OBJ-RULE-02' uuid='uuid-2'><schedule>OBJ-TIME-02</schedule></entry></rules></security></post-rulebase></entry></device-group></entry></devices></config>";
        var snapshot = new PanoramaPolicyMapper().map(metadata("PAN"), xml, "DOM-TANGO-01", Map.of(), false);
        var rules = snapshot.sections().stream().flatMap(s -> s.rules().stream()).toList();
        assertEquals(2, rules.size());
        for (var rule : rules) assertNotNull(snapshot.objects().get(rule.extras().get("schedule").get(0)).schedule());
        assertEquals("recurring", snapshot.objects().get(rules.get(0).extras().get("schedule").get(0)).schedule().kind());
        assertEquals("one-time", snapshot.objects().get(rules.get(1).extras().get("schedule").get(0)).schedule().kind());
    }

    private com.fasterxml.jackson.databind.JsonNode accessPage(int from, int to, int total, String... nodes) throws Exception {
        return new ObjectMapper().readTree("{\"uid\":\"layer-p\",\"name\":\"Synthetic layer\",\"from\":" + from + ",\"to\":" + to + ",\"total\":" + total
                + ",\"rulebase\":[" + String.join(",", nodes) + "]}");
    }
    private static String sec(String uid, String name, String... rules) {
        return "{\"type\":\"access-section\",\"uid\":\"" + uid + "\",\"name\":\"" + name + "\",\"rulebase\":[" + String.join(",", rules) + "]}";
    }
    private static String rule(String uid, String extra) {
        return "{\"type\":\"access-rule\",\"uid\":\"" + uid + "\",\"name\":\"" + uid + "\"" + extra + "}";
    }
    @Test void checkpointJoinsASectionThatSpansApiPagesButKeepsDistinctOnesApart() throws Exception {
        var pages = List.of(
                accessPage(1, 3, 6, sec("s-a", "Alpha", rule("r1", ""), rule("r2", "")), sec("s-b", "Beta", rule("r3", ""))),
                accessPage(4, 6, 6, sec("s-b", "Beta", rule("r4", ""), rule("r5", "")), sec("s-a2", "Alpha", rule("r6", ""))));
        var snapshot = new CheckPointPolicyMapper().map(metadata("CP"), pages);
        assertEquals(List.of("Alpha", "Beta", "Alpha"), snapshot.sections().stream().map(Section::name).toList());
        assertEquals(List.of("r3", "r4", "r5"), snapshot.sections().get(1).rules().stream().map(Rule::uuid).toList());
        var split = snapshot.sections().get(1);
        assertEquals(ref(ref(ref("policy-1", "layer-p", ""), "s-b"), "r3"), split.id());
        assertEquals(ref(ref(ref("policy-1", "layer-p", ""), "s-b"), "r3"), split.rules().get(0).id());
        assertEquals(ref(ref(ref("policy-1", "layer-p", ""), "s-b"), "r4"), split.rules().get(1).id());
    }
    @Test void checkpointDoesNotJoinAnInlineLayerWithItsParentOrAcrossParents() throws Exception {
        var inlinePage = new ObjectMapper().readTree("{\"uid\":\"layer-i\",\"name\":\"Synthetic inline\",\"from\":1,\"to\":1,\"total\":1,\"rulebase\":[" + rule("i1", "") + "]}");
        var parent = accessPage(1, 2, 2, sec("s-a", "Synthetic layer", rule("r1", ""), rule("r2", ",\"inline-layer\":\"layer-i\"")));
        var snapshot = new CheckPointPolicyMapper().map(metadata("CP"), List.of(parent, inlinePage));
        assertEquals(2, snapshot.sections().size());
        assertNull(snapshot.sections().get(0).parentRuleId()); assertNotNull(snapshot.sections().get(1).parentRuleId());
        assertEquals("Synthetic layer", snapshot.sections().get(0).name()); assertEquals("Synthetic inline", snapshot.sections().get(1).name());
    }
    @Test void mergeAdjacentJoinsOnlyNeighboursWithTheSameKeyNameSourceAndParent() {
        Rule r1 = new Rule("a", "a", 1, "", true, new Cell(List.of(), false), new Cell(List.of(), false), new Cell(List.of(), false), new Cell(List.of(), false), "", "", "", Map.of());
        Rule r2 = new Rule("b", "b", 2, "", true, new Cell(List.of(), false), new Cell(List.of(), false), new Cell(List.of(), false), new Cell(List.of(), false), "", "", "", Map.of());
        var s1 = new Section("s1", "N", "CP access layer", null, List.of(r1));
        var s2 = new Section("s2", "N", "CP access layer", null, List.of(r2));
        var other = new Section("o", "M", "CP access layer", null, List.of());
        var merged = PolicySnapshot.mergeAdjacent(List.of(s1, s2), s -> "k");
        assertEquals(1, merged.size()); assertEquals("s1", merged.get(0).id()); assertEquals(List.of(r1, r2), merged.get(0).rules());
        assertEquals(3, PolicySnapshot.mergeAdjacent(List.of(s1, other, s2), s -> "k").size());
        assertEquals(2, PolicySnapshot.mergeAdjacent(List.of(s1, s2), s -> null).size());
        assertEquals(2, PolicySnapshot.mergeAdjacent(List.of(s1, new Section("s3", "N", "CP access layer", "p", List.of(r2))), s -> "k").size());
        var snapshot = new PolicySnapshot(metadata("CP"), List.of(s1, s2, other), Map.of());
        assertEquals(List.of("s1", "o"), snapshot.withPageSplitsMerged().sections().stream().map(Section::id).toList());
        var pan = new PolicySnapshot(metadata("PAN"), List.of(s1, s2), Map.of());
        assertSame(pan, pan.withPageSplitsMerged());
    }
    /** P1 part A: an inline-layer parent whose action the reply does not name is "Apply Layer"; nothing else is renamed. */
    @Test void inlineLayerParentWithUnnamedActionIsApplyLayerAndNothingElseIs() throws Exception {
        var page = new ObjectMapper().readTree("""
            {"uid":"layer-p","name":"Synthetic layer","from":1,"to":4,"total":4,
             "objects-dictionary":[{"uid":"act-drop","type":"RulebaseAction","name":"Drop"}],
             "rulebase":[
               {"type":"access-rule","uid":"p1","name":"p1","action":"act-unknown","inline-layer":"layer-i"},
               {"type":"access-rule","uid":"p2","name":"p2","action":"act-drop","inline-layer":"layer-i"},
               {"type":"access-rule","uid":"p3","name":"p3","action":"act-unknown"},
               {"type":"access-rule","uid":"p4","name":"p4","action":"act-stored","inline-layer":"layer-i"}]}""");
        var stored = new CheckPointPolicyMapper.InventoryObject("act-stored", new ObjectMapper().readTree(
            "{\"uid\":\"act-stored\",\"type\":\"RulebaseAction\",\"name\":\"Accept\"}"), null, java.time.Instant.parse("2026-10-01T11:00:00Z"));
        var rules = new CheckPointPolicyMapper().map(metadata("CP"), List.of(page), List.of(), uid -> uid.equals("act-stored") ? stored : null)
            .sections().stream().flatMap(s -> s.rules().stream()).collect(java.util.stream.Collectors.toMap(Rule::uuid, Rule::action));
        assertEquals("Apply Layer", rules.get("p1"));
        assertEquals("Drop", rules.get("p2"));      // a named action is never replaced
        assertEquals("UNKNOWN", rules.get("p3"));   // no inline layer: stays unknown
        assertEquals("Accept", rules.get("p4"));    // the stored inventory names it
    }
    /** P1 part A soundness: source-port and exp reach (match-for-any is not kept) the snapshot instead of being dropped. */
    @Test void sourcePortAndServiceQualifiersSurviveMapping() throws Exception {
        var page = new ObjectMapper().readTree("""
            {"uid":"layer-p","name":"Synthetic layer","from":1,"to":1,"total":1,
             "objects-dictionary":[{"uid":"svc","type":"service-tcp","name":"OBJ-SVC-01","port":"443","source-port":"1024-2048","match-for-any":true},
                                   {"uid":"svc-o","type":"service-other","name":"OBJ-SVC-02","exp":"synthetic"}],
             "rulebase":[{"type":"access-rule","uid":"r1","name":"r1","service":["svc","svc-o"]}]}""");
        var snapshot = new CheckPointPolicyMapper().map(metadata("CP"), List.of(page));
        var tcp = snapshot.objects().get(ref("policy-1", "object", "svc"));
        assertTrue(tcp.values().contains("source-port: 1024-2048")); assertTrue(tcp.values().contains("port: 443"));
        assertTrue(tcp.values().stream().noneMatch(v -> v.startsWith("match-for-any"))); // a flag, not a constraint: must not make the service unresolvable
        assertTrue(snapshot.objects().get(ref("policy-1", "object", "svc-o")).values().contains("exp: synthetic"));
    }
    private static final String TIME_STUB = "{\"uid\":\"t1\",\"type\":\"time\",\"name\":\"OBJ-TIME-01\"}";
    private com.securityexpert.nexus.ui2.policy.PolicySchedule joined(String stub, String inventoryTime, String collectedAt) throws Exception {
        var mapper = new ObjectMapper();
        var page = mapper.readTree("{\"uid\":\"layer-p\",\"name\":\"L\",\"from\":1,\"to\":1,\"total\":1,\"objects-dictionary\":[" + stub
            + "],\"rulebase\":[{\"type\":\"access-rule\",\"uid\":\"r1\",\"name\":\"r1\",\"time\":[\"t1\"]}]}");
        var node = mapper.readTree(inventoryTime);
        var found = new CheckPointPolicyMapper.InventoryObject("t1", node, CheckPointSchedule.parse(node), java.time.Instant.parse(collectedAt));
        return new CheckPointPolicyMapper().map(metadata("CP"), List.of(page), List.of(), uid -> uid.equals("t1") ? found : null)
            .objects().get(ref("policy-1", "object", "t1")).schedule();
    }
    /** P1 part A (I9): a dictionary time stub is joined with the stored inventory schedule, only when the stub parses unknown. */
    @Test void dictionaryTimeStubJoinsTheStoredInventorySchedule() throws Exception {
        String full = "{\"uid\":\"t1\",\"type\":\"time\",\"name\":\"OBJ-TIME-01\",\"start-now\":true,\"end\":{\"iso-8601\":\"2026-09-01T10:00+0300\"}}";
        var joined = joined(TIME_STUB, full, "2026-10-01T00:00:00Z");
        assertEquals("one-time", joined.kind()); assertEquals("2026-09-01T10:00", joined.end());
        assertEquals("expired", joined.status(java.time.Instant.parse("2026-10-01T00:00:00Z")));
        // An inventory older than the age bound is not used: the stub stays unknown.
        assertEquals("unknown", joined(TIME_STUB, full, "2026-09-01T00:00:00Z").kind());
        // A dictionary entry that already parses is never replaced by the inventory.
        String own = "{\"uid\":\"t1\",\"type\":\"time\",\"name\":\"OBJ-TIME-01\",\"end-never\":true}";
        assertEquals("always", joined(own, full, "2026-10-01T00:00:00Z").status(java.time.Instant.parse("2026-10-01T00:00:00Z")));
        // An inventory entry that itself parses unknown cannot widen or narrow anything.
        assertEquals("unknown", joined(TIME_STUB, TIME_STUB, "2026-10-01T00:00:00Z").kind());
    }
}
