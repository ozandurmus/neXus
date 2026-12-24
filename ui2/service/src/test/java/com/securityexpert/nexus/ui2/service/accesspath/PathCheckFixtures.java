package com.securityexpert.nexus.ui2.service.accesspath;

import static com.securityexpert.nexus.ui2.policy.PolicySnapshot.ref;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.accesspath.AccessPathStore;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.service.pathanalysis.engine.PathEngine;
import com.securityexpert.nexus.ui2.service.pathanalysis.engine.PathQuery;
import com.securityexpert.nexus.ui2.service.pathanalysis.engine.PathResult;
import com.securityexpert.nexus.ui2.service.pathanalysis.query.InMemoryPathPolicyCatalog;
import com.securityexpert.nexus.ui2.service.pathanalysis.query.PathFirewallRules;
import com.securityexpert.nexus.ui2.service.pathanalysis.query.PathPolicyBinder;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyBuilder;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyFixtures;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyGraph;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyInput;

/**
 * A synthetic estate for the path check: client LAN, FW-TANGO-04, a transit segment, FW-BRAVO-02, server LAN. FW-TANGO-04
 * also routes 203.0.113.64/26 to 192.0.2.6, an address no read device holds (a switch nobody has read). Both policies permit
 * TCP 443 and drop the rest. Documentation addresses only.
 */
final class PathCheckFixtures {

    static final Instant NOW = Instant.parse("2026-11-04T08:00:00Z");
    static final Instant ANSWERED = Instant.parse("2026-11-04T07:30:00Z");
    static final String CLIENT = "198.51.100.10";
    static final String SERVER = "203.0.113.10";
    static final String BEHIND_SWITCH = "203.0.113.70";
    static final String T04 = "FW-TANGO-04";
    static final String B02 = "FW-BRAVO-02";
    static final String T_ALLOW = "uid-t04-allow";
    static final String T_CLEAN = "uid-t04-cleanup";
    static final String B_ALLOW = "uid-b02-allow";

    private static final ObjectMapper JSON = new ObjectMapper();

    private static final String ESTATE = """
            {"devices": [
              {"device_id": "dev-t04", "vendor": "check_point", "hostname": "FW-TANGO-04",
               "run": {"run_id": "run-t04", "collected_at": "2026-11-04T06:00:00Z", "contexts": [{"context": "physical",
                 "interfaces": [
                   {"name": "eth1", "addresses": [{"address": "198.51.100.1/26", "role": "member"}]},
                   {"name": "eth2", "addresses": [{"address": "192.0.2.1/29", "role": "member"}]}],
                 "routes": [
                   {"destination": "198.51.100.0/26", "interface": "eth1", "protocol": "kernel", "kind": "CONNECTED", "active": true},
                   {"destination": "192.0.2.0/29", "interface": "eth2", "protocol": "kernel", "kind": "CONNECTED", "active": true},
                   {"destination": "203.0.113.0/26", "next_hop": "192.0.2.2", "interface": "eth2", "protocol": "static", "kind": "IP", "active": true},
                   {"destination": "203.0.113.64/26", "next_hop": "192.0.2.6", "interface": "eth2", "protocol": "static", "kind": "IP", "active": true}]}]}},
              {"device_id": "dev-b02", "vendor": "check_point", "hostname": "FW-BRAVO-02",
               "run": {"run_id": "run-b02", "collected_at": "2026-11-04T06:00:00Z", "contexts": [{"context": "physical",
                 "interfaces": [
                   {"name": "eth1", "addresses": [{"address": "192.0.2.2/29", "role": "member"}]},
                   {"name": "eth2", "addresses": [{"address": "203.0.113.1/26", "role": "member"}]}],
                 "routes": [
                   {"destination": "192.0.2.0/29", "interface": "eth1", "protocol": "kernel", "kind": "CONNECTED", "active": true},
                   {"destination": "203.0.113.0/26", "interface": "eth2", "protocol": "kernel", "kind": "CONNECTED", "active": true},
                   {"destination": "198.51.100.0/26", "next_hop": "192.0.2.1", "interface": "eth1", "protocol": "static", "kind": "IP", "active": true}]}]}}
            ]}
            """;

    private PathCheckFixtures() {
    }

    static TopologyGraph graph() {
        try {
            return TopologyBuilder.build(new TopologyInput("tps-path-check", NOW,
                    TopologyFixtures.devices(JSON.readTree(ESTATE)), List.of(),
                    "synthetic-path-check-salt-000000001".getBytes(StandardCharsets.UTF_8)));
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    static InMemoryPathPolicyCatalog catalog() {
        return new InMemoryPathPolicyCatalog()
                .add(policy("policy-synthetic-t04", "dev-t04", T_ALLOW, T_CLEAN))
                .add(policy("policy-synthetic-b02", "dev-b02", B_ALLOW, "uid-b02-cleanup"));
    }

    private static PolicySnapshot policy(String id, String device, String allow, String cleanup) {
        Map<String, PolicySnapshot.PolicyObject> objects = new LinkedHashMap<>();
        for (var object : List.of(
                new PolicySnapshot.PolicyObject(ref(id, "any"), "ANY", "any", List.of(), List.of(), "RESOLVED"),
                new PolicySnapshot.PolicyObject(ref(id, "https"), "OBJ-HTTPS", "service", List.of(),
                        List.of("protocol: tcp", "port: 443"), "RESOLVED"),
                new PolicySnapshot.PolicyObject(ref(id, "targets"), "Policy Targets", "unresolved", List.of(),
                        List.of("native-type: Global"), "UNSUPPORTED"))) {
            objects.put(object.id(), object);
        }
        var metadata = new PolicySnapshot.Metadata(id, "mds-1", "MGR-BRAVO-01", "CP", "domain-1", "DOM-TANGO-01", id,
                "2026-11-04T05:00:00Z", "", List.of(new PolicySnapshot.Target(device, "FW-" + device, "", "UNKNOWN")));
        List<PolicySnapshot.Rule> rules = List.of(rule(id, allow, 1, "https", "Accept"), rule(id, cleanup, 2, "any", "Drop"));
        return new PolicySnapshot(metadata, List.of(new PolicySnapshot.Section(ref(id, "layer"), "OBJ-SECTION-01",
                "CP access layer", null, rules),
                new PolicySnapshot.Section(ref(id, "nat"), "NAT", "CP NAT rulebase", null, List.of())), objects, List.of());
    }

    private static PolicySnapshot.Rule rule(String policy, String uid, int number, String service, String action) {
        var any = new PolicySnapshot.Cell(List.of(ref(policy, "any")), false);
        return new PolicySnapshot.Rule(ref(policy, "rule", uid), uid, number, "RULE-" + number, true, any, any,
                new PolicySnapshot.Cell(List.of(ref(policy, service)), false), new PolicySnapshot.Cell(List.of(), false),
                action, "Log", "", Map.of("install-on", List.of(ref(policy, "targets")), "time", List.of(ref(policy, "any")),
                        "layer-name", List.of("LAYER-ALPHA")));
    }

    static PathResult path(TopologyGraph graph, String source, String destination) {
        return PathEngine.analyze(graph, new PathPolicyBinder(catalog()).forQuery(NOW),
                PathQuery.of(source, destination, "tcp", 443), NOW);
    }

    static Map<String, PathComparator.Firewall> firewalls(TopologyGraph graph) {
        return PathComparator.firewalls(graph, new PathFirewallRules(catalog()).forRun());
    }

    // ------------------------------------------------------------------ the stored Tufin answer

    /** A rule row as the access path report stores it. */
    static AccessPathStore.RuleRow row(String firewall, String uid, String note) {
        return new AccessPathStore.RuleRow(firewall, "Checkpoint", "NOTE", "1", "synthetic", uid, "[]", false, "[]", false,
                "[]", false, "[{\"name\":\"Any\",\"type\":null}]", note.startsWith("PERMITS") ? "Accept" : "Drop", "Network",
                note, false, null, null, null);
    }

    static List<AccessPathStore.RuleRow> bothPermit() {
        return List.of(row(T04, T_ALLOW, "PERMITS"), row(B02, B_ALLOW, "PERMITS"));
    }

    /** The detail JSON of one route crossing these firewalls in order, all mandatory. */
    static String route(String... firewalls) {
        return detail(false, Arrays.stream(firewalls).map(f -> Map.entry(f, true)).toList());
    }

    static String detail(boolean incomplete, List<Map.Entry<String, Boolean>> firewalls) {
        Map<String, Object> route = new LinkedHashMap<>();
        route.put("verdict", "OPEN");
        route.put("hops", firewalls.stream().map(f -> Map.of("name", f.getKey(), "type", "mgmt", "vendor", "Checkpoint"))
                .collect(Collectors.toCollection(ArrayList::new)));
        route.put("firewalls", firewalls.stream().map(f -> Map.of("name", f.getKey(), "vendor", "Checkpoint",
                "mandatory", f.getValue(), "verdict", "PERMITS_SPECIFIC")).toList());
        try {
            return JSON.writeValueAsString(Map.of("routes", List.of(route), "blockingFirewalls", List.of(), "pathIncomplete",
                    incomplete));
        } catch (JsonProcessingException e) {
            throw new UncheckedIOException(e);
        }
    }

    static AccessPathStore.Pair pair(int number, String source, String destination, String verdict, String detail,
            List<AccessPathStore.RuleRow> rules) {
        return new AccessPathStore.Pair(number, source, destination, "tcp:443", "DONE", null, verdict, ANSWERED, detail, 0, 0,
                0, rules);
    }
}
