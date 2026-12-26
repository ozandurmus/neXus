package com.securityexpert.nexus.ui2.worker.accesspath;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.function.Function;
import java.util.function.Supplier;
import java.util.stream.Collectors;
import java.util.stream.IntStream;

import org.junit.jupiter.api.Test;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.accesspath.AccessPathEngine;
import com.securityexpert.nexus.ui2.accesspath.rulequery.RuleQueryInput;
import com.securityexpert.nexus.ui2.accesspath.sourcereach.PanoramaDefaultPorts;
import com.securityexpert.nexus.ui2.persistence.policy.PolicySnapshotRepository;
import com.securityexpert.nexus.ui2.persistence.accesspath.AccessPathStore;
import com.securityexpert.nexus.ui2.persistence.accesspath.TufinRuleQueryStore;
import com.securityexpert.nexus.ui2.worker.transport.https.PinnedManagementGet;
import com.securityexpert.nexus.ui2.worker.transport.xmlapi.PanCredentialMaterial;

class TufinRuleQueryRunnerTest {

    private static final String API = "/securetrack/api/devices";

    private static final String DEVICES = """
            {"devices":{"device":[
              {"id":1,"name":"DOM-SYNTHETIC","vendor":"Checkpoint","model":"cp_mds","virtual_type":"management"},
              {"id":2,"name":"FW-TANGO-04","vendor":"Checkpoint","model":"cp_gateway","parent_id":1,
               "installed_policy":"synthetic-policy","ip":"192.0.2.20"},
              {"id":3,"name":"FW-TANGO-05","vendor":"Checkpoint","model":"cp_gateway","parent_id":1,"ip":"  "}]}}
            """;

    private static final String NETWORK_OBJECTS = """
            {"network_objects":{"total":1,"network_object":[
              {"uid":"u-web","name":"web-host","type":"host","class_name":"host_plain","ip":"198.51.100.10"}]}}
            """;

    private static final String SERVICES = """
            {"services":{"service":{"uid":"u-https","name":"https","type":"tcp_service","min":443,"max":443}}}
            """;

    private final List<String> requests = Collections.synchronizedList(new ArrayList<>());
    private final Store store = new Store();
    private Function<String, PinnedManagementGet.Reply> server = this::estate;
    private EstateFacts facts = (name, family) -> new EstateFacts.Facts(null, List.of("203.0.113.0/24"), Set.of("outside"),
            Map.of(), "synthetic-policy", Instant.parse("2026-01-02T03:04:05Z"));

    private Supplier<List<PanoramaDefaultPorts.Entry>> panorama = List::of;
    private int panoramaReads;

    // ------------------------------------------------------------------ the synthetic server

    private static String rule(int number) {
        return """
                {"id":%d,"uid":"uid-%d","rule_number":%d,"name":"synthetic-%d","action":"Accept","disabled":false,
                 "binding":[{"policy":{"name":"synthetic-policy"}}],"src_network":[{"display_name":"Any"}],
                 "dst_network":[{"uid":"u-web","name":"web-host"}],"dst_service":[{"uid":"u-https","name":"https"}],
                 "users":[{"name":"Any"}],"src_networks_negated":false}""".formatted(1000 + number, number, number, number);
    }

    private static String rules(int first, int count, Integer total) {
        String list = IntStream.range(first, first + count).mapToObj(TufinRuleQueryRunnerTest::rule)
                .collect(Collectors.joining(","));
        return "{\"rules\":{" + (total == null ? "" : "\"total\":" + total + ",") + "\"rule\":[" + list + "]}}";
    }

    private static PinnedManagementGet.Reply ok(String body) {
        return new PinnedManagementGet.Reply(200, body.getBytes(StandardCharsets.UTF_8), false, null);
    }

    private static PinnedManagementGet.Reply status(int status) {
        return new PinnedManagementGet.Reply(status, new byte[0], false, null);
    }

    private PinnedManagementGet.Reply estate(String path) {
        if (path.equals(API)) return ok(DEVICES);
        if (path.startsWith(API + "/2/rules?")) return ok("{\"rules\":\"\"}");
        if (path.startsWith(API + "/1/rules?")) return ok(rules(1, 1, 1));
        if (path.startsWith(API + "/1/network_objects?")) return ok(NETWORK_OBJECTS);
        if (path.startsWith(API + "/1/services?")) return ok(SERVICES);
        return status(404);
    }

    private TufinPathClient client() {
        String secret = UUID.randomUUID().toString();
        return new TufinPathClient((path, headers, timeout, maxBytes) -> {
            requests.add(path);
            return server.apply(path);
        }, () -> new PanCredentialMaterial("synthetic-reader", secret.toCharArray()));
    }

    private void run(String type, String... targets) {
        run(RuleQueryInput.of(type, List.of(targets), List.of(), List.of("198.51.100.0/24"), null, null, false, false, false,
                null));
    }

    private void run(RuleQueryInput input) {
        try {
            store.kind = input.type().name();
            store.input = new ObjectMapper().writeValueAsString(input);
        } catch (JsonProcessingException impossible) {
            throw new IllegalStateException(impossible);
        }
        AccessPathStore connection = (AccessPathStore) java.lang.reflect.Proxy.newProxyInstance(getClass().getClassLoader(),
                new Class<?>[] {AccessPathStore.class}, (proxy, method, args) -> {
                    assertEquals("settings", method.getName());
                    return Optional.of(new AccessPathStore.Settings("tufin.example.invalid", 443, true, "synthetic-reference",
                            Instant.EPOCH));
                });
        new TufinRuleQueryRunner(connection, store, settings -> new TufinRuleReader(client()), () -> facts,
                () -> {
                    panoramaReads++;
                    return panorama.get();
                }, Clock.fixed(Instant.parse("2026-01-02T04:00:00Z"), ZoneOffset.UTC)).runOnce();
    }

    /** An internet query of FW-TANGO-04 that gives no public network. */
    private void runWithoutPublicNetworks(String type) {
        run(RuleQueryInput.of(type, List.of("FW-TANGO-04"), List.of(), List.of(), null, null, false, false, false, null));
    }

    private long asked(String part) {
        return requests.stream().filter(r -> r.contains(part)).count();
    }

    // ------------------------------------------------------------------ a whole run

    @Test
    void aGatewaysRulesAreReadFromItsDomainAndAnUnknownNameIsReported() {
        run("OPEN_FROM_INTERNET", "fw-tango-04", "FW-NOWHERE-09");

        assertEquals("DONE", store.state);
        assertTrue(store.result.contains("\"unknownTargets\":[\"FW-NOWHERE-09\"]"), store.result);
        TufinRuleQueryStore.Firewall firewall = store.firewalls.get(1);
        assertEquals("DONE", firewall.state());
        assertTrue(firewall.summaryJson().contains("\"rulesFrom\":\"DOM-SYNTHETIC\""), firewall.summaryJson());
        assertTrue(firewall.summaryJson().contains("\"installedPolicySource\":\"TUFIN\""));
        assertEquals(1, store.rows.get(1).size());
        TufinRuleQueryStore.ResultRow row = store.rows.get(1).get(0);
        assertEquals("HIT", row.section());
        assertEquals("ANY_SOURCE", row.group());
        assertTrue(row.ruleJson().contains("\"ruleName\":\"synthetic-1\""), row.ruleJson());
        assertEquals(1, asked("/1/network_objects?start=0&count=1000"));
    }

    @Test
    void aFirewallWithoutInventoryIsNotReadForTheInternetQueriesOnly() {
        facts = (name, family) -> EstateFacts.Facts.missing("NOT_IN_INVENTORY");

        runWithoutPublicNetworks("OPEN_TO_INTERNET");
        assertEquals("NOT_READ", store.firewalls.get(1).state());
        assertEquals("NOT_IN_INVENTORY", store.firewalls.get(1).notReadReason());
        assertEquals(0, asked("/rules?"));

        // With public networks given it is judged with those alone, and the line says so.
        store.reset();
        run("OPEN_FROM_INTERNET", "FW-TANGO-04");
        assertEquals("DONE", store.firewalls.get(1).state(), store.firewalls.get(1).notReadReason());
        assertEquals(1, store.rows.get(1).size());
        assertTrue(store.firewalls.get(1).summaryJson().contains("\"ownNetworksMissing\":\"NOT_IN_INVENTORY\""),
                store.firewalls.get(1).summaryJson());
        assertTrue(store.firewalls.get(1).summaryJson().contains("\"interfaceNetworks\":[]"));

        store.reset();
        run("ANY_ANY", "FW-TANGO-04");
        assertEquals("DONE", store.firewalls.get(1).state());
    }

    @Test
    void withTheInterfaceNetworksSwitchedOffOnlyTheGivenPublicNetworksAreOwn() {
        facts = (name, family) -> new EstateFacts.Facts(null, List.of(), Set.of(), Map.of(), "synthetic-policy",
                Instant.parse("2026-01-02T03:04:05Z"));
        runWithoutPublicNetworks("OPEN_FROM_INTERNET");
        assertEquals("NO_INTERFACE_NETWORKS", store.firewalls.get(1).notReadReason());

        store.reset();
        run("OPEN_FROM_INTERNET", "FW-TANGO-04");
        assertTrue(store.firewalls.get(1).summaryJson().contains("\"ownNetworksMissing\":\"NO_INTERFACE_NETWORKS\""),
                store.firewalls.get(1).summaryJson());

        store.reset();
        RuleQueryInput input = RuleQueryInput.of("OPEN_FROM_INTERNET", List.of("FW-TANGO-04"), List.of(),
                List.of("198.51.100.0/24"), null, null, false, false, false, null).withoutInterfaceNetworks();
        run(input);

        assertEquals("DONE", store.firewalls.get(1).state());
        assertEquals(1, store.rows.get(1).size());
        // Switched off by choice: nothing is missing.
        assertFalse(store.firewalls.get(1).summaryJson().contains("ownNetworksMissing"));
    }

    @Test
    void aPageThatFailsThreeTimesMakesTheFirewallNotReadWithNoRows() {
        server = path -> {
            if (path.startsWith(API + "/1/rules?start=0&")) return ok(rules(1, 1000, null));
            if (path.startsWith(API + "/1/rules?start=1000&")) return status(500);
            if (path.startsWith(API + "/1/rules?")) return ok("{\"rules\":\"\"}");
            return estate(path);
        };

        run("ANY_ANY", "FW-TANGO-04");

        assertEquals("DONE", store.state);
        assertEquals("NOT_READ", store.firewalls.get(1).state());
        assertEquals("HTTP_500", store.firewalls.get(1).notReadReason());
        assertEquals(3, asked("/1/rules?start=1000&"));
        assertTrue(store.rows.get(1).isEmpty());
        assertEquals(0, asked("network_objects"));
    }

    @Test
    void aRefusedLoginEndsTheRun() {
        server = path -> status(401);

        run("ANY_ANY", "FW-TANGO-04");

        assertEquals("FAILED", store.state);
        assertEquals("AUTH_REFUSED", store.failure);
        assertEquals(1, requests.size());
    }

    @Test
    void theDeviceListRunKeepsTheNamesForChoosing() throws Exception {
        run("DEVICES");

        assertEquals("DONE", store.state);
        assertTrue(store.result.contains("\"name\":\"DOM-SYNTHETIC\"") && store.result.contains("\"policyHolder\":true"));
        assertEquals(List.of(API), requests);
        var rows = new com.fasterxml.jackson.databind.ObjectMapper().readTree(store.result).get("devices");
        // Missing, present as Tufin writes it, blank.
        assertTrue(rows.get(0).get("managementAddress").isNull());
        assertEquals("192.0.2.20", rows.get(1).get("managementAddress").asText());
        assertTrue(rows.get(2).get("managementAddress").isNull());
    }

    // ------------------------------------------------------------------ application default ports from Panorama

    private static String applicationRule(int number, String application) {
        return """
                {"id":%d,"uid":"uid-%d","rule_number":%d,"name":"synthetic-%d","action":"allow","disabled":false,
                 "src_network":[{"display_name":"Any"}],"dst_network":[{"uid":"u-web","name":"web-host"}],
                 "dst_service":[{"display_name":"application-default"}],"application":[{"display_name":"%s"}],
                 "users":[{"name":"Any"}]}""".formatted(1000 + number, number, number, number, application);
    }

    private void paloAlto(String ruleList) {
        server = path -> {
            if (path.equals(API)) {
                return ok("{\"devices\":{\"device\":{\"id\":7,\"name\":\"FW-JULIET-06\",\"vendor\":\"PaloAltoNetworks\","
                        + "\"model\":\"synthetic-model\"}}}");
            }
            if (path.startsWith(API + "/7/rules?")) return ok(ruleList);
            if (path.startsWith(API + "/7/network_objects?")) return ok(NETWORK_OBJECTS);
            if (path.startsWith(API + "/7/services?")) return ok(SERVICES);
            return status(404);
        };
        run(RuleQueryInput.of("BY_ADDRESS", List.of("FW-JULIET-06"), List.of("443"), List.of(), null, null, false, false,
                false, null));
    }

    @Test
    void theListOfEveryRuleReadsAVendorThatIsNotEvaluated() {
        server = path -> {
            if (path.equals(API)) {
                return ok("{\"devices\":{\"device\":{\"id\":7,\"name\":\"FW-JULIET-06\",\"vendor\":\"Fortinet\","
                        + "\"model\":\"synthetic-model\"}}}");
            }
            if (path.startsWith(API + "/7/rules?")) return ok(rules(1, 2, 2));
            if (path.startsWith(API + "/7/network_objects?")) return ok(NETWORK_OBJECTS);
            if (path.startsWith(API + "/7/services?")) return ok(SERVICES);
            return status(404);
        };
        run("ANY_ANY", "FW-JULIET-06");
        assertEquals("VENDOR_NOT_SUPPORTED", store.firewalls.get(1).notReadReason());

        store.reset();
        run("ALL_RULES", "FW-JULIET-06");

        assertEquals("DONE", store.firewalls.get(1).state());
        assertEquals(List.of("RULE", "RULE"), store.rows.get(1).stream().map(TufinRuleQueryStore.ResultRow::group).toList());
    }

    private static String applicationRules() {
        return "{\"rules\":{\"rule\":[" + applicationRule(1, "app-web") + "," + applicationRule(2, "app-web") + "]}}";
    }

    @Test
    void thePanoramaSnapshotsAreReadOnceInARunThatNeedsThem() {
        panorama = () -> List.of(TufinRuleQueryRunner.entry(new PolicySnapshotRepository.PanApplicationObject(
                "synthetic-source", "2026-01-01T00:00:00Z", "app-web", "application-defaults",
                "[\"default/port: tcp/443\"]")));

        paloAlto(applicationRules());

        assertEquals("DONE", store.firewalls.get(1).state(), store.firewalls.get(1).notReadReason());
        assertEquals(List.of("synthetic-1", "synthetic-2"), openRules());
        assertTrue(store.rows.get(1).get(0).ruleJson().contains("\"defaultPortsReadAt\":\"2026-01-01T00:00:00Z\""),
                store.rows.get(1).get(0).ruleJson());
        assertEquals(1, panoramaReads);
    }

    @Test
    void noSnapshotIsReadWhenNoRuleNeedsOne() {
        paloAlto("{\"rules\":{\"rule\":[" + rule(1) + "]}}");

        assertEquals("DONE", store.firewalls.get(1).state(), store.firewalls.get(1).notReadReason());
        assertEquals(List.of("synthetic-1"), openRules());
        assertEquals(0, panoramaReads);
    }

    @Test
    void snapshotsThatCannotBeReadLeaveTheRulesNotEvaluated() {
        panorama = () -> {
            throw new IllegalStateException("synthetic");
        };

        paloAlto(applicationRules());

        assertEquals("DONE", store.firewalls.get(1).state(), store.firewalls.get(1).notReadReason());
        assertEquals(List.of("NOT_EVALUATED", "NOT_EVALUATED"),
                store.rows.get(1).stream().map(TufinRuleQueryStore.ResultRow::section).toList());
        assertEquals(1, panoramaReads);
    }

    // ------------------------------------------------------------------ a Cisco ASA's interface list

    private static final String INTERFACES = API + "/7/interfaces";

    private static String asaRule(int number, String accessList) {
        return """
                {"id":%d,"uid":"uid-%d","rule_number":%d,"name":"synthetic-%d","action":"permit","disabled":false,
                 "binding":[{"acl":{"name":"%s"}}],"src_network":[{"display_name":"Any"}],
                 "dst_network":[{"uid":"u-web","name":"web-host"}],"dst_service":[{"uid":"u-https","name":"https"}],
                 "users":[{"name":"Any"}]}""".formatted(1000 + number, number, number, number, accessList);
    }

    /** One ASA whose rule list names the lists acl-one (rule 1) and acl-two (rule 2); the second rule list may be given. */
    private void asa(String vendor, String model, String ruleList, PinnedManagementGet.Reply interfaces) {
        server = path -> {
            if (path.equals(API)) {
                return ok("{\"devices\":{\"device\":{\"id\":7,\"name\":\"FW-JULIET-06\",\"vendor\":\"" + vendor
                        + "\",\"model\":\"" + model + "\"}}}");
            }
            if (path.startsWith(API + "/7/rules?")) return ok(ruleList);
            if (path.startsWith(API + "/7/network_objects?")) return ok(NETWORK_OBJECTS);
            if (path.startsWith(API + "/7/services?")) return ok(SERVICES);
            if (path.equals(INTERFACES)) return interfaces;
            return status(404);
        };
    }

    private void asa(PinnedManagementGet.Reply interfaces) {
        asa("Cisco", "asa", "{\"rules\":{\"rule\":[" + asaRule(1, "acl-one") + "," + asaRule(2, "acl-two") + "]}}",
                interfaces);
        store.reset();
        requests.clear();
        run("OPEN_FROM_INTERNET", "FW-JULIET-06");
    }

    private static PinnedManagementGet.Reply interfaces(String... entries) {
        return ok("{\"interfaces\":{\"interface\":[" + String.join(",", entries) + "]}}");
    }

    private static String iface(String name, String accessList, String direction, boolean global) {
        return "{\"name\":\"" + name + "\",\"acl_name\":\"" + accessList + "\",\"direction\":\"" + direction
                + "\",\"global\":" + global + ",\"ip\":\"192.0.2.1\"}";
    }

    private List<String> openRules() {
        return store.rows.get(1).stream().filter(r -> "HIT".equals(r.section()))
                .map(r -> r.ruleJson().replaceAll("(?s).*\"ruleName\":\"([^\"]*)\".*", "$1")).toList();
    }

    private void assertBound(String... rules) {
        TufinRuleQueryStore.Firewall firewall = store.firewalls.get(1);
        assertEquals("DONE", firewall.state(), firewall.notReadReason());
        assertEquals(List.of(rules), openRules());
        assertTrue(firewall.summaryJson().contains("\"accessListBindingsFrom\":\"TUFIN_INTERFACE_LIST\""),
                firewall.summaryJson());
        assertEquals(1, requests.stream().filter(INTERFACES::equals).count());
    }

    private void assertNotBound() {
        assertEquals("NOT_READ", store.firewalls.get(1).state());
        assertEquals("NO_ACCESS_LIST_BINDINGS", store.firewalls.get(1).notReadReason());
        assertTrue(store.rows.get(1).isEmpty());
    }

    @Test
    void anAccessListIsBoundToTheInterfaceThatNamesItAndAListNoInterfaceNamesStaysUnbound() {
        asa(interfaces(iface("outside", "acl-one", "in", false), iface("inside", "ACL-TWO", "in", false)));

        assertBound("synthetic-1");
        assertTrue(store.firewalls.get(1).summaryJson().contains("\"LIST_NOT_BOUND\":1"),
                store.firewalls.get(1).summaryJson());
    }

    @Test
    void anAccessListOnTwoInterfacesIsBoundToBoth() {
        asa(interfaces(iface("inside", "acl-one", "inbound", false), iface("outside", "acl-one", "inbound", false),
                iface("inside", "acl-two", "inbound", false)));

        assertBound("synthetic-1");
    }

    @Test
    void aGlobalListIsBoundAsGlobal() {
        asa(interfaces(iface("", "acl-two", "", true)));

        assertBound("synthetic-2");
    }

    @Test
    void theDirectionOfTheInterfaceCounts() {
        asa(interfaces(iface("outside", "acl-one", "out", false), iface("outside", "acl-two", "in", false)));

        assertBound("synthetic-2");
    }

    @Test
    void theInterfaceListWritesInsideForAnInboundList() {
        asa(interfaces(iface("outside", "acl-one", "INSIDE", false), iface("outside", "peer-a,peer-b", "OUTSIDE", false),
                iface("inside", "acl-two", "OUTSIDE", false)));

        assertBound("synthetic-1");
        assertTrue(store.firewalls.get(1).summaryJson().contains("\"LIST_NOT_BOUND\":1"),
                store.firewalls.get(1).summaryJson());
    }

    @Test
    void anEmptyOrUnknownDirectionIsNotGuessed() {
        asa(interfaces(iface("outside", "acl-one", "", false), iface("outside", "acl-two", "sideways", false)));

        assertNotBound();
        assertFalse(store.firewalls.get(1).summaryJson() != null
                && store.firewalls.get(1).summaryJson().contains("accessListBindingsFrom"));
    }

    @Test
    void aSingleInterfaceGivenAsAnObjectIsRead() {
        asa(ok("{\"interfaces\":{\"interface\":" + iface("outside", "acl-one", "in", false) + "}}"));

        assertBound("synthetic-1");
    }

    @Test
    void anInterfaceListThatIsUnreadableEmptyOrNamesNoListLeavesTheFirewallNotRead() {
        for (PinnedManagementGet.Reply reply : List.of(ok("not json"), status(404), ok("{}"), ok("{\"interfaces\":\"\"}"),
                ok("{\"interfaces\":{}}"), ok("{\"interfaces\":{\"interface\":{\"name\":\"outside\"}}}"))) {
            asa(reply);

            assertEquals("DONE", store.state);
            assertNotBound();
        }
    }

    @Test
    void anUnreadableInterfaceListLeavesTheOtherQueriesAsTheyWere() {
        asa("Cisco", "asa", "{\"rules\":{\"rule\":[" + asaRule(1, "acl-one") + "]}}", status(500));

        store.reset();
        requests.clear();
        run("ANY_ANY", "FW-JULIET-06");

        assertEquals("DONE", store.firewalls.get(1).state(), store.firewalls.get(1).notReadReason());
        assertFalse(store.firewalls.get(1).summaryJson().contains("accessListBindingsFrom"));
        // As often as the pages of the other lists.
        assertEquals(3, requests.stream().filter(INTERFACES::equals).count());
    }

    @Test
    void aRefusedLoginOnTheInterfaceListEndsTheRun() {
        asa(status(401));

        assertEquals("FAILED", store.state);
        assertEquals("AUTH_REFUSED", store.failure);
    }

    @Test
    void noInterfaceListIsAskedWhenTheRuleListBindsOrTheDeviceIsNoAsa() {
        String bound = asaRule(1, "acl-one").replace("{\"name\":\"acl-one\"}",
                "{\"name\":\"acl-one\",\"interfaces\":{\"interface\":{\"name\":\"outside\"}}}");
        asa("Cisco", "asa", "{\"rules\":{\"rule\":[" + bound + "," + asaRule(2, "acl-two") + "]}}", status(500));
        run("OPEN_FROM_INTERNET", "FW-JULIET-06");
        assertEquals("DONE", store.firewalls.get(1).state(), store.firewalls.get(1).notReadReason());
        assertEquals(List.of("synthetic-1"), openRules());
        assertEquals(0, asked("/interfaces"));

        for (String[] other : new String[][] {{"Cisco", "router"}, {"PaloAltoNetworks", "asa"}, {"Checkpoint", "cp_gateway"}}) {
            store.reset();
            asa(other[0], other[1], "{\"rules\":{\"rule\":[" + asaRule(1, "acl-one") + "]}}", status(500));
            run("ANY_ANY", "FW-JULIET-06");
            assertEquals(0, asked("/interfaces"), other[0] + " " + other[1]);
        }
    }

    // ------------------------------------------------------------------ paging

    @Test
    void aListIsReadPageByPageUntilAShortPage() throws Exception {
        server = path -> {
            if (path.contains("start=0&")) return ok(rules(1, 1000, 2002));
            if (path.contains("start=1000&")) return ok(rules(1001, 1000, 2002));
            if (path.contains("start=2000&")) return ok(rules(2001, 2, 2002));
            return ok("{\"rules\":\"\"}");
        };

        assertEquals(2002, new TufinRuleReader(client()).rules("1").size());
        assertEquals(1, asked("start=3000&count=1000"));
        assertEquals(0, asked("start=4000&"));
    }

    @Test
    void aListThatDoesNotAddUpIsNeverPassedOn() {
        server = path -> ok(rules(1, 2, 3));
        assertEquals("LIST_INCOMPLETE", failure().code());

        server = path -> ok(rules(1, 1000, null));
        assertEquals("PAGING_UNRELIABLE", failure().code());
    }

    private AccessPathEngine.Failure failure() {
        return assertThrows(AccessPathEngine.Failure.class, () -> new TufinRuleReader(client()).rules("1"));
    }

    // ------------------------------------------------------------------ the store

    static final class Store implements TufinRuleQueryStore {
        String kind;
        String input;
        String state = "QUEUED";
        String failure;
        String result;
        final Map<Integer, Firewall> firewalls = new LinkedHashMap<>();
        final Map<Integer, List<ResultRow>> rows = new LinkedHashMap<>();

        void reset() {
            state = "QUEUED";
            failure = null;
            result = null;
            firewalls.clear();
            rows.clear();
        }

        @Override
        public Optional<Claim> claim(Duration lease) {
            state = "RUNNING";
            return Optional.of(new Claim("run-1", "claim-1", kind, input));
        }

        @Override
        public boolean proceed(Claim claim, Duration lease) {
            return true;
        }

        @Override
        public boolean plan(Claim claim, List<Firewall> planned, String resultJson) {
            planned.forEach(f -> firewalls.put(f.firewallNo(), f));
            result = resultJson;
            return true;
        }

        @Override
        public boolean save(Claim claim, Firewall firewall, List<ResultRow> saved) {
            firewalls.put(firewall.firewallNo(), firewall);
            rows.put(firewall.firewallNo(), saved);
            return true;
        }

        @Override
        public void finish(Claim claim, String end, String failureCode) {
            state = end;
            failure = failureCode;
        }

        @Override
        public void release(Claim claim) {
            state = "QUEUED";
        }

        @Override
        public List<Firewall> firewalls(String runId) {
            return List.copyOf(firewalls.values());
        }

        @Override
        public String queue(String actor, String kindName, String inputJson) {
            throw new UnsupportedOperationException();
        }

        @Override
        public List<Run> runs(int limit) {
            throw new UnsupportedOperationException();
        }

        @Override
        public Optional<Run> run(String runId) {
            throw new UnsupportedOperationException();
        }

        @Override
        public List<ResultRow> rows(String runId, int firewallNo, String section, String group, boolean nonWebOnly, int offset,
                int limit) {
            throw new UnsupportedOperationException();
        }

        @Override
        public List<SavedQuery> savedQueries() {
            throw new UnsupportedOperationException();
        }

        @Override
        public String saveQuery(String actor, String name, String inputJson) {
            throw new UnsupportedOperationException();
        }

        @Override
        public boolean updateQuery(String actor, String queryId, String name, String inputJson) {
            throw new UnsupportedOperationException();
        }

        @Override
        public boolean retireQuery(String actor, String queryId) {
            throw new UnsupportedOperationException();
        }

        @Override
        public boolean cancel(String actor, String runId) {
            throw new UnsupportedOperationException();
        }
    }
}
