package com.securityexpert.nexus.ui2.service.accesspath;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import org.junit.jupiter.api.Test;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.accesspath.rulequery.FirewallContext;
import com.securityexpert.nexus.ui2.accesspath.rulequery.PolicyData;
import com.securityexpert.nexus.ui2.accesspath.rulequery.RuleQueryEvaluator;
import com.securityexpert.nexus.ui2.accesspath.rulequery.RuleQueryInput;
import com.securityexpert.nexus.ui2.accesspath.rulequery.RuleQueryResult;
import com.securityexpert.nexus.ui2.persistence.accesspath.TufinRuleQueryStore;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;

class TufinRuleQueryServiceTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final Instant READ = Instant.parse("2026-12-24T08:00:00Z");

    /** Everything of the synthetic estate that aiview must never see. */
    private static final List<String> SECRETS = List.of("192.0.2.10", "198.51.100.20", "203.0.113.200", "203.0.113.0/24",
            "198.51.100.0/24", "FW-TANGO-04",
            "FW-NOWHERE-09", "DOM-SYNTHETIC", "synthetic-policy", "synthetic-rule-name", "synthetic-object", "ext-object",
            "synthetic-service", "uid-secret", "synthetic comment text", "rule-id-4711");

    private final Store store = new Store();
    private final AccessPathServiceTest.Store connection = new AccessPathServiceTest.Store();
    private final TufinRuleQueryService service = new TufinRuleQueryService(store, connection,
            new TopologyNamePseudonymizer(new byte[32]), new SubnetPreservingIpMasker(new byte[32]));

    private static TufinRuleQueryService.Request request(String type, List<String> targets) {
        return new TufinRuleQueryService.Request(type, targets, List.of(), List.of("198.51.100.0/24"), List.of("192.0.2.10"),
                List.of("198.51.100.20", "203.0.113.200"), false, false, false, null, null);
    }

    private static String write(Object value) {
        try {
            return MAPPER.writeValueAsString(value);
        } catch (JsonProcessingException impossible) {
            throw new IllegalStateException(impossible);
        }
    }

    private static PolicyData.NetworkObject host(String name, String ip) {
        return new PolicyData.NetworkObject(null, "u-" + name, name, null, "host", "host_plain", ip, null, null, null, List.of(),
                List.of());
    }

    private static List<PolicyData.Ref> refs(String name) {
        return List.of(new PolicyData.Ref(null, null, name));
    }

    /** A finished address query over one firewall, its rows made by the real evaluator, and one unknown name. */
    private String finishedRun() {
        service.start("synthetic-actor", request("BY_ADDRESS", List.of("FW-TANGO-04", "FW-NOWHERE-09")));
        RuleQueryInput input = RuleQueryInput.of("BY_ADDRESS", List.of("FW-TANGO-04"), List.of(), List.of("198.51.100.0/24"),
                List.of("192.0.2.10"), List.of("198.51.100.20", "203.0.113.200"), false, false, false, null);
        var rule = new PolicyData.Rule("rule-id-4711", "uid-secret", "3", "synthetic-rule-name", "synthetic comment text",
                "Accept", false, null, List.of(new PolicyData.Binding("synthetic-policy", null, null, false, List.of(), null,
                        null)), List.of(), List.of(), refs("ext-object"), false, refs("synthetic-object"), false,
                refs("synthetic-service"), false, List.of(), List.of(), List.of());
        RuleQueryResult result = RuleQueryEvaluator.evaluate(input,
                new FirewallContext("FW-TANGO-04", "Checkpoint", FirewallContext.Family.CHECK_POINT, "DOM-SYNTHETIC",
                        "synthetic-policy", List.of("203.0.113.0/24"), Set.of(), Map.of()),
                List.of(rule), List.of(host("ext-object", "192.0.2.10"), host("synthetic-object", "198.51.100.20")),
                List.of(new PolicyData.ServiceObject(null, null, "synthetic-service", null, "tcp_service", "tcp_service", null,
                        "443", "443", false, List.of())));
        store.state = "DONE";
        store.result = write(Map.of("unknownTargets", List.of("FW-NOWHERE-09"), "repeatedNames", List.of(), "targetsNotTaken",
                0, "warnings", List.of()));
        store.firewalls.add(new TufinRuleQueryStore.Firewall(1, "2", "FW-TANGO-04", "Checkpoint", "DOM-SYNTHETIC", "DONE",
                null, write(Map.of("kind", "FIREWALL", "rulesFrom", "DOM-SYNTHETIC", "installedPolicy", "synthetic-policy",
                        "interfaceNetworks", List.of("203.0.113.0/24"), "counts", result.summary(), "addresses",
                        result.addresses())), READ));
        store.rows = result.hits().stream().map(r -> new TufinRuleQueryStore.ResultRow("HIT", r.group(), write(r))).toList();
        return store.runId;
    }

    private void assertMasked(Object body) {
        String json = write(body);
        for (String secret : SECRETS) assertFalse(json.contains(secret), secret + " in " + json);
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> list(Map<String, Object> body, String key) {
        return (List<Map<String, Object>>) body.get(key);
    }

    @Test
    void theAnswerCarriesTheRuleInFullAndSaysWhichAddressNoRuleMatches() {
        String runId = finishedRun();

        Map<String, Object> body = service.run(runId, false);
        List<Map<String, Object>> addresses = list(body, "addresses");
        assertEquals(List.of("SOURCE 192.0.2.10 MATCHED", "DESTINATION 198.51.100.20 MATCHED",
                "DESTINATION 203.0.113.200 NOT_CERTAIN"),
                addresses.stream().map(a -> a.get("side") + " " + a.get("address") + " " + a.get("status")).toList());
        assertEquals(List.of("FW-NOWHERE-09"), body.get("unknownTargets"));

        Map<String, Object> row = list(service.rows(runId, 1, "HIT", 0, false), "rows").get(0);
        assertEquals(List.of("group", "notEvaluatedReasons", "firewall", "vendor", "policy", "ruleNumber", "ruleName",
                "ruleUid", "tufinRuleId", "action", "ruleType", "sources", "sourceNegated", "sourceZones", "destinations",
                "destinationNegated", "destinationZones", "sourceZoneType", "destinationZoneType", "ownNetworks", "openPorts",
                "opensNonWeb", "services", "serviceNegated", "applications", "urlCategories", "sourceMembers",
                "destinationMembers", "serviceMembers", "coveringDrop", "comment", "askedSources", "askedDestinations",
                "defaultPortsReadAt", "unknownPortApplications", "users"),
                List.copyOf(row.keySet()));
        assertEquals("synthetic-rule-name", row.get("ruleName"));
        assertEquals(List.of("tcp/443"), row.get("openPorts"));

        // With every chosen name known and every firewall read, an address without a rule is plainly unmatched.
        store.result = write(Map.of("unknownTargets", List.of()));
        Map<String, Object> last = list(service.run(runId, false), "addresses").get(2);
        assertEquals("NO_MATCH", last.get("status"));
        assertEquals("No rule matches this address on the chosen firewalls.", last.get("statement"));
    }

    @Test
    void aiviewSeesNoNameAddressOrRuleText() {
        String runId = finishedRun();

        assertMasked(service.list(true, true));
        assertEquals(Boolean.FALSE, service.list(true, true).get("canRun"));
        assertMasked(service.run(runId, true));
        Map<String, Object> rows = service.rows(runId, 1, "HIT", 0, true);
        assertMasked(rows);
        Map<String, Object> row = list(rows, "rows").get(0);
        assertEquals("withheld", row.get("comment"));
        assertEquals(null, row.get("tufinRuleId"));
        assertEquals("3", row.get("ruleNumber"));
        assertEquals("Accept", row.get("action"));
        assertEquals(List.of("tcp/443"), row.get("openPorts"));
        // The port of a service member identifies nothing and stays readable.
        Map<?, ?> services = (Map<?, ?>) row.get("serviceMembers");
        assertEquals("tcp/443", ((Map<?, ?>) ((List<?>) services.get("members")).get(0)).get("value"));

        var unmaskable = new TufinRuleQueryService(store, connection, null, null);
        assertEquals(503, assertThrows(AccessPathService.Refusal.class, () -> unmaskable.run(runId, true)).status());
    }

    @Test
    void theLineSaysWhereApplicationDefaultPortsCameFromAlsoInTheMaskedViewAndTheExport() throws Exception {
        String runId = finishedRun();
        Map<String, Object> stored = MAPPER.readValue(store.rows.get(0).ruleJson(),
                new com.fasterxml.jackson.core.type.TypeReference<java.util.LinkedHashMap<String, Object>>() { });
        stored.put("defaultPortsReadAt", "2026-12-24T08:00:00Z");
        stored.put("unknownPortApplications", List.of("synthetic-object"));
        store.rows = List.of(new TufinRuleQueryStore.ResultRow("HIT", store.rows.get(0).group(), write(stored)));

        Map<String, Object> raw = list(service.rows(runId, 1, "HIT", 0, false), "rows").get(0);
        assertEquals("The application's default ports from Overwatch's Panorama read of 2026-12-24T08:00:00Z. "
                + "Default ports not known for: synthetic-object.", raw.get("portsNote"));

        Map<String, Object> masked = list(service.rows(runId, 1, "HIT", 0, true), "rows").get(0);
        assertMasked(masked);
        assertEquals("2026-12-24T08:00:00Z", masked.get("defaultPortsReadAt"));
        assertTrue(((String) masked.get("portsNote")).contains("Panorama read of 2026-12-24T08:00:00Z"));
        Map<String, Object> exported = list(service.export(runId, true), "firewalls").get(0);
        assertMasked(exported);
        assertEquals(masked.get("portsNote"), list(exported, "hits").get(0).get("portsNote"));
    }

    @Test
    void aQueryIsSavedEditedAndRetiredUnderItsNameAndMaskedForAiview() {
        Map<String, Object> saved = service.save("synthetic-actor", null, " synthetic-rule-name ",
                request("BY_ADDRESS", List.of("FW-TANGO-04")));
        String id = (String) ((Map<?, ?>) saved.get("query")).get("queryId");
        assertEquals("synthetic-rule-name", ((Map<?, ?>) saved.get("query")).get("name"));
        service.save("synthetic-actor", id, "second name", request("ANY_ANY", List.of("FW-TANGO-04")));

        Map<String, Object> one = list(service.list(false, true), "saved").get(0);
        assertEquals("second name", one.get("name"));
        assertEquals("ANY_ANY", ((Map<?, ?>) one.get("input")).get("type"));
        assertMasked(list(service.list(true, false), "saved"));
        assertTrue(store.queued.isEmpty(), "saving asks Tufin nothing");

        assertEquals("NAME_INVALID", assertThrows(AccessPathService.Refusal.class,
                () -> service.save("synthetic-actor", null, " ", request("ANY_ANY", List.of("FW-TANGO-04")))).body().get("error"));
        assertEquals("TYPE_INVALID", assertThrows(AccessPathService.Refusal.class,
                () -> service.save("synthetic-actor", null, "n", request("DEVICES", List.of()))).body().get("error"));
        service.retire("synthetic-actor", id);
        assertTrue(list(service.list(false, true), "saved").isEmpty());
        assertEquals(404, assertThrows(AccessPathService.Refusal.class, () -> service.retire("synthetic-actor", id)).status());
        assertEquals(404, assertThrows(AccessPathService.Refusal.class,
                () -> service.save("synthetic-actor", id, "n", request("ANY_ANY", List.of("FW-TANGO-04")))).status());
    }

    @Test
    void theRowsAreNarrowedByGroupAndTheExportCarriesEveryRowMaskedForAiview() {
        String runId = finishedRun();

        assertEquals(1, list(service.rows(runId, 0, "HIT", "MATCH", false, 0, false), "rows").size());
        assertEquals(0, list(service.rows(runId, 0, "HIT", "ANY_SOURCE", false, 0, false), "rows").size());
        assertEquals(1, list(service.rows(runId, 0, "HIT", null, true, 0, false), "rows").size(), "443 is not 80 or 8080");
        assertEquals(400, assertThrows(AccessPathService.Refusal.class,
                () -> service.rows(runId, 0, "HIT", "OTHER", false, 0, false)).status());

        Map<String, Object> raw = list(service.export(runId, false), "firewalls").get(0);
        assertEquals("synthetic-rule-name", list(raw, "hits").get(0).get("ruleName"));
        assertTrue(list(raw, "notEvaluated").isEmpty());
        assertTrue(service.runExists(runId));
        assertMasked(service.export(runId, true));
    }

    @Test
    void switchingTheInterfaceNetworksOffIsKeptInTheQueryThatIsAsked() {
        service.start("synthetic-actor", new TufinRuleQueryService.Request("OPEN_FROM_INTERNET", List.of("FW-TANGO-04"),
                List.of(), List.of("198.51.100.0/24"), null, null, null, null, null, null, false));
        assertTrue(store.input.contains("\"leaveOutInterfaceNetworks\":true"), store.input);
    }

    @Test
    void theDeviceListIsMaskedForAiview() {
        service.start("synthetic-actor", request("DEVICES", List.of()));
        store.state = "DONE";
        store.result = write(Map.of("devices", List.of(Map.of("id", "2", "name", "FW-TANGO-04", "vendor", "Checkpoint",
                "model", "cp_gateway", "domain", "DOM-SYNTHETIC", "parentId", "1", "policyHolder", false,
                "managementAddress", "192.0.2.10"))));

        assertMasked(service.run(store.runId, true));
        assertEquals(new SubnetPreservingIpMasker(new byte[32]).mask("192.0.2.10"),
                list(service.run(store.runId, true), "devices").get(0).get("managementAddress"));
        assertEquals("FW-TANGO-04", list(service.run(store.runId, false), "devices").get(0).get("name"));
        assertEquals("192.0.2.10", list(service.run(store.runId, false), "devices").get(0).get("managementAddress"));
    }

    @Test
    void aDeviceListStoredWithoutManagementAddressesAnswersNull() {
        service.start("synthetic-actor", request("DEVICES", List.of()));
        store.state = "DONE";
        store.result = write(Map.of("devices", List.of(Map.of("id", "2", "name", "FW-TANGO-04", "vendor", "Checkpoint",
                "model", "cp_gateway", "domain", "DOM-SYNTHETIC", "policyHolder", false))));

        for (boolean masked : List.of(false, true)) {
            Map<String, Object> device = list(service.run(store.runId, masked), "devices").get(0);
            assertTrue(device.containsKey("managementAddress"));
            assertEquals(null, device.get("managementAddress"));
        }
    }

    @Test
    void onlyAnUnreadableEntryOrASwitchedOffConnectionIsRefused() {
        var invalid = assertThrows(AccessPathService.Refusal.class,
                () -> service.start("synthetic-actor", request("BY_ADDRESS", List.of())));
        assertEquals(400, invalid.status());
        assertEquals("TARGETS_INVALID", invalid.body().get("error"));

        connection.enabled = false;
        assertEquals(409, assertThrows(AccessPathService.Refusal.class,
                () -> service.start("synthetic-actor", request("ANY_ANY", List.of("FW-TANGO-04")))).status());
        assertTrue(store.queued.isEmpty());

        assertEquals(404, assertThrows(AccessPathService.Refusal.class, () -> service.run("not-an-id", false)).status());
        assertEquals(400, assertThrows(AccessPathService.Refusal.class,
                () -> service.rows(store.runId, 1, "OTHER", 0, false)).status());
    }

    @Test
    void theNamesAskedAndTheGapsAreSaidAndMasked() {
        String runId = finishedRun();
        store.result = write(Map.of("namesAsked", 2, "unknownTargets", List.of("FW-NOWHERE-09"), "resolutions", List.of(
                Map.of("asked", "synthetic-policy", "via", "POLICY", "firewallNos", List.of(1), "bound", 3, "notInTufin", 2,
                        "allFirewalls", false, "byAddress", false)),
                "suggestions", List.of(Map.of("asked", "FW-NOWHERE-09", "close",
                        List.of(Map.of("name", "synthetic-policy", "kind", "POLICY"))))));
        store.firewalls.set(0, new TufinRuleQueryStore.Firewall(1, "2", "FW-TANGO-04", "Checkpoint", "DOM-SYNTHETIC", "DONE",
                null, write(Map.of("kind", "POLICY", "boundFirewalls", 2, "ownNetworksUnknown", 1, "boundToAll", false)),
                READ));

        Map<String, Object> body = service.run(runId, false);
        assertEquals(List.of(Map.of("name", "synthetic-policy", "bound", 3, "notInTufin", 2, "boundToAll", false)),
                body.get("policyGaps"));
        assertEquals(List.of(Map.of("firewall", "FW-TANGO-04", "bound", 2, "unknown", 1, "boundToAll", false)),
                body.get("ownNetworkGaps"));
        assertEquals(List.of(Map.of("name", "synthetic-policy", "via", "POLICY", "byAddress", false)),
                list(body, "firewalls").get(0).get("askedAs"));
        assertEquals(1, ((Map<?, ?>) body.get("totals")).get("namesResolved"));

        store.result = write(Map.of("resolutions", List.of(Map.of("asked", "synthetic-policy", "via", "POLICY", "firewallNos",
                List.of(1), "byTargetName", List.of(1), "bound", 1, "notInTufin", 0, "allFirewalls", false, "byAddress", false))));
        assertEquals(List.of(Map.of("name", "synthetic-policy", "via", "POLICY_TARGET_NAME", "byAddress", false)),
                list(service.run(runId, false), "firewalls").get(0).get("askedAs"));
        assertFalse(write(list(service.run(runId, true), "firewalls").get(0).get("askedAs")).contains("synthetic-policy"));
        store.result = write(Map.of("namesAsked", 2, "unknownTargets", List.of("FW-NOWHERE-09"), "resolutions", List.of(
                Map.of("asked", "synthetic-policy", "via", "POLICY", "firewallNos", List.of(1), "bound", 3, "notInTufin", 2,
                        "allFirewalls", false, "byAddress", false)),
                "suggestions", List.of(Map.of("asked", "FW-NOWHERE-09", "close",
                        List.of(Map.of("name", "synthetic-policy", "kind", "POLICY"),
                                Map.of("name", "FW-TANGO-08", "kind", "DEVICE"))))));

        Map<String, Object> masked = service.run(runId, true);
        assertFalse(write(masked.get("suggestions")).contains("FW-TANGO-08"));
        String json = write(List.of(masked.get("policyGaps"), masked.get("ownNetworkGaps"), masked.get("suggestions"),
                list(masked, "firewalls").get(0).get("askedAs")));
        for (String secret : List.of("synthetic-policy", "FW-TANGO-04", "FW-NOWHERE-09")) {
            assertFalse(json.contains(secret), secret + " in " + json);
        }
    }

    @Test
    void aLineJudgedWithThePublicNetworksOnlyIsAGapThatMakesTheCommandPartialAndIsMasked() throws Exception {
        String runId = finishedRun();
        store.result = write(Map.of("unknownTargets", List.of()));
        store.firewalls.set(0, new TufinRuleQueryStore.Firewall(1, "2", "FW-TANGO-04", "Checkpoint", "DOM-SYNTHETIC", "DONE",
                null, write(Map.of("kind", "FIREWALL", "ownNetworksMissing", "NOT_IN_INVENTORY", "interfaceNetworks",
                        List.of())), READ));
        store.rows = List.of();

        assertEquals(List.of(Map.of("firewall", "FW-TANGO-04", "publicNetworksOnly", true, "reason", "NOT_IN_INVENTORY")),
                service.run(runId, false).get("ownNetworkGaps"));
        Map<String, Object> masked = service.run(runId, true);
        assertMasked(masked);
        assertEquals(Boolean.TRUE, list(masked, "ownNetworkGaps").get(0).get("publicNetworksOnly"));

        var unmasked = new TufinRuleQueryService(store, connection, null, null);
        var arguments = TufinQueryCommand.Arguments.of(new String[] {"tufin-query", "--actor", "synthetic-operator", "--type",
                "OPEN_FROM_INTERNET", "--public-networks", "198.51.100.0/24"});
        int exit = new TufinQueryCommand().executeRules(connection, unmasked, arguments.actor(),
                arguments.request("FW-TANGO-04\n"), "FW-TANGO-04\n", Duration.ofMinutes(1), time -> { },
                new PrintStream(new ByteArrayOutputStream(), true, StandardCharsets.UTF_8),
                new PrintStream(new ByteArrayOutputStream(), true, StandardCharsets.UTF_8));
        assertEquals(TufinQueryCommand.PARTIAL, exit);
    }

    @Test
    void theCommandRunsAQueryAndPrintsTheRulesUnderTheNamedActor() throws Exception {
        String runId = finishedRun();
        var out = new ByteArrayOutputStream();
        var err = new ByteArrayOutputStream();
        store.queued.clear();
        var arguments = TufinQueryCommand.Arguments.of(new String[] {"tufin-query", "--actor", "synthetic-operator", "--type",
                "BY_ADDRESS", "--source", "192.0.2.10", "--destination", "198.51.100.20,203.0.113.200", "--port", "443",
                "--public-networks", "198.51.100.0/24"});
        var unmasked = new TufinRuleQueryService(store, connection, null, null);

        int exit = new TufinQueryCommand().executeRules(connection, unmasked, arguments.actor(),
                arguments.request("FW-TANGO-04\n\nFW-NOWHERE-09\n"), "FW-TANGO-04\nFW-NOWHERE-09\n", Duration.ofMinutes(1),
                time -> { }, new PrintStream(out, true, StandardCharsets.UTF_8),
                new PrintStream(err, true, StandardCharsets.UTF_8));

        // An unknown name makes the result partial.
        assertEquals(TufinQueryCommand.PARTIAL, exit);
        String printed = out.toString(StandardCharsets.UTF_8);
        for (String expected : List.of("\"ruleName\" : \"synthetic-rule-name\"", "\"unknownTargets\" : [ \"FW-NOWHERE-09\" ]",
                "\"actor\" : \"synthetic-operator\"", "\"addresses\"", "\"rules\"", "\"notEvaluated\" : [ ]", runId)) {
            assertTrue(printed.contains(expected), expected);
        }
        assertEquals(List.of("cli:synthetic-operator BY_ADDRESS"), store.queued);
        assertFalse((printed + err.toString(StandardCharsets.UTF_8)).contains("tufin.example"));
        assertFalse(printed.contains("cred-1"));
    }

    @Test
    void queryOptionsNeedAQueryType() {
        assertEquals(null, TufinQueryCommand.Arguments.of(new String[] {"tufin-query", "--actor", "op", "--port", "443"}));
        assertEquals(null, TufinQueryCommand.Arguments.of(new String[] {"tufin-query", "--type", "ANY_ANY"}));
        assertEquals(null, TufinQueryCommand.Arguments.of(new String[] {"tufin-query", "--actor", "op", "--type"}));
        var parsed = TufinQueryCommand.Arguments.of(new String[] {"tufin-query", "--service-any-only", "--actor", "op",
                "--type", "any-any", "--include-user-rules"});
        assertTrue(parsed.serviceAnyOnly() && parsed.includeUserRules());
        assertFalse(parsed.request("FW-TANGO-04").leaveOutUserRules());
    }

    /** One run in memory. */
    private static final class Store implements TufinRuleQueryStore {
        final String runId = UUID.randomUUID().toString();
        final List<String> queued = new ArrayList<>();
        final List<Firewall> firewalls = new ArrayList<>();
        List<ResultRow> rows = List.of();
        String kind = "ANY_ANY";
        String input = "{}";
        String state = "QUEUED";
        String result;

        @Override
        public String queue(String actor, String type, String inputJson) {
            queued.add(actor + " " + type);
            kind = type;
            input = inputJson;
            return runId;
        }

        private Run current() {
            return new Run(runId, kind, input, state, null, READ, READ, false, result, firewalls.size(), firewalls.size(), 0,
                    READ, READ);
        }

        @Override
        public List<Run> runs(int limit) {
            return List.of(current());
        }

        @Override
        public Optional<Run> run(String id) {
            return runId.equals(id) ? Optional.of(current()) : Optional.empty();
        }

        @Override
        public List<Firewall> firewalls(String id) {
            return firewalls;
        }

        final Map<String, SavedQuery> saved = new java.util.LinkedHashMap<>();

        @Override
        public List<ResultRow> rows(String id, int firewallNo, String section, String group, boolean nonWebOnly, int offset,
                int limit) {
            return rows.stream().filter(r -> r.section().equals(section) && (group == null || group.equals(r.group()))
                    && (!nonWebOnly || r.ruleJson().contains("\"opensNonWeb\":true"))).skip(offset).limit(limit).toList();
        }

        @Override
        public List<SavedQuery> savedQueries() {
            return List.copyOf(saved.values());
        }

        @Override
        public String saveQuery(String actor, String name, String inputJson) {
            String id = UUID.randomUUID().toString();
            saved.put(id, new SavedQuery(id, name, inputJson, READ));
            return id;
        }

        @Override
        public boolean updateQuery(String actor, String queryId, String name, String inputJson) {
            return saved.replace(queryId, new SavedQuery(queryId, name, inputJson, READ)) != null;
        }

        @Override
        public boolean retireQuery(String actor, String queryId) {
            return saved.remove(queryId) != null;
        }

        @Override
        public boolean cancel(String actor, String id) {
            return false;
        }

        @Override
        public Optional<Claim> claim(Duration lease) {
            return Optional.empty();
        }

        @Override
        public boolean proceed(Claim claim, Duration lease) {
            return false;
        }

        @Override
        public boolean plan(Claim claim, List<Firewall> planned, String resultJson) {
            return false;
        }

        @Override
        public boolean save(Claim claim, Firewall firewall, List<ResultRow> saved) {
            return false;
        }

        @Override
        public void finish(Claim claim, String end, String failureCode) {
        }

        @Override
        public void release(Claim claim) {
        }
    }
}
