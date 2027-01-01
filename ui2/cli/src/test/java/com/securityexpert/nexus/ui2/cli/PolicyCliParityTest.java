package com.securityexpert.nexus.ui2.cli;

import static org.junit.jupiter.api.Assertions.*;

import com.sun.net.httpserver.HttpServer;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * CLI parity for the policy screens (standing directive {@code cli_parity_for_every_ui_action}, backlog
 * {@code asa_fortigate_policy_model}): every GET mapping of {@code PolicyController} has a {@code PolicyCli} command, and the
 * command really sends that method and route. The mapping table is explicit; a route with no command fails with its path, and
 * a table row with no route fails too, so the two cannot drift. The cli module does not depend on the service module, so the
 * controller's mappings are read from its source file next to this module.
 */
class PolicyCliParityTest {

    private static final Path CONTROLLER = Path.of("..", "service", "src", "main", "java", "com", "securityexpert", "nexus", "ui2", "service", "policy",
            "PolicyController.java");
    private static final Pattern MAPPING = Pattern.compile("@(Get|Post|Put|Delete|Patch)Mapping\\(\"(" + Pattern.quote(PolicyCli.BASE) + "[^\"]*)\"\\)");
    private static final Pattern UUID = Pattern.compile("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}");
    private static final Pattern PATH_VARIABLE = Pattern.compile("\\{[A-Za-z]+}");
    private static final String RULE = "99999999-8888-4777-8666-555555555555";
    private static final String POLICY = "11111111-2222-4333-8444-555555555555";
    private static final String DEVICE = "66666666-7777-4888-9999-aaaaaaaaaaaa";
    private static final String DOMAIN = "bbbbbbbb-cccc-4ddd-8eee-ffffffffffff";
    private static final String OBJECT = "01234567-89ab-4cde-8f01-23456789abcd";
    private static final String INSIGHT = "fedcba98-7654-4321-8fed-cba987654321";

    /** Controller route (path variables written {id}) -> the command line that must reach it. */
    private static Map<String, String[]> commands() {
        Map<String, String[]> table = new LinkedHashMap<>();
        table.put("GET /ha-pairs", new String[] {"policy-ha-pairs"});
        table.put("GET /hygiene-summary", new String[] {"policy-hygiene-summary"});
        table.put("GET /policies/{id}/hygiene", new String[] {"policy-hygiene", POLICY});
        table.put("GET /policies/{id}/insights", new String[] {"policy-insights", POLICY});
        table.put("GET /policies/{id}/insights.csv", new String[] {"policy-insights-csv", POLICY});
        table.put("GET /policies/{id}/risky-rules", new String[] {"policy-risky-rules", POLICY});
        table.put("GET /policies/{id}/risky-rules.csv", new String[] {"policy-risky-rules-csv", POLICY});
        table.put("GET /policies/{id}/rule-decisions", new String[] {"policy-rule-decisions", POLICY});
        table.put("GET /policies/{id}/rule-decisions.csv", new String[] {"policy-rule-decisions-csv", POLICY});
        table.put("GET /policies/{id}/insight", new String[] {"policy-insight", POLICY, INSIGHT});
        table.put("GET /policies/{id}/insight-counts", new String[] {"policy-insight-counts", POLICY});
        table.put("GET /insight-fleet", new String[] {"policy-insight-fleet"});
        table.put("GET /policies/{id}/proposal", new String[] {"policy-proposal", POLICY});
        table.put("POST /policies/{id}/proposals/preview", new String[] {"policy-proposal-preview", POLICY});
        table.put("GET /policies/{id}/rules", new String[] {"policy-rule", POLICY, "RULE-1"});
        table.put("GET /policies/{id}/hygiene.csv", new String[] {"policy-hygiene-csv", POLICY});
        table.put("GET /policies/{id}/rules.csv", new String[] {"policy-rules-csv", POLICY});
        table.put("GET /policies/{id}/rules.xlsx", new String[] {"policy-rules-xlsx", POLICY,
                Path.of(System.getProperty("java.io.tmpdir"), "policy-rules-parity-test.xlsx").toString()});
        table.put("GET /export.zip", new String[] {"policy-export-zip",
                Path.of(System.getProperty("java.io.tmpdir"), "policy-export-parity-test.zip").toString()});
        table.put("GET /tree", new String[] {"policy-tree"});
        table.put("GET /devices", new String[] {"policy-devices"});
        table.put("GET /devices/{id}", new String[] {"policy-device", DEVICE});
        table.put("GET /policies/{id}", new String[] {"policy-show", POLICY});
        table.put("GET /policies/{id}/history", new String[] {"policy-history", POLICY});
        table.put("GET /objects/{id}", new String[] {"policy-object", OBJECT, DEVICE});
        table.put("GET /domains/{id}/objects", new String[] {"policy-domain-objects", DOMAIN, "SRC-1"});
        table.put("GET /domains/{id}/objects.csv", new String[] {"policy-domain-objects-csv", DOMAIN, "SRC-1"});
        table.put("GET /domains/{id}/object-usage", new String[] {"policy-domain-object-usage", DOMAIN, "SRC-1", OBJECT});
        table.put("GET /domains/{id}/objects/duplicates", new String[] {"policy-domain-duplicates", DOMAIN, "SRC-1"});
        table.put("GET /domains/{id}/installation", new String[] {"policy-domain-installation", DOMAIN, "SRC-1"});
        table.put("GET /domains/{id}/unused", new String[] {"policy-domain-unused", DOMAIN, "SRC-1"});
        table.put("GET /domains/{id}/gateways", new String[] {"policy-domain-gateways", DOMAIN, "SRC-1"});
        table.put("GET /domains/{id}/hits", new String[] {"policy-domain-hits", DOMAIN, "SRC-1"});
        return table;
    }

    /** Policy commands whose route lives in another controller: command line -> controller file and the mapping it must carry. */
    private record Extra(String[] command, String controller, String route) {}

    private static List<Extra> extraCommands() {
        String from = "2026-12-01T00:00:00Z", to = "2026-12-02T00:00:00Z";
        return List.of(new Extra(new String[] {"policy-rule-cleanup", from, to}, "PolicyRuleCleanupController.java", "/api/v2/policy/rule-cleanup"),
            new Extra(new String[] {"policy-rule-cleanup-rules", from, to}, "PolicyRuleCleanupController.java", "/api/v2/policy/rule-cleanup/rules"),
            new Extra(new String[] {"policy-rule-cleanup-xlsx", Path.of(System.getProperty("java.io.tmpdir"), "rule-cleanup-parity-test.xlsx").toString(), from, to},
                "PolicyRuleCleanupController.java", "/api/v2/policy/rule-cleanup.xlsx"),
            new Extra(new String[] {"policy-rule-usage-coverage", POLICY, "K1"}, "RuleUsageCoverageController.java",
            "/api/v2/policy/policies/{id}/rule-usage-coverage"),
            new Extra(new String[] {"policy-rule-usage-ledger-rules", POLICY, "R1"}, "RuleUsageLedgerRulesController.java",
            "/api/v2/policy/policies/{id}/rule-usage-ledger/rules"),
            new Extra(new String[] {"policy-rule-usage-ledger-rule", POLICY, RULE}, "RuleUsageLedgerRuleController.java",
                "/api/v2/policy/policies/{id}/rule-usage-ledger/rule-detail"),
            new Extra(new String[] {"policy-local-gateway-coverage"}, "PolicyGatewayCoverageController.java", "/api/v2/policy/local-gateways/coverage"),
            new Extra(new String[] {"policy-risky-months"}, "PolicyRiskyMonthController.java", "/api/v2/policy/risky-months"),
            new Extra(new String[] {"policy-risky-months-rules", POLICY}, "PolicyRiskyMonthController.java", "/api/v2/policy/risky-months/rules"),
            new Extra(new String[] {"policy-risky-months-xlsx", Path.of(System.getProperty("java.io.tmpdir"), "risky-months-parity-test.xlsx").toString()},
                "PolicyRiskyMonthController.java", "/api/v2/policy/risky-months.xlsx"));
    }

    @Test
    @DisplayName("every mapping of PolicyGatewayCoverageController has a CLI command (a future route without one fails here)")
    void gatewayCoverageControllerRoutesAllHaveCommands(@TempDir Path home) throws Exception {
        String source = Files.readString(Path.of("..", "service", "src", "main", "java", "com", "securityexpert", "nexus", "ui2", "service", "policy",
            "PolicyGatewayCoverageController.java"), StandardCharsets.UTF_8);
        List<String> mapped = new ArrayList<>();
        Matcher mapping = Pattern.compile("@(Get|Post|Put|Delete|Patch)Mapping\\(\"([^\"]*)\"\\)").matcher(source);
        while (mapping.find()) mapped.add(mapping.group(1).toUpperCase() + " " + mapping.group(2));
        assertEquals(List.of("GET /api/v2/policy/local-gateways/coverage"), mapped,
            "the controller's mappings changed; add a PolicyCli command and an extraCommands() row for every new route");
        withServer(home, "{\"state\":\"NOT_READ_YET\",\"vendors\":{}}", (cli, seen) -> {
            assertNull(one(cli, seen, "policy-local-gateway-coverage").query());
            assertEquals("GET /local-gateways/coverage", seen.get(0).route());
        });
    }

    @Test
    @DisplayName("the monthly risky rules export sends the month and every policy id, none, one or several")
    void monthlyRiskyExportSendsThePolicyIds(@TempDir Path home) throws Exception {
        String file = home.resolve("months.xlsx").toString();
        withServer(home, "x", (cli, seen) -> {
            assertNull(one(cli, seen, "policy-risky-months-xlsx", file).query());
            assertEquals("month=2027-01&policyId=" + POLICY, one(cli, seen, "policy-risky-months-xlsx", file, "2027-01", POLICY).query());
            assertEquals("policyId=" + POLICY + "&policyId=" + DEVICE, one(cli, seen, "policy-risky-months-xlsx", file, "-", POLICY, DEVICE).query());
            assertEquals("policyId=" + POLICY + "&month=2027-01", one(cli, seen, "policy-risky-months-rules", POLICY, "2027-01").query());
        });
    }

    private static String normalised(String method, String uri) {
        String route = uri.contains("?") ? uri.substring(0, uri.indexOf('?')) : uri;
        return method + " " + UUID.matcher(route.substring(PolicyCli.BASE.length())).replaceAll("{id}");
    }

    private static List<String> controllerRoutes() throws Exception {
        String source = Files.readString(CONTROLLER, StandardCharsets.UTF_8);
        List<String> routes = new ArrayList<>();
        Matcher mapping = MAPPING.matcher(source);
        while (mapping.find()) {
            routes.add(mapping.group(1).toUpperCase() + " " + PATH_VARIABLE.matcher(mapping.group(2).substring(PolicyCli.BASE.length())).replaceAll("{id}"));
        }
        return routes;
    }

    /** What the local server saw: method + route, the raw query, and the raw request body. */
    private record Seen(String route, String query, String body) {}

    private interface Body {
        void run(NexusSessionCli cli, List<Seen> seen) throws Exception;
    }

    private static void withServer(Path home, String answer, Body body) throws Exception {
        List<Seen> seen = new ArrayList<>();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            String reqBody = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            seen.add(new Seen(normalised(exchange.getRequestMethod(), exchange.getRequestURI().toString()),
                    exchange.getRequestURI().getRawQuery(), reqBody));
            byte[] out = answer.getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, out.length);
            exchange.getResponseBody().write(out);
            exchange.close();
        });
        server.start();
        try {
            new NexusSessionCli(home).saveSession(new NexusSessionCli.Session("http://127.0.0.1:" + server.getAddress().getPort(), "opaque-cookie", "csrf-9"));
            body.run(new NexusSessionCli(home), seen);
        } finally {
            server.stop(0);
        }
    }

    private static Seen one(NexusSessionCli cli, List<Seen> seen, String... args) {
        seen.clear();
        assertEquals(0, cli.run(args), String.join(" ", args));
        assertEquals(1, seen.size(), String.join(" ", args));
        return seen.get(0);
    }

    @Test
    @DisplayName("every mapping of the policy controller has a CLI command that sends that method and route")
    void everyScreenRouteHasACliCommand(@TempDir Path home) throws Exception {
        Map<String, String[]> table = commands();
        List<String> routes = controllerRoutes();
        assertEquals(33, routes.size(), "the controller's mapping count changed; extend PolicyCli and this table: " + routes);
        assertEquals(routes.size(), new TreeSet<>(routes).size(), "a route is mapped twice: " + routes);
        for (String route : routes) {
            assertTrue(table.containsKey(route), "the controller route " + route + " has no PolicyCli command in this test's mapping table");
        }
        for (String row : table.keySet()) {
            assertTrue(routes.contains(row), "the mapping table names " + row + " but the controller has no such route");
        }
        withServer(home, "{\"ok\":true}", (cli, seen) -> {
            for (Map.Entry<String, String[]> row : table.entrySet()) {
                assertEquals(row.getKey(), one(cli, seen, row.getValue()).route(), "the command for " + row.getKey() + " must send exactly that route");
            }
            for (Extra extra : extraCommands()) {
                String source = Files.readString(Path.of("..", "service", "src", "main", "java", "com", "securityexpert", "nexus", "ui2", "service", "policy", extra.controller()),
                        StandardCharsets.UTF_8);
                assertTrue(source.contains("@GetMapping(\"" + extra.route() + "\")"), extra.controller() + " no longer maps " + extra.route());
                assertEquals("GET " + PATH_VARIABLE.matcher(extra.route().substring(PolicyCli.BASE.length())).replaceAll("{id}"), one(cli, seen, extra.command()).route(),
                    "the command " + extra.command()[0] + " must send exactly the route of " + extra.controller());
            }
        });
    }

    private static final Path CALENDAR_CONTROLLER = Path.of("..", "service", "src", "main", "java", "com", "securityexpert", "nexus", "ui2", "service", "policy",
            "RuleUsageLedgerCalendarController.java");

    @Test
    @DisplayName("the usage ledger calendar command sends the route of RuleUsageLedgerCalendarController and its days parameter")
    void ruleUsageLedgerCalendar(@TempDir Path home) throws Exception {
        String source = Files.readString(CALENDAR_CONTROLLER, StandardCharsets.UTF_8);
        assertTrue(source.contains("@GetMapping(\"/api/v2/policy/policies/{id}/rule-usage-ledger/calendar\")"), "the controller route moved; extend PolicyCli");
        assertTrue(source.contains("@RequestParam(name = \"days\""), "the controller's parameter name changed; extend PolicyCli");
        assertTrue(PolicyCli.names().contains("rule-usage-ledger-calendar"));
        withServer(home, "{\"ok\":true}", (cli, seen) -> {
            var plain = one(cli, seen, "rule-usage-ledger-calendar", POLICY);
            assertEquals("GET /policies/{id}/rule-usage-ledger/calendar", plain.route());
            assertNull(plain.query());
            assertEquals("days=60", one(cli, seen, "rule-usage-ledger-calendar", POLICY, "60").query());
            assertNull(one(cli, seen, "rule-usage-ledger-calendar", POLICY, "-").query());
        });
    }

    @Test
    @DisplayName("query strings are exactly the controller's parameter names; '-' means not given; values are URL-encoded")
    void queries(@TempDir Path home) throws Exception {
        withServer(home, "{\"ok\":true}", (cli, seen) -> {
            assertNull(one(cli, seen, "policy-ha-pairs").query());
            assertNull(one(cli, seen, "policy-hygiene-summary").query());
            assertNull(one(cli, seen, "policy-hygiene", POLICY).query());
            assertEquals("page=2&findingClass=SHADOWED&severity=HIGH&days=30", one(cli, seen, "policy-hygiene", POLICY, "2", "SHADOWED", "HIGH", "30").query());
            assertEquals("severity=HIGH", one(cli, seen, "policy-hygiene", POLICY, "-", "-", "HIGH").query());
            assertEquals("page=1&type=T&grade=G&days=7", one(cli, seen, "policy-insights", POLICY, "1", "T", "G", "7").query());
            assertNull(one(cli, seen, "policy-insights-csv", POLICY).query());
            assertEquals("type=T&grade=G&days=7", one(cli, seen, "policy-insights-csv", POLICY, "T", "G", "7").query());
            assertEquals("grade=G", one(cli, seen, "policy-insights-csv", POLICY, "-", "G").query());
            assertEquals("list=ANY_SERVICE&state=NOT_EVALUABLE&page=1&q=web&days=90",
                one(cli, seen, "policy-risky-rules", POLICY, "ANY_SERVICE", "NOT_EVALUABLE", "1", "web", "90").query());
            assertEquals("list=BROAD_ACCESS", one(cli, seen, "policy-risky-rules-csv", POLICY, "BROAD_ACCESS").query());
            assertEquals("insightId=" + INSIGHT, one(cli, seen, "policy-insight", POLICY, INSIGHT).query());
            assertEquals("insightId=" + INSIGHT + "&days=14", one(cli, seen, "policy-insight", POLICY, INSIGHT, "14").query());
            assertNull(one(cli, seen, "policy-insight-fleet").query());
            assertEquals("queue=shadowed&page=2&pageSize=200", one(cli, seen, "policy-insight-fleet", "shadowed", "2", "200").query());
            assertEquals("pageSize=25", one(cli, seen, "policy-insight-fleet", "-", "-", "25").query());
            assertNull(one(cli, seen, "policy-proposal", POLICY).query());
            assertEquals("days=30", one(cli, seen, "policy-proposal", POLICY, "30").query());
            assertNull(one(cli, seen, "policy-proposal", POLICY, "-").query());
            var previewEmpty = one(cli, seen, "policy-proposal-preview", POLICY);
            assertEquals("POST /policies/{id}/proposals/preview", previewEmpty.route());
            assertNull(previewEmpty.query());
            assertEquals("{\"moveRuleIds\":[],\"mergeSurvivingRuleIds\":[],\"acrossSections\":false}", previewEmpty.body());
            var previewSubset = one(cli, seen, "policy-proposal-preview", POLICY, "r2,r4", "m1", "180", "--acrossSections");
            assertEquals("{\"moveRuleIds\":[\"r2\",\"r4\"],\"mergeSurvivingRuleIds\":[\"m1\"],\"acrossSections\":true,\"days\":180}",
                    previewSubset.body());
            var previewMergesOnly = one(cli, seen, "policy-proposal-preview", "--acrossSections", POLICY, "-", "m1,m2", "-");
            assertEquals("{\"moveRuleIds\":[],\"mergeSurvivingRuleIds\":[\"m1\",\"m2\"],\"acrossSections\":true}",
                    previewMergesOnly.body());
            // Cleanup step 5: the pre-change what-if check lives in PolicyWhatIfController; scalar arguments travel as strings, cells as lists.
            var whatIf = one(cli, seen, "policy-what-if", POLICY, "TOP", "-", "accept", "192.0.2.0/24,any", "198.51.100.1", "tcp/443");
            assertEquals("POST /policies/{id}/what-if", whatIf.route());
            assertNull(whatIf.query());
            assertEquals("{\"placement\":\"TOP\",\"action\":\"accept\",\"source\":[\"192.0.2.0/24\",\"any\"],"
                    + "\"destination\":[\"198.51.100.1\"],\"service\":[\"tcp/443\"]}", whatIf.body());
            assertEquals("{}", one(cli, seen, "policy-what-if", POLICY).body());
            // The ledger coverage route lives in RuleUsageCoverageController (see extraCommands); its query names are checked here.
            assertEquals("rule=K1", one(cli, seen, "policy-rule-usage-coverage", POLICY, "K1").query());
            assertEquals("rule=K1&since=2026-11-01", one(cli, seen, "policy-rule-usage-coverage", POLICY, "K1", "2026-11-01").query());
            // The ledger rule-table route lives in RuleUsageLedgerRulesController (see extraCommands); the id is the snapshot rule id.
            assertEquals("rule=R1", one(cli, seen, "policy-rule-usage-ledger-rules", POLICY, "R1").query());
            assertEquals("rule=a%26b%3Dc", one(cli, seen, "policy-rule-usage-ledger-rules", POLICY, "a&b=c").query());
            // The per-object ledger detail of one rule: the rule id travels as the single "rule" query value, URL-encoded.
            assertEquals("rule=" + RULE, one(cli, seen, "policy-rule-usage-ledger-rule", POLICY, RULE).query());
            assertEquals("rule=a%2Fb", one(cli, seen, "policy-rule-usage-ledger-rule", POLICY, "a/b").query());
            assertEquals("ruleId=a%26b%3Dc", one(cli, seen, "policy-rule", POLICY, "a&b=c").query());
            assertEquals("ruleId=R1&days=5", one(cli, seen, "policy-rule", POLICY, "R1", "5").query());
            assertEquals("findingClass=SHADOWED&days=9", one(cli, seen, "policy-hygiene-csv", POLICY, "SHADOWED", "-", "9").query());
            assertNull(one(cli, seen, "policy-rules-csv", POLICY).query());
            assertEquals("q=hits%3D0+AND+action%3D%27accept%27&hitFilter=inactive&days=30&sort=name&order=desc",
                one(cli, seen, "policy-rules-csv", POLICY, "hits=0 AND action='accept'", "inactive", "30", "name", "desc").query());
            assertEquals("hitFilter=never", one(cli, seen, "policy-rules-csv", POLICY, "-", "never").query());
            assertEquals("logState=NOT_SEEN_IN_COVERED_PERIOD", one(cli, seen, "policy-rules-csv", POLICY, "-", "-", "-", "-", "-", "NOT_SEEN_IN_COVERED_PERIOD").query());
            assertEquals("q=x&hitFilter=never&days=60&sort=name&order=desc&logState=SEEN",
                one(cli, seen, "policy-rules-csv", POLICY, "x", "never", "60", "name", "desc", "SEEN").query());
            assertEquals("contents=true", one(cli, seen, "policy-rules-csv", POLICY, "-", "-", "-", "-", "-", "-", "true").query());
            assertNull(one(cli, seen, "policy-export-zip", home.resolve("a.zip").toString()).query());
            assertEquals("contents=true", one(cli, seen, "policy-export-zip", home.resolve("a.zip").toString(), "true").query());
            assertNull(one(cli, seen, "policy-tree").query());
            assertEquals("source=S1&container=C1&device=" + DEVICE, one(cli, seen, "policy-tree", "S1", "C1", DEVICE).query());
            assertEquals("container=C1", one(cli, seen, "policy-tree", "-", "C1").query());
            assertNull(one(cli, seen, "policy-devices").query());
            assertEquals("policy=" + POLICY + "&page=1&q=fw+one", one(cli, seen, "policy-device", DEVICE, POLICY, "1", "fw one").query());
            assertEquals("page=3&q=x&hitFilter=never&days=60&sort=name&order=desc",
                    one(cli, seen, "policy-show", POLICY, "3", "x", "never", "60", "name", "desc").query());
            // The Time column's sort key travels unchanged on both rule-list commands.
            assertEquals("sort=time&order=asc", one(cli, seen, "policy-show", POLICY, "-", "-", "-", "-", "time", "asc").query());
            assertEquals("sort=time&order=desc", one(cli, seen, "policy-rules-csv", POLICY, "-", "-", "-", "time", "desc").query());
            assertEquals("logState=NOT_SEEN_IN_COVERED_PERIOD", one(cli, seen, "policy-show", POLICY, "-", "-", "-", "-", "-", "-", "NOT_SEEN_IN_COVERED_PERIOD").query());
            assertEquals("page=1&hitFilter=never&logState=UNKNOWN", one(cli, seen, "policy-show", POLICY, "1", "-", "never", "-", "-", "-", "UNKNOWN").query());
            assertEquals("decision=DISABLE&order=rule", one(cli, seen, "policy-rule-decisions", POLICY, "DISABLE", "--order", "rule").query());
            assertEquals("order=open-space", one(cli, seen, "policy-rule-decisions-csv", "--order", "open-space", POLICY).query());
            assertNull(one(cli, seen, "policy-rule-decisions", POLICY).query());
            assertEquals("rule=R1&page=2", one(cli, seen, "policy-history", POLICY, "R1", "2").query());
            assertEquals("device=" + DEVICE, one(cli, seen, "policy-object", OBJECT, DEVICE).query());
            assertEquals("policy=" + POLICY, one(cli, seen, "policy-object", OBJECT, "-", POLICY).query());
            assertEquals("source=SRC-1", one(cli, seen, "policy-domain-objects", DOMAIN, "SRC-1").query());
            assertEquals("source=SRC-1&page=1&q=a&type=host&hygiene=unused&sort=name&order=asc",
                    one(cli, seen, "policy-domain-objects", DOMAIN, "SRC-1", "1", "a", "host", "unused", "name", "asc").query());
            assertEquals("source=SRC-1&page=1&q=a&type=time&hygiene=unused&sort=name&order=asc&scheduleState=expired",
                    one(cli, seen, "policy-domain-objects", DOMAIN, "SRC-1", "1", "a", "time", "unused", "name", "asc", "expired").query());
            assertEquals("source=SRC-1&type=time&scheduleState=expiring",
                    one(cli, seen, "policy-domain-objects", DOMAIN, "SRC-1", "-", "-", "time", "-", "-", "-", "expiring").query());
            assertEquals("source=SRC-1", one(cli, seen, "policy-domain-objects", DOMAIN, "SRC-1", "-", "-", "-", "-", "-", "-", "-").query());
            for (String state : List.of("active", "upcoming", "expired", "expiring", "unknown", "recurring")) {
                assertEquals("source=SRC-1&scheduleState=" + state,
                        one(cli, seen, "policy-domain-objects", DOMAIN, "SRC-1", "-", "-", "-", "-", "-", "-", state).query());
            }
            assertEquals("source=SRC-1&labels=L1%2CL2",
                    one(cli, seen, "policy-domain-objects", DOMAIN, "SRC-1", "-", "-", "-", "-", "-", "-", "-", "L1,L2").query());
            assertEquals("source=SRC-1&scheduleState=", one(cli, seen, "policy-domain-objects", DOMAIN, "SRC-1", "-", "-", "-", "-", "-", "-", "").query());
            assertEquals("source=SRC-1&uid=" + OBJECT + "&page=2&sort=n&order=desc",
                    one(cli, seen, "policy-domain-object-usage", DOMAIN, "SRC-1", OBJECT, "2", "n", "desc").query());
            assertEquals("source=SRC-1&page=1&q=a", one(cli, seen, "policy-domain-duplicates", DOMAIN, "SRC-1", "1", "a").query());
            assertEquals("source=SRC-1&policy=" + POLICY + "&sort=s&order=asc",
                    one(cli, seen, "policy-domain-installation", DOMAIN, "SRC-1", "-", "-", POLICY, "s", "asc").query());
            assertEquals("source=SRC-1&page=4", one(cli, seen, "policy-domain-unused", DOMAIN, "SRC-1", "4").query());
            assertEquals("source=SRC-1&page=4", one(cli, seen, "policy-domain-gateways", DOMAIN, "SRC-1", "4").query());
            assertEquals("source=SRC-1&page=4", one(cli, seen, "policy-domain-hits", DOMAIN, "SRC-1", "4").query());
        });
    }

    private static final Path SCHEDULE_STATE_SOURCE = Path.of("..", "service", "src", "main", "java", "com", "securityexpert", "nexus", "ui2", "service", "policy",
            "PolicyScheduleState.java");

    private static final Path OBJECTS_CONTROLLER = Path.of("..", "service", "src", "main", "java", "com", "securityexpert", "nexus", "ui2", "service", "policy",
            "PolicyController.java");

    @Test
    @DisplayName("policy-domain-objects: its query names are the controller's own parameter names, scheduleState and labels last, and its closed value set is the controller's")
    void domainObjectsScheduleStateParity() throws Exception {
        String source = Files.readString(OBJECTS_CONTROLLER, StandardCharsets.UTF_8);
        int at = source.indexOf("@GetMapping(\"/api/v2/policy/domains/{id}/objects\")");
        assertTrue(at >= 0, "the controller route moved; extend PolicyCli");
        String signature = source.substring(at, source.indexOf("HttpServletRequest request", at));
        Matcher names = Pattern.compile("@RequestParam(?:\\(defaultValue = \"[^\"]*\"\\))? (?:String|int) (\\w+)").matcher(signature);
        List<String> parameters = new ArrayList<>();
        while (names.find()) parameters.add(names.group(1));
        assertEquals(List.of("source", "page", "q", "type", "hygiene", "sort", "order", "scheduleState", "labels"), parameters, "the controller's parameter list changed; extend PolicyCli");
        // The controller validates against the service's one vocabulary; it keeps no spelling of its own.
        assertTrue(source.contains("PolicyScheduleState.validFilter(scheduleState)"), "the controller no longer validates scheduleState against PolicyScheduleState.FILTERS");
        assertFalse(source.contains("\"expiring\", \"unknown\""), "the controller spells a scheduleState word list of its own; read PolicyScheduleState.FILTERS");
    }

    @Test
    @DisplayName("policy-domain-objects: PolicyCli.SCHEDULE_STATES and the service's PolicyScheduleState.FILTERS are the same set of words (drift test)")
    void scheduleStateVocabularyDoesNotDrift() throws Exception {
        String source = Files.readString(SCHEDULE_STATE_SOURCE, StandardCharsets.UTF_8);
        Matcher declaration = Pattern.compile("FILTERS\\s*=\\s*Set\\.of\\(([^)]*)\\)").matcher(source);
        assertTrue(declaration.find(), "PolicyScheduleState.FILTERS moved or changed shape; update this test");
        TreeSet<String> service = new TreeSet<>();
        Matcher words = Pattern.compile("\"([^\"]*)\"").matcher(declaration.group(1));
        while (words.find()) service.add(words.group(1));
        assertEquals(service, new TreeSet<>(PolicyCli.SCHEDULE_STATES),
                "PolicyScheduleState.FILTERS and PolicyCli.SCHEDULE_STATES differ; change both (and scheduleStateWords.ts)");
        assertTrue(service.contains("recurring"));
    }

    @Test
    @DisplayName("policy-domain-objects-csv: the paged route's filters minus page, scheduleState last, and the controller's own parameter names")
    void domainObjectsCsvParity(@TempDir Path home) throws Exception {
        String source = Files.readString(OBJECTS_CONTROLLER, StandardCharsets.UTF_8);
        int at = source.indexOf("@GetMapping(\"/api/v2/policy/domains/{id}/objects.csv\")");
        assertTrue(at >= 0, "the controller route moved; extend PolicyCli");
        String signature = source.substring(at, source.indexOf("HttpServletRequest request", at));
        Matcher names = Pattern.compile("@RequestParam(?:\\(defaultValue = \"[^\"]*\"\\))? (?:String|int) (\\w+)").matcher(signature);
        List<String> parameters = new ArrayList<>();
        while (names.find()) parameters.add(names.group(1));
        assertEquals(List.of("source", "q", "type", "hygiene", "sort", "order", "scheduleState"), parameters, "the controller's parameter list changed; extend PolicyCli");
        withServer(home, "Container,Object name\r\n", (cli, seen) -> {
            assertEquals("source=SRC-1&q=a&type=time&hygiene=unused&sort=name&order=asc&scheduleState=expired",
                    one(cli, seen, "policy-domain-objects-csv", DOMAIN, "SRC-1", "a", "time", "unused", "name", "asc", "expired").query());
            assertEquals("source=SRC-1&type=time&scheduleState=expiring",
                    one(cli, seen, "policy-domain-objects-csv", DOMAIN, "SRC-1", "-", "time", "-", "-", "-", "expiring").query());
        });
    }

    @Test
    @DisplayName("usage errors exit 2 and send nothing")
    void usageErrorsSendNothing(@TempDir Path home) throws Exception {
        List<String[]> bad = List.of(
                new String[] {"policy-ha-pairs", "extra"},
                new String[] {"policy-hygiene"},
                new String[] {"policy-hygiene", "not-an-id"},
                new String[] {"policy-hygiene", POLICY, "1", "a", "b", "30", "extra"},
                new String[] {"policy-insight", POLICY},
                new String[] {"policy-insight", POLICY, "-"},
                new String[] {"policy-proposal"},
                new String[] {"policy-proposal", "not-an-id"},
                new String[] {"policy-proposal", POLICY, "30", "extra"},
                new String[] {"policy-proposal-preview"},
                new String[] {"policy-proposal-preview", "not-an-id"},
                new String[] {"policy-proposal-preview", POLICY, "r1,"},
                new String[] {"policy-proposal-preview", POLICY, "-", "m1", "0"},
                new String[] {"policy-proposal-preview", POLICY, "-", "m1", "90", "extra"},
                new String[] {"policy-what-if"},
                new String[] {"policy-what-if", "not-an-id"},
                new String[] {"policy-rule", POLICY},
                new String[] {"policy-rule-usage-coverage", POLICY},
                new String[] {"policy-rule-usage-coverage", "not-an-id", "K1"},
                new String[] {"policy-rule-usage-ledger-rules", POLICY},
                new String[] {"policy-rule-usage-ledger-rules", "not-an-id", "R1"},
                new String[] {"policy-rule-usage-ledger-rule", POLICY},
                new String[] {"policy-rule-usage-ledger-rule", "not-an-id", RULE},
                new String[] {"policy-rule-usage-ledger-rule", POLICY, RULE, "extra"},
                new String[] {"policy-device"},
                new String[] {"policy-device", "not-an-id"},
                new String[] {"policy-object", "not-an-id"},
                new String[] {"policy-domain-objects", DOMAIN},
                new String[] {"policy-domain-objects", DOMAIN, "-"},
                new String[] {"policy-domain-objects", DOMAIN, "SRC-1", "-", "-", "-", "-", "-", "-", "Expired"},
                new String[] {"policy-domain-objects", DOMAIN, "SRC-1", "-", "-", "-", "-", "-", "-", "gone"},
                new String[] {"policy-domain-objects", DOMAIN, "SRC-1", "-", "-", "-", "-", "-", "-", "Recurring"},
                new String[] {"policy-domain-objects", DOMAIN, "SRC-1", "-", "-", "-", "-", "-", "-", "expired", "L1", "extra"},
                new String[] {"policy-domain-objects-csv", DOMAIN},
                new String[] {"policy-domain-objects-csv", DOMAIN, "-"},
                new String[] {"policy-domain-objects-csv", DOMAIN, "SRC-1", "-", "-", "-", "-", "-", "gone"},
                new String[] {"policy-domain-objects-csv", DOMAIN, "SRC-1", "-", "-", "-", "-", "-", "expired", "extra"},
                new String[] {"policy-domain-object-usage", DOMAIN, "SRC-1"},
                new String[] {"policy-domain-hits", "not-an-id", "SRC-1"},
                new String[] {"policy-domain-hits", DOMAIN, "SRC-1", "1", "extra"},
                new String[] {"policy-rule-decisions", POLICY, "--order"},
                new String[] {"policy-rule-decisions", POLICY, "--order", "size"},
                new String[] {"policy-rule-decisions-csv", POLICY, "--order", "rule", "--order", "rule"});
        PrintStream err = System.err;
        try {
            withServer(home, "{}", (cli, seen) -> {
                for (String[] args : bad) {
                    ByteArrayOutputStream stderr = new ByteArrayOutputStream();
                    System.setErr(new PrintStream(stderr, true, StandardCharsets.UTF_8));
                    int code = cli.run(args);
                    System.setErr(err);
                    assertEquals(2, code, String.join(" ", args));
                    assertTrue(stderr.toString(StandardCharsets.UTF_8).startsWith("usage: ") || stderr.toString(StandardCharsets.UTF_8).contains("opaque"), String.join(" ", args));
                }
                assertEquals(List.of(), seen, "a usage error must not reach the server");
            });
        } finally {
            System.setErr(err);
        }
    }

    @Test
    @DisplayName("the CLI prints the server's answer verbatim, JSON or the CSV body, and adds nothing")
    void outputIsTheServersAnswerOnly(@TempDir Path home) throws Exception {
        PrintStream out = System.out;
        try {
            for (String answer : List.of("{\"pairs\":[{\"name\":\"FW-TANGO-04\",\"state\":\"HA_POLICY_DIVERGENT\"}]}",
                    "rule,class,severity\nR1,SHADOWED,HIGH")) {
                withServer(home, answer, (cli, seen) -> {
                    for (String[] args : List.of(new String[] {"policy-ha-pairs"}, new String[] {"policy-local-gateway-coverage"}, new String[] {"policy-hygiene-csv", POLICY}, new String[] {"policy-insights-csv", POLICY}, new String[] {"policy-risky-rules-csv", POLICY}, new String[] {"policy-rules-csv", POLICY}, new String[] {"policy-domain-objects-csv", DOMAIN, "SRC-1"})) {
                        ByteArrayOutputStream stdout = new ByteArrayOutputStream();
                        System.setOut(new PrintStream(stdout, true, StandardCharsets.UTF_8));
                        int code = cli.run(args);
                        System.setOut(out);
                        assertEquals(0, code, args[0]);
                        assertEquals(answer, stdout.toString(StandardCharsets.UTF_8).strip(), args[0]);
                    }
                });
            }
        } finally {
            System.setOut(out);
        }
    }

    @Test
    @DisplayName("the CLI prints the rule ledger's neverInExport field and the rules CSV's 'Never in an upload' column unchanged")
    void neverInExportIsPrintedAsTheServerSendsIt(@TempDir Path home) throws Exception {
        PrintStream out = System.out;
        try {
            for (String answer : List.of(
                    "{\"rules\":[{\"ruleId\":\"R1\",\"state\":\"NOT_SEEN_IN_COVERED_PERIOD\",\"coveredDays\":90,\"neverInExport\":true}]}",
                    "{\"rules\":[{\"ruleId\":\"R1\",\"state\":\"NOT_SEEN_IN_COVERED_PERIOD\",\"coveredDays\":89,\"neverInExport\":false}]}",
                    "Rule identified by name only,Never in an upload\r\nno,yes\r\nno,no\r\n,")) {
                withServer(home, answer, (cli, seen) -> {
                    for (String[] args : List.of(new String[] {"policy-rule-usage-ledger-rules", POLICY, "R1"}, new String[] {"policy-rule", POLICY, "R1"},
                            new String[] {"policy-rules-csv", POLICY, "-", "-", "-", "-", "-", "NOT_SEEN_IN_COVERED_PERIOD"})) {
                        ByteArrayOutputStream stdout = new ByteArrayOutputStream();
                        System.setOut(new PrintStream(stdout, true, StandardCharsets.UTF_8));
                        int code = cli.run(args);
                        System.setOut(out);
                        assertEquals(0, code, args[0]);
                        assertEquals(answer.strip(), stdout.toString(StandardCharsets.UTF_8).strip(), args[0]);
                    }
                });
            }
        } finally {
            System.setOut(out);
        }
    }

    @Test
    @DisplayName("the usage text lists every policy command, and none of the names is an existing command")
    void usageListsEveryCommandAndNoNameCollides() throws Exception {
        PrintStream out = System.out;
        ByteArrayOutputStream stdout = new ByteArrayOutputStream();
        try {
            System.setOut(new PrintStream(stdout, true, StandardCharsets.UTF_8));
            NexusSessionCli.printUsage();
        } finally {
            System.setOut(out);
        }
        String usage = stdout.toString(StandardCharsets.UTF_8);
        List<String> names = PolicyCli.names();
        // The table's commands, the extra commands, the usage ledger calendar (own controller, own test above) and the POST what-if command
        // (own controller, checked in the table test above through its request body).
        assertEquals(commands().size() + extraCommands().size() + 2, names.size());
        assertEquals(names.size(), new TreeSet<>(names).size(), "duplicate command name");
        for (String name : names) {
            assertTrue(name.startsWith("policy-") || name.equals("rule-usage-ledger-calendar"), name);
            assertFalse(List.of("policy", "policy-set", "policy-collect").contains(name), name + " collides with an existing command");
            assertTrue(usage.contains("  " + name + " ") || usage.contains("  " + name + "\n"), "the usage text does not list " + name);
        }
        // Every other command word of the usage text and of the source dispatch is not one of ours.
        String dispatch = Files.readString(Path.of("src", "main", "java", "com", "securityexpert", "nexus", "ui2", "cli", "NexusSessionCli.java"));
        for (String name : names) {
            assertFalse(dispatch.contains("case \"" + name + "\""), name + " is already a NexusSessionCli command");
        }
        for (String other : List.of("ZonesMatrixCli", "CutoverCli", "ScriptCli", "StaticRouteCli", "FailoverCli", "SupportBundleCli", "SanitizerCli")) {
            String source = Files.readString(Path.of("src", "main", "java", "com", "securityexpert", "nexus", "ui2", "cli", other + ".java"));
            for (String name : names) assertFalse(source.contains("case \"" + name + "\""), name + " is already a command of " + other);
        }
    }
}
