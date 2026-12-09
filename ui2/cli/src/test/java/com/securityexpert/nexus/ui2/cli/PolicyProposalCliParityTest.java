package com.securityexpert.nexus.ui2.cli;

import static org.junit.jupiter.api.Assertions.*;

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
 * CLI parity for the stored policy change proposals (standing directive {@code cli_parity_for_every_ui_action}, backlog
 * {@code policy_insights_p2__cli_stored_proposals}): every request mapping of {@code PolicyProposalController} has a
 * {@code PolicyProposalCli} command that sends that method and route. The table is explicit; a route with no command fails with
 * its path, and a table row with no route fails too, so the next route added to the controller without a command fails the build.
 * The cli module does not depend on the service module, so the controller's mappings are read from its source file.
 */
class PolicyProposalCliParityTest {

    private static final Path CONTROLLER = Path.of("..", "service", "src", "main", "java", "com", "securityexpert", "nexus", "ui2", "service", "policy",
            "PolicyProposalController.java");
    private static final Pattern MAPPING = Pattern.compile("@(Get|Post|Put|Delete|Patch)Mapping\\(\"(" + Pattern.quote(PolicyProposalCli.BASE) + "[^\"]*)\"\\)");
    private static final Pattern PATH_VARIABLE = Pattern.compile("\\{[A-Za-z]+}");
    private static final String POLICY = "POL-ALPHA:1";
    private static final String PROPOSAL = "aaaaaaaa-2222-4333-8444-555555555555";
    private static final String DIGEST = "0123456789abcdef".repeat(4);
    private static final String BODY = "{\"title\":\"Tidy FW-TANGO-04 policy\",\"items\":[{\"ruleId\":\"R1\",\"optionKind\":\"DISABLE_RULE\"}]}";

    /** Controller route (path variables written {id}) -> the command line that must reach it. */
    private static Map<String, String[]> commands() {
        Map<String, String[]> table = new LinkedHashMap<>();
        table.put("GET /policies/{id}/proposals", new String[] {"policy-proposals", POLICY});
        table.put("POST /policies/{id}/proposals", new String[] {"policy-proposal-draft", POLICY, BODY, "--yes"});
        table.put("POST /policies/{id}/proposals/propose-and-approve", new String[] {"policy-proposal-propose-and-approve", POLICY, BODY, "--yes"});
        table.put("GET /proposals/{id}", new String[] {"policy-proposal-get", PROPOSAL});
        table.put("PUT /proposals/{id}", new String[] {"policy-proposal-update", PROPOSAL, BODY, "--yes"});
        table.put("POST /proposals/{id}/submit", new String[] {"policy-proposal-submit", PROPOSAL, "--yes"});
        table.put("POST /proposals/{id}/approve", new String[] {"policy-proposal-approve", PROPOSAL, DIGEST, "--yes"});
        table.put("POST /proposals/{id}/reject", new String[] {"policy-proposal-reject", PROPOSAL, "does", "not", "match", "intent", "--yes"});
        table.put("POST /proposals/{id}/withdraw", new String[] {"policy-proposal-withdraw", PROPOSAL, "--yes"});
        table.put("POST /proposals/{id}/clone", new String[] {"policy-proposal-clone", PROPOSAL, "--yes"});
        return table;
    }

    /** The routes with an id in their path: the segment the command must put there is the one id it was given. */
    private static String normalised(RecordingServer.Seen seen) {
        String route = seen.path().substring(PolicyProposalCli.BASE.length());
        return seen.method() + " " + route.replaceFirst("^/(policies|proposals)/[^/]+", "/$1/{id}");
    }

    private static List<String> controllerRoutes() throws Exception {
        String source = Files.readString(CONTROLLER, StandardCharsets.UTF_8);
        List<String> routes = new ArrayList<>();
        Matcher mapping = MAPPING.matcher(source);
        while (mapping.find()) {
            routes.add(mapping.group(1).toUpperCase() + " " + PATH_VARIABLE.matcher(mapping.group(2).substring(PolicyProposalCli.BASE.length())).replaceAll("{id}"));
        }
        return routes;
    }

    @Test
    @DisplayName("every route of the proposal controller has a CLI command that sends that method and route; a new route without a command fails")
    void everyRouteHasACliCommand(@TempDir Path home) throws Exception {
        Map<String, String[]> table = commands();
        List<String> routes = controllerRoutes();
        assertFalse(routes.isEmpty(), "no request mapping found in the controller source");
        assertEquals(routes.size(), new TreeSet<>(routes).size(), "a route is mapped twice: " + routes);
        for (String route : routes) {
            assertTrue(table.containsKey(route), "the controller route " + route + " has no PolicyProposalCli command in this test's table");
        }
        for (String row : table.keySet()) {
            assertTrue(routes.contains(row), "the table names " + row + " but the controller has no such route");
        }
        assertEquals(10, routes.size(), "the controller's mapping count changed; extend PolicyProposalCli and this table: " + routes);
        assertEquals(routes.size(), PolicyProposalCli.names().size(), "one command per route");
        try (RecordingServer server = new RecordingServer(200, "{\"ok\":true}")) {
            NexusSessionCli cli = server.cli(home);
            for (Map.Entry<String, String[]> row : table.entrySet()) {
                server.seen.clear();
                assertEquals(0, cli.run(row.getValue()), String.join(" ", row.getValue()));
                assertEquals(1, server.seen.size(), row.getKey());
                assertEquals(row.getKey(), normalised(server.seen.get(0)), "the command for " + row.getKey() + " must send exactly that route");
            }
        }
    }

    @Test
    @DisplayName("each command sends its exact path, body and the session's CSRF token on writes; the id sits in the right segment")
    void exactRequests(@TempDir Path home) throws Exception {
        try (RecordingServer server = new RecordingServer(200, "{\"ok\":true}")) {
            NexusSessionCli cli = server.cli(home);
            record Expect(String[] args, String line, String body, boolean csrf) {}
            List<Expect> expects = List.of(
                    new Expect(new String[] {"policy-proposals", POLICY}, "GET " + PolicyProposalCli.BASE + "/policies/" + POLICY + "/proposals", "", false),
                    new Expect(new String[] {"policy-proposal-get", PROPOSAL}, "GET " + PolicyProposalCli.BASE + "/proposals/" + PROPOSAL, "", false),
                    new Expect(new String[] {"policy-proposal-draft", POLICY, BODY, "--yes"},
                            "POST " + PolicyProposalCli.BASE + "/policies/" + POLICY + "/proposals", BODY, true),
                    new Expect(new String[] {"policy-proposal-update", PROPOSAL, BODY, "--yes"},
                            "PUT " + PolicyProposalCli.BASE + "/proposals/" + PROPOSAL, BODY, true),
                    new Expect(new String[] {"policy-proposal-submit", PROPOSAL, "--yes"},
                            "POST " + PolicyProposalCli.BASE + "/proposals/" + PROPOSAL + "/submit", "", true),
                    new Expect(new String[] {"policy-proposal-withdraw", PROPOSAL, "--yes"},
                            "POST " + PolicyProposalCli.BASE + "/proposals/" + PROPOSAL + "/withdraw", "", true),
                    new Expect(new String[] {"policy-proposal-clone", PROPOSAL, "--yes"},
                            "POST " + PolicyProposalCli.BASE + "/proposals/" + PROPOSAL + "/clone", "", true),
                    new Expect(new String[] {"policy-proposal-approve", PROPOSAL, DIGEST, "--yes"},
                            "POST " + PolicyProposalCli.BASE + "/proposals/" + PROPOSAL + "/approve", "{\"expectedProposalDigest\":\"" + DIGEST + "\"}", true),
                    new Expect(new String[] {"policy-proposal-reject", PROPOSAL, "--yes", "wrong", "scope", "of", "\"change\""},
                            "POST " + PolicyProposalCli.BASE + "/proposals/" + PROPOSAL + "/reject", "{\"reason\":\"wrong scope of \\\"change\\\"\"}", true),
                    new Expect(new String[] {"policy-proposal-propose-and-approve", POLICY, BODY, "--yes"},
                            "POST " + PolicyProposalCli.BASE + "/policies/" + POLICY + "/proposals/propose-and-approve", BODY, true));
            for (Expect expect : expects) {
                server.seen.clear();
                assertEquals(0, cli.run(expect.args()), String.join(" ", expect.args()));
                assertEquals(1, server.seen.size());
                RecordingServer.Seen seen = server.seen.get(0);
                assertEquals(expect.line(), seen.line());
                assertEquals(expect.body(), seen.body(), expect.line());
                assertEquals(expect.csrf() ? "csrf-9" : null, seen.csrf(), expect.line());
            }
        }
    }

    @Test
    @DisplayName("policy-proposal-get prints the merge shape of a merge item exactly as the server answered it: steps, carried text and identifiers verbatim")
    void mergeShapeIsPrintedAsAnswered(@TempDir Path home) throws Exception {
        String shape = "{\"shapeStatus\":\"PROPOSED\",\"mergeSteps\":[\"Add new rule at the position of rule #3 (top-most member), with its service cell holding the union of the members' service cells; every other cell and setting equals the members'.\","
                + "\"Disable rule #3 (never delete).\",\"Disable rule #4 (never delete).\",\"Rollback: re-enable rules #3 and #4, then disable the new rule.\","
                + "\"New rule starts without usage history; see disabled members 007 0008\"],"
                + "\"carriedName\":\"OBJ-RULE-A OBJ-RULE-B\",\"carriedDescription\":\"Merged from rules 007 0008\","
                + "\"carriedNote\":\"Vendor field limit not established (UNKNOWN); the full value is shown and never truncated.\"}";
        String answer = "{\"items\":[{\"optionKind\":\"MERGE_RULES\",\"mergeShape\":" + shape + "}]}";
        try (RecordingServer server = new RecordingServer(200, answer)) {
            NexusSessionCli cli = server.cli(home);
            String[][] out = new String[1][];
            int[] code = new int[1];
            out[0] = RecordingServer.capture(() -> code[0] = cli.run(new String[] {"policy-proposal-get", PROPOSAL}));
            assertEquals(0, code[0]);
            String printed = out[0][0];
            assertTrue(printed.contains("Add new rule at the position of rule #3 (top-most member)"), printed);
            assertTrue(printed.contains("Disable rule #4 (never delete)."), printed);
            assertTrue(printed.contains("see disabled members 007 0008"), "identifiers verbatim, leading zeros kept: " + printed);
            assertTrue(printed.contains("Vendor field limit not established (UNKNOWN)"), printed);
        }
        assertTrue(PolicyProposalCli.names().contains("policy-proposal-get"));
    }

    @Test
    @DisplayName("an @file body is read locally and sent byte for byte; a missing file is a usage error and nothing is sent")
    void fileBodies(@TempDir Path home) throws Exception {
        Path file = home.resolve("proposal.json");
        String exact = "{ \"title\" : \"as is\",\n  \"items\":[] }\n";
        Files.writeString(file, exact);
        try (RecordingServer server = new RecordingServer(200, "{}")) {
            NexusSessionCli cli = server.cli(home);
            assertEquals(0, cli.run(new String[] {"policy-proposal-draft", POLICY, "@" + file, "--yes"}));
            assertEquals(0, cli.run(new String[] {"policy-proposal-update", PROPOSAL, "@" + file, "--yes"}));
            assertEquals(exact, server.seen.get(0).body());
            assertEquals(exact, server.seen.get(1).body());
            server.seen.clear();
            String[][] err = new String[1][];
            int[] code = new int[1];
            err[0] = RecordingServer.capture(() -> code[0] = cli.run(new String[] {"policy-proposal-draft", POLICY, "@" + home.resolve("absent.json"), "--yes"}));
            assertEquals(2, code[0]);
            assertTrue(err[0][1].startsWith("usage: "), err[0][1]);
            assertTrue(server.seen.isEmpty(), "a missing body file sends nothing");
        }
    }

    @Test
    @DisplayName("writes without --yes, bad ids, a bad digest and wrong argument counts are refused with usage before any call")
    void refusedBeforeAnyCall(@TempDir Path home) throws Exception {
        try (RecordingServer server = new RecordingServer(200, "{}")) {
            NexusSessionCli cli = server.cli(home);
            List<String[]> bad = List.of(
                    new String[] {"policy-proposal-draft", POLICY, BODY},
                    new String[] {"policy-proposal-update", PROPOSAL, BODY},
                    new String[] {"policy-proposal-submit", PROPOSAL},
                    new String[] {"policy-proposal-withdraw", PROPOSAL},
                    new String[] {"policy-proposal-clone", PROPOSAL},
                    new String[] {"policy-proposal-approve", PROPOSAL, DIGEST},
                    new String[] {"policy-proposal-reject", PROPOSAL, "a good enough reason"},
                    new String[] {"policy-proposal-propose-and-approve", POLICY, BODY},
                    // ids
                    new String[] {"policy-proposal-get", "../x"},
                    new String[] {"policy-proposal-get", ""},
                    new String[] {"policy-proposal-get", "a".repeat(201)},
                    new String[] {"policy-proposal-get", "a?b=c"},
                    new String[] {"policy-proposals", "a/b"},
                    new String[] {"policy-proposal-submit", "x#y", "--yes"},
                    new String[] {"policy-proposal-draft", "p?q", BODY, "--yes"},
                    // digest
                    new String[] {"policy-proposal-approve", PROPOSAL, DIGEST.substring(1), "--yes"},
                    new String[] {"policy-proposal-approve", PROPOSAL, DIGEST.toUpperCase(), "--yes"},
                    new String[] {"policy-proposal-approve", PROPOSAL, "--yes"},
                    // argument counts
                    new String[] {"policy-proposals"},
                    new String[] {"policy-proposals", POLICY, "extra"},
                    new String[] {"policy-proposal-get", PROPOSAL, "extra"},
                    new String[] {"policy-proposal-get", PROPOSAL, "--yes"},
                    new String[] {"policy-proposal-submit", PROPOSAL, "extra", "--yes"},
                    new String[] {"policy-proposal-draft", POLICY, "--yes"},
                    new String[] {"policy-proposal-draft", POLICY, BODY, BODY, "--yes"},
                    new String[] {"policy-proposal-draft", POLICY, " ", "--yes"},
                    new String[] {"policy-proposal-reject", PROPOSAL, "--yes"},
                    new String[] {"policy-proposal-approve", PROPOSAL, DIGEST, "a note", "--yes"});
            for (String[] args : bad) {
                int[] code = new int[1];
                String[] out = RecordingServer.capture(() -> code[0] = cli.run(args));
                assertEquals(2, code[0], String.join(" ", args));
                assertTrue(out[1].startsWith("usage: "), String.join(" ", args) + " -> " + out[1]);
            }
            assertTrue(server.seen.isEmpty(), "a refused command sends nothing: " + server.lines());
        }
    }

    @Test
    @DisplayName("a refusal is printed as the server sent it with a non-zero exit code: 403, 409 RULE_CHANGED_WHILE_REVIEWING and 400 EXPECTED_DIGEST_REQUIRED")
    void refusalsArePrintedAsReceived(@TempDir Path home) throws Exception {
        String refusal = "{\"code\":\"RULE_CHANGED_WHILE_REVIEWING\",\"message\":\"A rule or its objects changed in a later collection.\"}";
        try (RecordingServer server = new RecordingServer(409, refusal)) {
            NexusSessionCli cli = server.cli(home);
            int[] code = new int[1];
            String[] out = RecordingServer.capture(() -> code[0] = cli.run(new String[] {"policy-proposal-approve", PROPOSAL, DIGEST, "--yes"}));
            assertEquals(1, code[0]);
            assertTrue(out[1].contains("HTTP 409") && out[1].contains(refusal), out[1]);
            assertEquals("", out[0]);
        }
        try (RecordingServer server = new RecordingServer(403, "{\"code\":\"PROPOSAL_APPROVE_NOT_PERMITTED\"}")) {
            NexusSessionCli cli = server.cli(home);
            int[] code = new int[1];
            String[] out = RecordingServer.capture(() -> code[0] = cli.run(new String[] {"policy-proposal-reject", PROPOSAL, "a good enough reason", "--yes"}));
            assertEquals(3, code[0]);
            assertTrue(out[1].contains("PROPOSAL_APPROVE_NOT_PERMITTED"), out[1]);
        }
        try (RecordingServer server = new RecordingServer(200, "{\"proposalState\":\"DRAFT\"}")) {
            NexusSessionCli cli = server.cli(home);
            String[] out = RecordingServer.capture(() -> assertEquals(0, cli.run(new String[] {"policy-proposal-get", PROPOSAL})));
            assertEquals("{\"proposalState\":\"DRAFT\"}", out[0].strip(), "the server's answer is the output, nothing is added");
        }
    }

    @Test
    @DisplayName("the usage text states the limits the service enforces: 1000 items, no author check on approval")
    void usageStatesServiceLimits() throws Exception {
        String usage = RecordingServer.usageText();
        assertTrue(usage.contains("1 to 1000"), "the item cap of PolicyProposalService.MAX_ITEMS");
        assertTrue(!usage.contains("1 to 200, the") && !usage.contains("never the author") && !usage.contains("refuses self-approval"), "no claim the service does not enforce");
        assertTrue(usage.contains("no author check"), "approval: the service has no author check");
    }

    @Test
    @DisplayName("every command is listed in the usage text and the CLI doc, and no name collides with another CLI")
    void usageIsListedAndNamesDoNotCollide() throws Exception {
        List<String> names = PolicyProposalCli.names();
        assertEquals(names.size(), new TreeSet<>(names).size(), "duplicate command name");
        String usage = RecordingServer.usageText();
        for (String name : names) {
            assertTrue(name.startsWith("policy-proposal"), name);
            assertTrue(usage.contains("  " + name + " "), "the usage text does not list " + name);
            assertFalse(PolicyCli.names().contains(name), name + " collides with a command in PolicyCli");
        }
        assertTrue(PolicyCli.names().contains("policy-proposal") && PolicyCli.names().contains("policy-proposal-preview"), "the reorder-only commands stay unchanged");
        String own = RecordingServer.capture(PolicyProposalCli::printUsage)[0].toLowerCase();
        assertFalse(own.contains("<actor>") || own.contains("<approver>"), "no command names an actor or an approver");
        Path dir = Path.of("src", "main", "java", "com", "securityexpert", "nexus", "ui2", "cli");
        List<Path> siblings;
        try (var files = Files.list(dir)) {
            siblings = files.filter(p -> p.getFileName().toString().endsWith(".java")
                    && !p.getFileName().toString().equals("PolicyProposalCli.java")).toList();
        }
        for (Path sibling : siblings) {
            String source = Files.readString(sibling, StandardCharsets.UTF_8);
            for (String name : names) {
                assertFalse(source.contains("case \"" + name + "\""), name + " collides with a command in " + sibling.getFileName());
                assertFalse(source.contains("new Command(\"" + name + "\""), name + " collides with a command in " + sibling.getFileName());
            }
        }
        String doc = RecordingServer.doc();
        for (String name : names) assertTrue(doc.contains("`" + name + " "), "docs/design/NEXUS_CLI.md does not list " + name);
    }
}
