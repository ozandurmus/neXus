package com.securityexpert.nexus.ui2.cli;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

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
 * CLI parity for the cleanup runs (standing directive {@code cli_parity_for_every_ui_action}): every request mapping of
 * {@code PolicyCleanupRunController}, read from its source, has a command that sends that method and route.
 */
class PolicyCleanupRunCliParityTest {

    private static final Path CONTROLLER = Path.of("..", "service", "src", "main", "java", "com", "securityexpert", "nexus", "ui2",
            "service", "policy", "PolicyCleanupRunController.java");
    private static final Pattern MAPPING = Pattern.compile("@(Get|Post|Put|Delete|Patch)Mapping\\(\"("
            + Pattern.quote(PolicyCleanupRunCli.BASE) + "[^\"]*)\"\\)");
    private static final Pattern PATH_VARIABLE = Pattern.compile("\\{[A-Za-z]+}");
    private static final String POLICY = "POL-ALPHA:1";
    private static final String RUN = "aaaaaaaa-2222-4333-8444-555555555555";
    private static final String BODY = "{\"flow\":\"UNUSED\"}";

    private static Map<String, String[]> commands() {
        Map<String, String[]> table = new LinkedHashMap<>();
        table.put("GET /policies/{id}/cleanup-runs", new String[] {"policy-cleanup-runs", POLICY});
        table.put("POST /policies/{id}/cleanup-runs", new String[] {"policy-cleanup-run-start", POLICY, BODY, "--yes"});
        table.put("GET /cleanup-runs/{id}", new String[] {"policy-cleanup-run-get", RUN});
        table.put("POST /cleanup-runs/{id}/approve-stage", new String[] {"policy-cleanup-run-approve-stage", RUN, BODY, "--yes"});
        table.put("POST /cleanup-runs/{id}/reports", new String[] {"policy-cleanup-run-report", RUN, BODY, "--yes"});
        table.put("POST /cleanup-runs/{id}/vendor-script", new String[] {"policy-cleanup-run-vendor-script", RUN, BODY, "--yes"});
        table.put("POST /cleanup-runs/{id}/close", new String[] {"policy-cleanup-run-close", RUN, BODY, "--yes"});
        return table;
    }

    @Test
    @DisplayName("every route of the cleanup run controller has a CLI command that sends that method and route")
    void everyRouteHasACliCommand(@TempDir Path home) throws Exception {
        String source = Files.readString(CONTROLLER, StandardCharsets.UTF_8);
        List<String> routes = new ArrayList<>();
        Matcher mapping = MAPPING.matcher(source);
        while (mapping.find()) {
            routes.add(mapping.group(1).toUpperCase() + " "
                    + PATH_VARIABLE.matcher(mapping.group(2).substring(PolicyCleanupRunCli.BASE.length())).replaceAll("{id}"));
        }
        Map<String, String[]> table = commands();
        assertEquals(new TreeSet<>(table.keySet()), new TreeSet<>(routes));
        assertEquals(routes.size(), PolicyCleanupRunCli.names().size(), "one command per route");
        try (RecordingServer server = new RecordingServer(200, "{\"ok\":true}")) {
            NexusSessionCli cli = server.cli(home);
            for (Map.Entry<String, String[]> row : table.entrySet()) {
                server.seen.clear();
                assertEquals(0, cli.run(row.getValue()), String.join(" ", row.getValue()));
                assertEquals(1, server.seen.size(), row.getKey());
                String id = row.getValue()[1];
                assertEquals(row.getKey().replace(" /", " " + PolicyCleanupRunCli.BASE + "/").replace("{id}", id),
                        server.seen.get(0).line());
            }
        }
    }

    @Test
    @DisplayName("a write without --yes or an unsafe id is usage and nothing is sent; the usage text lists every command")
    void refusedBeforeAnyCall(@TempDir Path home) throws Exception {
        try (RecordingServer server = new RecordingServer(200, "{}")) {
            NexusSessionCli cli = server.cli(home);
            assertEquals(2, cli.run(new String[] {"policy-cleanup-run-start", POLICY, BODY}));
            assertEquals(2, cli.run(new String[] {"policy-cleanup-run-close", RUN, BODY}));
            assertEquals(2, cli.run(new String[] {"policy-cleanup-run-get", "../x"}));
            assertEquals(2, cli.run(new String[] {"policy-cleanup-runs", "a/b"}));
            assertTrue(server.seen.isEmpty());
        }
        String usage = RecordingServer.usageText();
        String doc = RecordingServer.doc();
        for (String name : PolicyCleanupRunCli.names()) {
            assertTrue(usage.contains("  " + name + " "), "the usage text does not list " + name);
            assertTrue(doc.contains("`" + name + " "), "docs/design/NEXUS_CLI.md does not list " + name);
        }
    }
}
