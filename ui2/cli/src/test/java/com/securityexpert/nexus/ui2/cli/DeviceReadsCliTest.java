package com.securityexpert.nexus.ui2.cli;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * The device reads and the Generic Devices check: each makes exactly its one request (a GET, or the check's POST) on the screen's route with the id percent-encoded, prints the server's
 * body unchanged (also when it is not JSON), prints a refusal with the server's words and a non-zero exit, and a wrong argument
 * count sends nothing.
 */
class DeviceReadsCliTest {

    private static final String BODY = "{\"device\":\"FW-TANGO-04\",\"address\":\"192.0.2.10\"}";

    private static String[] run(NexusSessionCli cli, int[] exit, String... args) {
        return RecordingServer.capture(() -> exit[0] = cli.run(args));
    }

    @Test
    void eachReadMakesExactlyItsOneRequestAndPrintsTheBodyUnchanged(@TempDir Path home) throws Exception {
        try (RecordingServer server = new RecordingServer(200, BODY)) {
            NexusSessionCli cli = server.cli(home);
            String[][] commands = {{"device-inventory", "dev/FW-TANGO-04 a"}, {"cluster-inventory", "cl/CLS-ROMEO-01 pair"},
                    {"device-configuration", "dev/FW-TANGO-04 a"}, {"targets"}, {"project-plan"}, {"generic-devices"},
                    {"generic-device-check", "dev/SW-TANGO-04 a"}, {"generic-device-read", "dev/SW-TANGO-04 a"},
                    {"generic-device", "dev/SW-TANGO-04 a"},
                    {"generic-device-read", "dev-f5"}, {"generic-device", "dev-f5", "table=read_rows"},
                    {"generic-device", "dev-1", "table=routes", "filter=192.0.2.0/24 a&b", "offset=50", "limit=50"}};
            for (String[] command : commands) {
                int[] exit = new int[1];
                String[] io = run(cli, exit, command);
                assertEquals(0, exit[0], String.join(" ", command));
                assertEquals(BODY + System.lineSeparator(), io[0]);
            }
            assertEquals(List.of("GET /devices/dev%2FFW-TANGO-04%20a/inventory",
                    "GET /clusters/cl%2FCLS-ROMEO-01%20pair/inventory",
                    "GET /devices/dev%2FFW-TANGO-04%20a/configuration",
                    "GET /api/v2/targets/summary",
                    "GET /project-plan",
                    "GET /api/v2/generic-devices",
                    "POST /api/v2/generic-device-checks/dev%2FSW-TANGO-04%20a",
                    "POST /api/v2/generic-device-reads/dev%2FSW-TANGO-04%20a",
                    "GET /api/v2/generic-devices/dev%2FSW-TANGO-04%20a",
                    "POST /api/v2/generic-device-reads/dev-f5",
                    "GET /api/v2/generic-devices/dev-f5",
                    "GET /api/v2/generic-devices/dev-1"),
                    server.lines());
            assertEquals(List.of("table=read_rows", "table=routes&filter=192.0.2.0%2F24%20a%26b&offset=50&limit=50"),
                    server.queries);
            assertTrue(server.seen.stream().noneMatch(s -> s.path().contains("/text")));
        }
    }

    /** A switch's stored configuration: the Configuration tab's routes, and the hand-started read. */
    @Test
    void theConfigurationCommandsCallTheTabsRoutes(@TempDir Path home) throws Exception {
        try (RecordingServer server = new RecordingServer(200, BODY)) {
            NexusSessionCli cli = server.cli(home);
            String[][] commands = {{"generic-device-config", "dev/SW-TANGO-04 a"},
                    {"generic-device-config-text", "dev-1", "section=access_lists", "filter=a&b"},
                    {"generic-device-config-compare", "dev-1", "v 1", "v-2"}, {"generic-device-config-read", "dev-1"}};
            for (String[] command : commands) {
                int[] exit = new int[1];
                run(cli, exit, command);
                assertEquals(0, exit[0], String.join(" ", command));
            }
            assertEquals(List.of("GET /api/v2/generic-devices/dev%2FSW-TANGO-04%20a/configuration",
                    "GET /api/v2/generic-devices/dev-1/configuration/text",
                    "GET /api/v2/generic-devices/dev-1/configuration/compare",
                    "POST /api/v2/generic-device-reads/dev-1/configuration"), server.lines());
            assertEquals(List.of("section=access_lists&filter=a%26b", "from=v%201&to=v-2"), server.queries);
            int[] exit = new int[1];
            for (String[] command : new String[][] {{"generic-device-config"}, {"generic-device-config-text", "a", "raw=1"},
                    {"generic-device-config-compare", "a", "v1"}, {"generic-device-config-read", " "}}) {
                run(cli, exit, command);
                assertEquals(2, exit[0], String.join(" ", command));
            }
            assertEquals(4, server.seen.size());
        }
    }

    /** The router command trial: the typed intent only, on the diagnostics route. */
    @Test
    void theRouterTrialSendsOnlyTheJobTypeAndTheDevice(@TempDir Path home) throws Exception {
        try (RecordingServer server = new RecordingServer(202, "{\"job_id\":\"job-1\"}")) {
            NexusSessionCli cli = server.cli(home);
            int[] exit = new int[1];
            run(cli, exit, "router-command-trial", "dev-1");
            assertEquals(0, exit[0]);
            assertEquals(List.of("POST /api/v2/diagnostics"), server.lines());
            assertEquals("{\"job_type\":\"router_command_trial\",\"device_id\":\"dev-1\"}", server.seen.get(0).body());
            for (String[] command : new String[][] {{"router-command-trial"}, {"router-command-trial", " "},
                    {"router-command-trial", "dev-1", "show version"}}) {
                run(cli, exit, command);
                assertEquals(2, exit[0], String.join(" ", command));
            }
            assertEquals(1, server.seen.size());
        }
    }

    @Test
    void aRefusalIsPrintedWithTheServersWordsAndANonZeroExit(@TempDir Path home) throws Exception {
        for (int[] pair : new int[][] {{404, 1}, {403, 3}}) {
            try (RecordingServer server = new RecordingServer(pair[0], "{\"error\":\"REFUSED_SYNTHETIC\"}")) {
                for (String[] command : new String[][] {{"device-inventory", "d-1"}, {"cluster-inventory", "c-1"},
                        {"device-configuration", "d-1"}, {"targets"}, {"project-plan"}}) {
                    int[] exit = new int[1];
                    String[] io = run(server.cli(home), exit, command);
                    assertEquals(pair[1], exit[0], String.join(" ", command));
                    assertTrue(io[1].contains("REFUSED_SYNTHETIC"));
                    assertEquals("", io[0]);
                }
            }
        }
    }

    @Test
    void aBodyThatIsNotJsonIsPrintedAsReceivedAndTheExitFollowsTheStatus(@TempDir Path home) throws Exception {
        try (RecordingServer ok = new RecordingServer(200, "not json <html>")) {
            int[] exit = new int[1];
            String[] io = run(ok.cli(home), exit, "targets");
            assertEquals(0, exit[0]);
            assertEquals("not json <html>" + System.lineSeparator(), io[0]);
        }
        try (RecordingServer bad = new RecordingServer(500, "not json <html>")) {
            int[] exit = new int[1];
            String[] io = run(bad.cli(home), exit, "project-plan");
            assertEquals(1, exit[0]);
            assertTrue(io[1].contains("not json <html>"));
        }
    }

    @Test
    void aWrongArgumentCountSendsNothingAndExitsTwo(@TempDir Path home) throws Exception {
        try (RecordingServer server = new RecordingServer(200, "{}")) {
            NexusSessionCli cli = server.cli(home);
            String[][] bad = {{"device-inventory"}, {"device-inventory", " "}, {"device-inventory", "a", "b"},
                    {"cluster-inventory"}, {"cluster-inventory", ""}, {"cluster-inventory", "a", "b"},
                    {"device-configuration"}, {"device-configuration", " "}, {"device-configuration", "a", "b"},
                    {"targets", "x"}, {"project-plan", "x"}, {"generic-devices", "x"}, {"generic-device-check"},
                    {"generic-device-check", " "}, {"generic-device-read"}, {"generic-device-read", " "},
                    {"generic-device"}, {"generic-device", " "}, {"generic-device", "a", "b"},
                    {"generic-device", "a", "raw=1"}, {"generic-device", "a", "limit=1", "limit=2"}};
            for (String[] command : bad) {
                int[] exit = new int[1];
                run(cli, exit, command);
                assertEquals(2, exit[0], String.join(" ", command));
            }
            assertTrue(server.seen.isEmpty());
        }
    }

    @Test
    void theUsageAndTheCommandTableNameEveryCommand() throws Exception {
        PrintStream original = System.out;
        ByteArrayOutputStream captured = new ByteArrayOutputStream();
        try {
            System.setOut(new PrintStream(captured, true, StandardCharsets.UTF_8));
            NexusSessionCli.printUsage();
        } finally {
            System.setOut(original);
        }
        String usage = captured.toString(StandardCharsets.UTF_8);
        String doc = Files.readString(Path.of("..", "..", "docs", "design", "NEXUS_CLI.md"), StandardCharsets.UTF_8);
        for (String name : DeviceReadsCli.names()) {
            assertTrue(usage.contains("  " + name), "printUsage lists " + name);
            assertTrue(doc.contains("`" + name), "NEXUS_CLI.md has a row for " + name);
        }
    }
}
