package com.securityexpert.nexus.ui2.cli;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * {@code rule-usage-ledger-upload} (CLI parity for the Daily uploads screen): several files of one day, one request each, strictly in the
 * order given and never at the same time. Synthetic data only. The server here answers from a fixed list of statuses, so no clock and no
 * network beyond the loopback is involved.
 */
class RuleUsageLedgerCliTest {

    private static final String POLICY = "11111111-2222-4333-8444-555555555555";
    private static final String MAPPING_JSON = "{\"rule\":\"rule_uid\",\"device\":\"origin\",\"time\":\"first_time\"}";
    private static final Path CONTROLLER = Path.of("..", "service", "src", "main", "java", "com", "securityexpert", "nexus", "ui2", "service", "policy",
            "RuleUsageLedgerController.java");
    private static final Pattern FILENAME = Pattern.compile("filename=\"([^\"]+)\"");

    private record Seen(String route, String filename, String body, String csrf, String contentType) {}

    private interface Body {
        void run(NexusSessionCli cli, List<Seen> seen) throws Exception;
    }

    /** Answers request n with {@code statuses[n]}; {@code overlap} counts requests being handled at the same moment (it must stay at one). */
    private static void withServer(Path home, int[] statuses, Body body) throws Exception {
        withServer(home, statuses, null, body);
    }

    /** As above; a non-null {@code answer} is the JSON every response carries instead of the numbered outcome word. */
    private static void withServer(Path home, int[] statuses, String answer, Body body) throws Exception {
        List<Seen> seen = new ArrayList<>();
        AtomicInteger active = new AtomicInteger(), overlap = new AtomicInteger();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.setExecutor(java.util.concurrent.Executors.newFixedThreadPool(4));
        server.createContext("/", exchange -> {
            if (active.incrementAndGet() > 1) overlap.incrementAndGet();
            String sent = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            Matcher name = FILENAME.matcher(sent);
            int at;
            synchronized (seen) {
                at = seen.size();
                seen.add(new Seen(exchange.getRequestMethod() + " " + exchange.getRequestURI(), name.find() ? name.group(1) : "", sent,
                        exchange.getRequestHeaders().getFirst("X-CSRF-Token"), exchange.getRequestHeaders().getFirst("Content-Type")));
            }
            byte[] out = (answer != null ? answer : "{\"outcome\":\"WORD-" + at + "\"}").getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(statuses[Math.min(at, statuses.length - 1)], out.length);
            exchange.getResponseBody().write(out);
            active.decrementAndGet();
            exchange.close();
        });
        server.start();
        try {
            new NexusSessionCli(home).saveSession(new NexusSessionCli.Session("http://127.0.0.1:" + server.getAddress().getPort(), "opaque-cookie", "csrf-9"));
            body.run(new NexusSessionCli(home), seen);
            assertEquals(0, overlap.get(), "the files must never be in flight at the same time");
        } finally {
            server.stop(0);
        }
    }

    private static Path file(Path dir, String name) throws Exception {
        Path path = dir.resolve(name);
        Files.writeString(path, "origin,rule_uid,first_time\nFW-TANGO-04,uid-synth-1,2026-11-20T01:00:00Z\n", StandardCharsets.UTF_8);
        return path;
    }

    private static int run(NexusSessionCli cli, ByteArrayOutputStream stdout, ByteArrayOutputStream stderr, String... args) {
        PrintStream out = System.out, err = System.err;
        try {
            System.setOut(new PrintStream(stdout, true, StandardCharsets.UTF_8));
            System.setErr(new PrintStream(stderr, true, StandardCharsets.UTF_8));
            return cli.run(args);
        } finally {
            System.setOut(out);
            System.setErr(err);
        }
    }

    @Test
    @DisplayName("the command sends the route of RuleUsageLedgerController once per file, in the order given, with the mapping and the CSRF header")
    void sendsEveryFileInOrder(@TempDir Path home) throws Exception {
        String source = Files.readString(CONTROLLER, StandardCharsets.UTF_8);
        assertTrue(source.contains("BASE = \"/api/v2/policy/policies/{id}/rule-usage-ledger\""), "the controller base moved; extend RuleUsageLedgerCli");
        assertTrue(source.contains("@PostMapping(path = BASE + \"/uploads\""), "the controller upload route moved; extend RuleUsageLedgerCli");
        Path a = file(home, "part-tango.csv"), b = file(home, "part-bravo.csv.gz"), c = file(home, "part-romeo.csv");
        withServer(home, new int[] {201}, (cli, seen) -> {
            ByteArrayOutputStream stdout = new ByteArrayOutputStream(), stderr = new ByteArrayOutputStream();
            assertEquals(0, run(cli, stdout, stderr, "rule-usage-ledger-upload", POLICY, MAPPING_JSON, a.toString(), b.toString(), c.toString()));
            assertEquals(List.of("part-tango.csv", "part-bravo.csv.gz", "part-romeo.csv"), seen.stream().map(Seen::filename).toList());
            for (Seen request : seen) {
                assertEquals("POST /api/v2/policy/policies/" + POLICY + "/rule-usage-ledger/uploads", request.route());
                assertEquals("csrf-9", request.csrf());
                assertTrue(request.contentType().startsWith("multipart/form-data; boundary="));
                assertTrue(request.body().contains("name=\"mapping\"\r\n\r\n" + MAPPING_JSON));
            }
            // One answer per file, in the same order, as the server gave them; nothing of the files' content.
            String printed = stdout.toString(StandardCharsets.UTF_8);
            assertTrue(printed.indexOf("WORD-0") < printed.indexOf("WORD-1") && printed.indexOf("WORD-1") < printed.indexOf("WORD-2"), printed);
            assertFalse((printed + stderr).contains("uid-synth-1"));
            assertTrue(stderr.toString(StandardCharsets.UTF_8).contains("file 3 of 3 (part-romeo.csv)"));
        });
    }

    @Test
    @DisplayName("a refusal that carries an outcome word (413) does not stop the queue; the exit code says a file was not recorded")
    void aRefusedFileDoesNotStopTheOthers(@TempDir Path home) throws Exception {
        Path a = file(home, "part-1.csv"), b = file(home, "part-2.csv"), c = file(home, "part-3.csv");
        withServer(home, new int[] {201, 413, 201}, (cli, seen) -> {
            ByteArrayOutputStream stdout = new ByteArrayOutputStream(), stderr = new ByteArrayOutputStream();
            assertEquals(1, run(cli, stdout, stderr, "rule-usage-ledger-upload", POLICY, MAPPING_JSON, a.toString(), b.toString(), c.toString()));
            assertEquals(List.of("part-1.csv", "part-2.csv", "part-3.csv"), seen.stream().map(Seen::filename).toList());
            assertTrue(stderr.toString(StandardCharsets.UTF_8).contains("HTTP 413"));
        });
    }

    @Test
    @DisplayName("a LIMIT_EXCEEDED refusal that names its limit prints the limit word, its value and what to do next, next to the server's answer")
    void aLimitRefusalPrintsTheLimitWordAndValue(@TempDir Path home) throws Exception {
        Path a = file(home, "part-1.csv");
        for (String[] limit : new String[][] {{"ROWS", "2000000", "split the day by gateway"}, {"BYTES", "50000000", "split the day by gateway"},
                {"AGGREGATES", "500000", "fixed per file"}, {"GATEWAY_VALUES", "1000", "check the export filter"}}) {
            String answer = "{\"outcome\":\"LIMIT_EXCEEDED\",\"limit\":\"" + limit[0] + "\",\"limitValue\":" + limit[1] + ",\"error\":\"LIMIT_EXCEEDED: " + limit[0] + ": x\"}";
            for (String verb : new String[] {"rule-usage-ledger-upload", "rou-ledger-upload"}) {
                withServer(home, new int[] {413}, answer, (cli, seen) -> {
                    ByteArrayOutputStream stdout = new ByteArrayOutputStream(), stderr = new ByteArrayOutputStream();
                    String[] args = verb.equals("rou-ledger-upload") ? new String[] {verb, POLICY, a.toString(), "rule=rule_uid", "device=origin", "time=first_time"}
                        : new String[] {verb, POLICY, MAPPING_JSON, a.toString()};
                    assertEquals(1, run(cli, stdout, stderr, args));
                    String err = stderr.toString(StandardCharsets.UTF_8);
                    assertTrue(err.contains("HTTP 413"), err);
                    assertTrue(err.contains("LIMIT_EXCEEDED: limit " + limit[0] + " " + limit[1] + " - "), err);
                    assertTrue(err.contains(limit[2]), err);
                });
            }
        }
    }

    @Test
    @DisplayName("a 413 without a limit word prints the server's answer only; an unknown limit word keeps the generic advice")
    void aRefusalWithoutAKnownLimitKeepsTheGenericAdvice(@TempDir Path home) throws Exception {
        Path a = file(home, "part-1.csv");
        withServer(home, new int[] {413}, "{\"outcome\":\"LIMIT_EXCEEDED\",\"error\":\"LIMIT_EXCEEDED: compressed size\"}", (cli, seen) -> {
            ByteArrayOutputStream stdout = new ByteArrayOutputStream(), stderr = new ByteArrayOutputStream();
            assertEquals(1, run(cli, stdout, stderr, "rule-usage-ledger-upload", POLICY, MAPPING_JSON, a.toString()));
            assertFalse(stderr.toString(StandardCharsets.UTF_8).contains("limit "));
        });
        assertTrue(RuleUsageLedgerCli.limitLine("SOMETHING_NEW", "7").contains("split this day's export by gateway (origin)"));
    }

    @Test
    @DisplayName("rou-ledger-settings prints the server's answer with the two fixed caps; a set that names a fixed cap exits 2 and sends nothing")
    void settingsListTheFixedCapsAndRefuseToSetThem(@TempDir Path home) throws Exception {
        String answer = "{\"max_rows\":10000000,\"max_bytes\":1000000000,\"max_aggregates\":500000,\"max_gateway_values\":1000,"
            + "\"fixed\":{\"max_aggregates\":true,\"max_gateway_values\":true}}";
        withServer(home, new int[] {200}, answer, (cli, seen) -> {
            ByteArrayOutputStream stdout = new ByteArrayOutputStream(), stderr = new ByteArrayOutputStream();
            assertEquals(0, run(cli, stdout, stderr, "rou-ledger-settings"));
            String printed = stdout.toString(StandardCharsets.UTF_8);
            for (String word : List.of("\"max_rows\":10000000", "\"max_bytes\":1000000000", "\"max_aggregates\":500000", "\"max_gateway_values\":1000", "\"fixed\"")) assertTrue(printed.contains(word), word);
            assertEquals(1, seen.size());
            assertEquals(2, run(cli, new ByteArrayOutputStream(), stderr, "rou-ledger-settings-set", "max_aggregates=600000"));
            assertEquals(1, seen.size(), "a fixed cap is never sent");
        });
    }

    @Test
    @DisplayName("a refusal without an outcome word (403) stops the queue: the files after it are reported as not sent and never reach the server")
    void aForbiddenAnswerStopsTheQueue(@TempDir Path home) throws Exception {
        Path a = file(home, "part-1.csv"), b = file(home, "part-2.csv"), c = file(home, "part-3.csv");
        withServer(home, new int[] {201, 403}, (cli, seen) -> {
            ByteArrayOutputStream stdout = new ByteArrayOutputStream(), stderr = new ByteArrayOutputStream();
            assertEquals(3, run(cli, stdout, stderr, "rule-usage-ledger-upload", POLICY, MAPPING_JSON, a.toString(), b.toString(), c.toString()));
            assertEquals(List.of("part-1.csv", "part-2.csv"), seen.stream().map(Seen::filename).toList());
            assertTrue(stderr.toString(StandardCharsets.UTF_8).contains("file 3 of 3 (part-3.csv): NOT SENT"));
        });
    }

    @Test
    @DisplayName("usage errors exit 2 and send nothing, including a missing file among several (no half a day is uploaded)")
    void usageErrorsSendNothing(@TempDir Path home) throws Exception {
        Path a = file(home, "part-1.csv"), missing = home.resolve("missing.csv");
        withServer(home, new int[] {201}, (cli, seen) -> {
            for (String[] args : List.of(
                    new String[] {"rule-usage-ledger-upload"},
                    new String[] {"rule-usage-ledger-upload", POLICY, MAPPING_JSON},
                    new String[] {"rule-usage-ledger-upload", "bad/id", MAPPING_JSON, a.toString()},
                    new String[] {"rule-usage-ledger-upload", POLICY, "@" + missing, a.toString()},
                    new String[] {"rule-usage-ledger-upload", POLICY, MAPPING_JSON, a.toString(), missing.toString()})) {
                ByteArrayOutputStream stdout = new ByteArrayOutputStream(), stderr = new ByteArrayOutputStream();
                assertEquals(2, run(cli, stdout, stderr, args), String.join(" ", args));
                assertTrue(stderr.toString(StandardCharsets.UTF_8).startsWith("usage: "));
            }
            assertEquals(List.of(), seen);
        });
    }

    @Test
    @DisplayName("the usage text lists the command and no other command carries its name")
    void usageListsTheCommand(@TempDir Path home) throws Exception {
        PrintStream out = System.out;
        ByteArrayOutputStream stdout = new ByteArrayOutputStream();
        try {
            System.setOut(new PrintStream(stdout, true, StandardCharsets.UTF_8));
            NexusSessionCli.printUsage();
        } finally {
            System.setOut(out);
        }
        assertTrue(stdout.toString(StandardCharsets.UTF_8).contains("  rule-usage-ledger-upload <policyId> <mappingJson|@file> <file.csv|file.csv.gz>..."));
        Path sources = Path.of("src", "main", "java", "com", "securityexpert", "nexus", "ui2", "cli");
        for (String other : List.of("NexusSessionCli", "PolicyCli", "PathTopologyCli", "PolicyOpsCli", "ReportsCli", "ScriptCli")) {
            String source = Files.readString(sources.resolve(other + ".java"), StandardCharsets.UTF_8);
            assertFalse(source.contains("case \"rule-usage-ledger-upload\""), other);
            assertFalse(source.contains("new Command(\"rule-usage-ledger-upload\""), other);
        }
    }
}
