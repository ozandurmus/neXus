package com.securityexpert.nexus.ui2.cli;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.sun.net.httpserver.HttpServer;

/**
 * CLI parity tests for Script Execution slice 1 ({@code SCRIPT_EXECUTION_CONTRACT.md} section 3.6 and
 * Amendment 2026-11-18): {@code script-list}, {@code script-add}, {@code script-version-add}, {@code script-set},
 * {@code script-enable} and {@code script-disable}.
 */
class ScriptCliTest {

    private static final String SCRIPT_ID = "11111111-2222-4333-8444-555555555555";

    record Seen(String method, String path, String csrf, String origin, String body) {
    }

    private static HttpServer serve(List<Seen> seen, int status, byte[] responseBody) throws Exception {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            seen.add(new Seen(
                    exchange.getRequestMethod(),
                    exchange.getRequestURI().toString(),
                    exchange.getRequestHeaders().getFirst("X-CSRF-Token"),
                    exchange.getRequestHeaders().getFirst("Origin"),
                    new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8)));
            exchange.sendResponseHeaders(status, responseBody.length);
            exchange.getResponseBody().write(responseBody);
            exchange.close();
        });
        server.start();
        return server;
    }

    @Test
    void everyScriptCommandCallsTheExpectedRouteWithExpectedPayload(@TempDir Path home) throws Exception {
        List<Seen> seen = new ArrayList<>();
        HttpServer server = serve(seen, 200, "{\"ok\":true}".getBytes(StandardCharsets.UTF_8));
        try {
            NexusSessionCli cli = new NexusSessionCli(home);
            cli.saveSession(new NexusSessionCli.Session(
                    "http://127.0.0.1:" + server.getAddress().getPort(), "opaque-cookie", "csrf-token-1"));

            Path pyFile = home.resolve("nightly_check.py");
            String content = "print('hello')\n";
            Files.writeString(pyFile, content);
            String expectedBase64 = Base64.getEncoder().encodeToString(content.getBytes(StandardCharsets.UTF_8));

            assertEquals(0, cli.run(new String[] {"script-list"}));
            assertEquals(0, cli.run(new String[] {"script-list", SCRIPT_ID}));
            assertEquals(0, cli.run(new String[] {"script-add", pyFile.toString(),
                    "--name", "nightly-check",
                    "--schedule", "0 2 * * *",
                    "--enabled", "true",
                    "--timeout", "600",
                    "--egress", "192.0.2.10:443,198.51.100.20:8443",
                    "--credential-refs", "cred-ref-1,cred-ref-2",
                    "--notify", "both",
                    "--run-as", "role:operator"}));
            assertEquals(0, cli.run(new String[] {"script-version-add", SCRIPT_ID, pyFile.toString(),
                    "--credential-refs", "cred-ref-1"}));
            assertEquals(0, cli.run(new String[] {"script-set", SCRIPT_ID,
                    "--schedule", "30 3 * * *",
                    "--enabled", "false",
                    "--timeout", "900",
                    "--egress", "192.0.2.10:443",
                    "--credential-refs", "cred-ref-2",
                    "--notify", "syslog",
                    "--run-as", "role:operator"}));
            assertEquals(0, cli.run(new String[] {"script-enable", SCRIPT_ID}));
            assertEquals(0, cli.run(new String[] {"script-disable", SCRIPT_ID}));
            assertEquals(0, cli.run(new String[] {"script-run", SCRIPT_ID}));
            assertEquals(0, cli.run(new String[] {"script-runs", SCRIPT_ID}));
            assertEquals(0, cli.run(new String[] {"script-output", "run-123"}));

            String expectedOrigin = "http://127.0.0.1:" + server.getAddress().getPort();
            assertEquals(List.of(
                    "GET /api/v2/scripts",
                    "GET /api/v2/scripts/" + SCRIPT_ID,
                    "POST /api/v2/scripts",
                    "POST /api/v2/scripts/" + SCRIPT_ID + "/versions",
                    "PATCH /api/v2/scripts/" + SCRIPT_ID,
                    "POST /api/v2/scripts/" + SCRIPT_ID + "/enable",
                    "POST /api/v2/scripts/" + SCRIPT_ID + "/disable",
                    "POST /api/v2/scripts/" + SCRIPT_ID + "/run",
                    "GET /api/v2/scripts/" + SCRIPT_ID + "/runs",
                    "GET /api/v2/scripts/runs/run-123/output"),
                    seen.stream().map(s -> s.method() + " " + s.path()).toList());

            for (Seen call : seen) {
                if (!"GET".equals(call.method())) {
                    assertEquals("csrf-token-1", call.csrf(), "CSRF header required on " + call.method() + " " + call.path());
                    assertEquals(expectedOrigin, call.origin(), "Origin header required on " + call.method() + " " + call.path());
                }
            }

            assertTrue(seen.get(2).body().contains("\"file_name\":\"nightly_check.py\""));
            assertTrue(seen.get(2).body().contains("\"content_base64\":\"" + expectedBase64 + "\""));
            assertTrue(seen.get(2).body().contains("\"credential_refs\":[\"cred-ref-1\",\"cred-ref-2\"]"));
            assertTrue(seen.get(2).body().contains("\"egress\":[\"192.0.2.10:443\",\"198.51.100.20:8443\"]"));
            assertEquals("csrf-token-1", seen.get(2).csrf());

            assertEquals("{\"schedule\":\"30 3 * * *\",\"enabled\":false,\"timeout_s\":900,"
                    + "\"egress\":[\"192.0.2.10:443\"],\"credential_refs\":[\"cred-ref-2\"],"
                    + "\"notify\":\"syslog\",\"run_as\":\"role:operator\"}", seen.get(4).body());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void usageErrorsExitTwoWithoutSendingRequests(@TempDir Path home) throws Exception {
        List<Seen> seen = new ArrayList<>();
        HttpServer server = serve(seen, 200, "{}".getBytes(StandardCharsets.UTF_8));
        try {
            NexusSessionCli cli = new NexusSessionCli(home);
            cli.saveSession(new NexusSessionCli.Session("http://127.0.0.1:" + server.getAddress().getPort(), "c", "t"));

            assertEquals(2, cli.run(new String[] {"script-add", home.resolve("missing.sh").toString()}));
            assertEquals(2, cli.run(new String[] {"script-set", SCRIPT_ID}));
            assertEquals(2, cli.run(new String[] {"script-set", SCRIPT_ID, "--unknown", "1"}));
            assertEquals(2, cli.run(new String[] {"script-set", SCRIPT_ID, "--timeout", "not-a-number"}));
            assertEquals(2, cli.run(new String[] {"script-list", "bad/id"}));
            assertTrue(seen.isEmpty());
        } finally {
            server.stop(0);
        }
    }

    /** {@code script-runs <id> limit=N} sends {@code ?limit=N} and prints the answer as it comes (truncated included). */
    @Test
    void scriptRunsSendsTheLimitAndPrintsTheAnswerAsItComes(@TempDir Path home) throws Exception {
        List<Seen> seen = new ArrayList<>();
        String answer = "{\"script_id\":\"" + SCRIPT_ID + "\",\"runs\":[],\"limit\":5,\"truncated\":true}";
        HttpServer server = serve(seen, 200, answer.getBytes(StandardCharsets.UTF_8));
        PrintStream out = System.out;
        try {
            NexusSessionCli cli = new NexusSessionCli(home);
            cli.saveSession(new NexusSessionCli.Session("http://127.0.0.1:" + server.getAddress().getPort(), "c", "t"));
            ByteArrayOutputStream stdout = new ByteArrayOutputStream();
            System.setOut(new PrintStream(stdout, true, StandardCharsets.UTF_8));
            int code = cli.run(new String[] {"script-runs", SCRIPT_ID, "limit=5"});
            System.setOut(out);
            assertEquals(0, code);
            assertEquals(List.of("GET /api/v2/scripts/" + SCRIPT_ID + "/runs?limit=5"),
                    seen.stream().map(s -> s.method() + " " + s.path()).toList());
            assertTrue(stdout.toString(StandardCharsets.UTF_8).contains("\"truncated\":true"));

            assertEquals(0, cli.run(new String[] {"script-runs", SCRIPT_ID, "limit=499"}));
            assertEquals("/api/v2/scripts/" + SCRIPT_ID + "/runs?limit=499", seen.get(1).path());
        } finally {
            System.setOut(out);
            server.stop(0);
        }
    }

    @Test
    void scriptRunsRefusesABadLimitAsAUsageErrorWithoutSendingARequest(@TempDir Path home) throws Exception {
        List<Seen> seen = new ArrayList<>();
        HttpServer server = serve(seen, 200, "{}".getBytes(StandardCharsets.UTF_8));
        PrintStream err = System.err;
        try {
            NexusSessionCli cli = new NexusSessionCli(home);
            cli.saveSession(new NexusSessionCli.Session("http://127.0.0.1:" + server.getAddress().getPort(), "c", "t"));
            ByteArrayOutputStream stderr = new ByteArrayOutputStream();
            System.setErr(new PrintStream(stderr, true, StandardCharsets.UTF_8));
            for (String bad : List.of("limit=0", "limit=500", "limit=abc", "limit=", "limit=-1", "5", "count=5")) {
                assertEquals(2, cli.run(new String[] {"script-runs", SCRIPT_ID, bad}), bad);
            }
            assertEquals(2, cli.run(new String[] {"script-runs", SCRIPT_ID, "limit=5", "limit=6"}));
            System.setErr(err);
            assertTrue(seen.isEmpty());
            assertTrue(stderr.toString(StandardCharsets.UTF_8).contains("limit must be a whole number from 1 to 499"));
        } finally {
            System.setErr(err);
            server.stop(0);
        }
    }

    /** An unknown extension (run.v2, v2.txt) is sent as it is with the operator's kind; the CLI checks no extension itself. */
    @Test
    void unknownExtensionIsSentWithTheExplicitKindAndTheServerAnswerIsPrintedWithoutIt(@TempDir Path home) throws Exception {
        List<Seen> seen = new ArrayList<>();
        HttpServer server = serve(seen, 200, "{\"ok\":true}".getBytes(StandardCharsets.UTF_8));
        try {
            NexusSessionCli cli = new NexusSessionCli(home);
            cli.saveSession(new NexusSessionCli.Session("http://127.0.0.1:" + server.getAddress().getPort(), "c", "t"));
            Path v2 = home.resolve("run.v2");
            Files.writeString(v2, "echo ok\n");
            Path txt = home.resolve("v2.txt");
            Files.writeString(txt, "echo two\n");

            assertEquals(0, cli.run(new String[] {"script-add", v2.toString(), "--kind", "sh"}));
            assertEquals(0, cli.run(new String[] {"script-version-add", SCRIPT_ID, txt.toString()}));
            assertEquals(2, seen.size());
            assertEquals("POST /api/v2/scripts", seen.get(0).method() + " " + seen.get(0).path());
            assertTrue(seen.get(0).body().contains("\"file_name\":\"run.v2\""), seen.get(0).body());
            assertTrue(seen.get(0).body().contains("\"kind\":\"sh\""), seen.get(0).body());
            assertEquals("POST /api/v2/scripts/" + SCRIPT_ID + "/versions", seen.get(1).method() + " " + seen.get(1).path());
            assertTrue(seen.get(1).body().contains("\"file_name\":\"v2.txt\""), seen.get(1).body());
            assertTrue(!seen.get(1).body().contains("\"kind\""), seen.get(1).body());
        } finally {
            server.stop(0);
        }

        List<Seen> refusedSeen = new ArrayList<>();
        String message = "{\"code\":\"UNSUPPORTED_SCRIPT_KIND\",\"message\":\"Unknown file extension '.v2'; choose a script kind\"}";
        HttpServer refusing = serve(refusedSeen, 400, message.getBytes(StandardCharsets.UTF_8));
        java.io.PrintStream err = System.err;
        try {
            NexusSessionCli cli = new NexusSessionCli(home);
            cli.saveSession(new NexusSessionCli.Session("http://127.0.0.1:" + refusing.getAddress().getPort(), "c", "t"));
            ByteArrayOutputStream stderr = new ByteArrayOutputStream();
            System.setErr(new PrintStream(stderr, true, StandardCharsets.UTF_8));
            int code = cli.run(new String[] {"script-add", home.resolve("run.v2").toString()});
            System.setErr(err);
            assertEquals(1, code);
            assertEquals(1, refusedSeen.size());
            assertTrue(!refusedSeen.get(0).body().contains("\"kind\""), refusedSeen.get(0).body());
            assertTrue(stderr.toString(StandardCharsets.UTF_8).contains("Unknown file extension '.v2'; choose a script kind"));
        } finally {
            System.setErr(err);
            refusing.stop(0);
        }
    }

    private static final String RUN_ID = "66666666-7777-4888-9999-000000000000";

    /** Runs {@code script-run-show} against a server answering {@code answer}; returns what the command printed. */
    private static String showRun(Path home, String answer) throws Exception {
        List<Seen> seen = new ArrayList<>();
        HttpServer server = serve(seen, 200, answer.getBytes(StandardCharsets.UTF_8));
        PrintStream out = System.out;
        try {
            NexusSessionCli cli = new NexusSessionCli(home);
            cli.saveSession(new NexusSessionCli.Session("http://127.0.0.1:" + server.getAddress().getPort(), "c", "t"));
            ByteArrayOutputStream stdout = new ByteArrayOutputStream();
            System.setOut(new PrintStream(stdout, true, StandardCharsets.UTF_8));
            int code = cli.run(new String[] {"script-run-show", RUN_ID});
            System.setOut(out);
            assertEquals(0, code);
            assertEquals("/api/v2/scripts/runs/" + RUN_ID, seen.get(0).path());
            return stdout.toString(StandardCharsets.UTF_8);
        } finally {
            System.setOut(out);
            server.stop(0);
        }
    }

    @Test
    void scriptRunShowPrintsTheOutputAuditReadCount(@TempDir Path home) throws Exception {
        String body = "{\"run_id\":\"" + RUN_ID + "\",\"output_audit_reads\":{\"count\":3,"
                + "\"last_at\":\"2026-11-30T09:15:00Z\"}}";
        String printed = showRun(home, body);
        assertEquals(body + "\noutput audit reads before this one: 3 (last 2026-11-30T09:15:00Z)\n", printed);

        String none = "{\"run_id\":\"" + RUN_ID + "\",\"output_audit_reads\":{\"count\":0,\"last_at\":null}}";
        assertTrue(showRun(home, none).endsWith("output audit reads before this one: 0 (last none)\n"));
    }

    @Test
    void scriptRunShowPrintsUnknownWhenTheCountCouldNotBeRead(@TempDir Path home) throws Exception {
        String body = "{\"run_id\":\"" + RUN_ID + "\",\"output_audit_reads\":null}";
        assertEquals(body + "\noutput audit reads before this one: UNKNOWN\n", showRun(home, body));
    }

    @Test
    void scriptRunShowPrintsNoCountLineWhenTheAnswerCarriesNoKey(@TempDir Path home) throws Exception {
        String body = "{\"run_id\":\"" + RUN_ID + "\",\"output_tail\":null}";
        assertEquals(body + "\n", showRun(home, body));
        // A script that prints the words itself is escaped inside the output tail and is not read as the key.
        String echoed = "{\"run_id\":\"" + RUN_ID + "\",\"output_tail\":\"{\\\"output_audit_reads\\\":{\\\"count\\\":9}}\"}";
        assertEquals(echoed + "\n", showRun(home, echoed));
    }

    @Test
    void scriptListPrintsDisabledLabelForDisabledScriptsAndStaysQuietForEnabledOnes(@TempDir Path home) throws Exception {
        String listWithDisabled = "{\"scripts\":[{\"script_id\":\"" + SCRIPT_ID
                + "\",\"name\":\"paused-check\",\"enabled\":false,\"next_five_fires\":[\"2026-12-10T02:00:00Z\"]},"
                + "{\"script_id\":\"22222222-3333-4444-8555-666666666666\",\"name\":\"active-check\",\"enabled\":true}]}";
        String listAllEnabled = "{\"scripts\":[{\"script_id\":\"" + SCRIPT_ID
                + "\",\"name\":\"active-check\",\"enabled\":true,"
                + "\"warnings\":[\"echoed \\\"enabled\\\":false inside warning\"]}]}";
        String singleDisabled = "{\"script_id\":\"" + SCRIPT_ID + "\",\"name\":\"paused-check\",\"enabled\":false}";

        assertEquals(listWithDisabled + "\ndisabled: 1 script has its schedule off (next_five_fires preview does not fire)\n",
                runCapturingStdout(home, 200, listWithDisabled, "script-list"));
        assertEquals(singleDisabled + "\ndisabled: 1 script has its schedule off (next_five_fires preview does not fire)\n",
                runCapturingStdout(home, 200, singleDisabled, "script-list", SCRIPT_ID));
        assertEquals(listAllEnabled + "\n",
                runCapturingStdout(home, 200, listAllEnabled, "script-list"));
    }

    @Test
    void scriptRunOnDisabledScriptPrintsDisabledRefusalAndExitsOne(@TempDir Path home) throws Exception {
        String refused = "{\"error\":\"SCRIPT_DISABLED\",\"code\":\"SCRIPT_DISABLED\","
                + "\"reason\":\"Script '" + SCRIPT_ID + "' is disabled: enable it in its settings before starting a manual run\","
                + "\"message\":\"Script '" + SCRIPT_ID + "' is disabled: enable it in its settings before starting a manual run\"}";
        List<Seen> seen = new ArrayList<>();
        HttpServer server = serve(seen, 409, refused.getBytes(StandardCharsets.UTF_8));
        PrintStream err = System.err;
        try {
            NexusSessionCli cli = new NexusSessionCli(home);
            cli.saveSession(new NexusSessionCli.Session("http://127.0.0.1:" + server.getAddress().getPort(), "c", "t"));
            ByteArrayOutputStream stderr = new ByteArrayOutputStream();
            System.setErr(new PrintStream(stderr, true, StandardCharsets.UTF_8));
            int code = cli.run(new String[] {"script-run", SCRIPT_ID});
            System.setErr(err);
            assertEquals(1, code);
            assertTrue(stderr.toString(StandardCharsets.UTF_8).contains("disabled"), stderr.toString(StandardCharsets.UTF_8));
        } finally {
            System.setErr(err);
            server.stop(0);
        }
    }

    private static String runCapturingStdout(Path home, int status, String answer, String... args) throws Exception {
        List<Seen> seen = new ArrayList<>();
        HttpServer server = serve(seen, status, answer.getBytes(StandardCharsets.UTF_8));
        PrintStream out = System.out;
        try {
            NexusSessionCli cli = new NexusSessionCli(home);
            cli.saveSession(new NexusSessionCli.Session("http://127.0.0.1:" + server.getAddress().getPort(), "c", "t"));
            ByteArrayOutputStream stdout = new ByteArrayOutputStream();
            System.setOut(new PrintStream(stdout, true, StandardCharsets.UTF_8));
            int code = cli.run(args);
            System.setOut(out);
            assertEquals(0, code);
            return stdout.toString(StandardCharsets.UTF_8);
        } finally {
            System.setOut(out);
            server.stop(0);
        }
    }
}
