package com.securityexpert.nexus.ui2.cli;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.sun.net.httpserver.HttpServer;

/** {@code job-cancel}: the Cancel button as a command on the same route; the write needs {@code --yes}. */
class JobCancelCliTest {

    private HttpServer serve(List<String> seen, int status, String answer) throws Exception {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            seen.add(exchange.getRequestMethod() + " " + exchange.getRequestURI().getRawPath());
            exchange.getRequestBody().readAllBytes();
            byte[] bytes = answer.getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(status, bytes.length);
            exchange.getResponseBody().write(bytes);
            exchange.close();
        });
        server.start();
        return server;
    }

    private NexusSessionCli login(HttpServer server, Path home) throws Exception {
        NexusSessionCli cli = new NexusSessionCli(home);
        cli.saveSession(new NexusSessionCli.Session("http://127.0.0.1:" + server.getAddress().getPort(), "c", "t"));
        return cli;
    }

    @Test
    void withoutYesNothingIsSentAndWithYesOnePostGoes(@TempDir Path home) throws Exception {
        List<String> seen = new ArrayList<>();
        HttpServer server = serve(seen, 202, "{\"jobId\":\"j 1/x\",\"state\":\"RUNNING\",\"cancelRequested\":true}");
        try {
            NexusSessionCli cli = login(server, home);
            assertEquals(2, cli.run(new String[] {"job-cancel", "j 1/x"}));
            assertEquals(2, cli.run(new String[] {"job-cancel", "--yes"}));
            assertEquals(2, cli.run(new String[] {"job-cancel", "a", "b", "--yes"}));
            assertTrue(seen.isEmpty());
            assertEquals(0, cli.run(new String[] {"job-cancel", "j 1/x", "--yes"}));
            assertEquals(List.of("POST /api/v2/jobs/j%201%2Fx/cancel"), seen);
        } finally {
            server.stop(0);
        }
    }

    @Test
    void aJobThatCannotBeCancelledIsPrintedWithExitOne(@TempDir Path home) throws Exception {
        List<String> seen = new ArrayList<>();
        HttpServer server = serve(seen, 409, "{\"error\":\"JOB_NOT_CANCELLABLE\"}");
        PrintStream original = System.err;
        ByteArrayOutputStream captured = new ByteArrayOutputStream();
        try {
            System.setErr(new PrintStream(captured, true, StandardCharsets.UTF_8));
            assertEquals(1, login(server, home).run(new String[] {"job-cancel", "j1", "--yes"}));
        } finally {
            System.setErr(original);
            server.stop(0);
        }
        assertTrue(captured.toString(StandardCharsets.UTF_8).contains("JOB_NOT_CANCELLABLE"));
    }

    @Test
    void theUsageListsTheCommand() {
        PrintStream original = System.out;
        ByteArrayOutputStream captured = new ByteArrayOutputStream();
        try {
            System.setOut(new PrintStream(captured, true, StandardCharsets.UTF_8));
            NexusSessionCli.printUsage();
        } finally {
            System.setOut(original);
        }
        assertTrue(captured.toString(StandardCharsets.UTF_8).contains(JobCancelCli.USAGE));
    }
}
