package com.securityexpert.nexus.ui2.cli;

import com.sun.net.httpserver.HttpServer;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

/** A loopback server that records every request and answers one fixed status and body; shared by the CLI parity tests. */
final class RecordingServer implements AutoCloseable {

    record Seen(String method, String path, String csrf, String body) {
        String line() {
            return method + " " + path;
        }
    }

    final List<Seen> seen = new ArrayList<>();
    /** The raw query of every request that had one; {@link #lines} holds the path alone. */
    final List<String> queries = new ArrayList<>();
    private final HttpServer server;

    RecordingServer(int status, String answer) throws Exception {
        byte[] bytes = answer.getBytes(StandardCharsets.UTF_8);
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            String query = exchange.getRequestURI().getRawQuery();
            if (query != null) queries.add(query);
            seen.add(new Seen(exchange.getRequestMethod(), exchange.getRequestURI().getRawPath(),
                    exchange.getRequestHeaders().getFirst("X-CSRF-Token"),
                    new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8)));
            exchange.sendResponseHeaders(status, bytes.length);
            exchange.getResponseBody().write(bytes);
            exchange.close();
        });
        server.start();
    }

    NexusSessionCli cli(Path home) throws java.io.IOException {
        NexusSessionCli cli = new NexusSessionCli(home);
        cli.saveSession(new NexusSessionCli.Session("http://127.0.0.1:" + server.getAddress().getPort(), "opaque-cookie", "csrf-9"));
        return cli;
    }

    List<String> lines() {
        return seen.stream().map(Seen::line).toList();
    }

    @Override
    public void close() {
        server.stop(0);
    }

    /** Runs the action with stdout and stderr captured; {@code [stdout, stderr]}. */
    static String[] capture(Runnable action) {
        PrintStream out = System.out;
        PrintStream err = System.err;
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        ByteArrayOutputStream e = new ByteArrayOutputStream();
        try {
            System.setOut(new PrintStream(o, true, StandardCharsets.UTF_8));
            System.setErr(new PrintStream(e, true, StandardCharsets.UTF_8));
            action.run();
        } finally {
            System.setOut(out);
            System.setErr(err);
        }
        return new String[] {o.toString(StandardCharsets.UTF_8), e.toString(StandardCharsets.UTF_8)};
    }

    static String usageText() {
        return capture(NexusSessionCli::printUsage)[0];
    }

    static String doc() throws java.io.IOException {
        return java.nio.file.Files.readString(Path.of("..", "..", "docs", "design", "NEXUS_CLI.md"));
    }
}
