package com.securityexpert.nexus.ui2.cli;

import static org.junit.jupiter.api.Assertions.assertEquals;

import com.sun.net.httpserver.HttpServer;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** {@code rule-list-resolve}: the screen's route, the file's lines as typed, and nothing sent for a malformed command. */
class ChangeCliTest {

    record Seen(String method, String path, String body) {
    }

    private static int run(NexusSessionCli cli, String... args) {
        PrintStream out = System.out;
        PrintStream err = System.err;
        try {
            System.setOut(new PrintStream(new ByteArrayOutputStream(), true, StandardCharsets.UTF_8));
            System.setErr(new PrintStream(new ByteArrayOutputStream(), true, StandardCharsets.UTF_8));
            return cli.run(args);
        } finally {
            System.setOut(out);
            System.setErr(err);
        }
    }

    @Test
    void theFileGoesLineByLineToTheResolveRoute(@TempDir Path home) throws Exception {
        List<Seen> seen = new ArrayList<>();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            seen.add(new Seen(exchange.getRequestMethod(), exchange.getRequestURI().getRawPath(),
                    new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8)));
            byte[] answer = "{}".getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, answer.length);
            exchange.getResponseBody().write(answer);
            exchange.close();
        });
        server.start();
        try {
            NexusSessionCli cli = new NexusSessionCli(home);
            cli.saveSession(new NexusSessionCli.Session("http://127.0.0.1:" + server.getAddress().getPort(),
                    "opaque-cookie", "csrf-9"));
            Path list = home.resolve("rules.txt");
            Files.writeString(list, "\uFEFFallow \"web\"\r\n\r\n#12\n", StandardCharsets.UTF_8);

            assertEquals(0, run(cli, "rule-list-resolve", list.toString()));
            assertEquals(0, run(cli, "rule-list-resolve", list.toString(), "policy-1"));
            assertEquals(List.of(
                    new Seen("POST", ChangeCli.PATH, "{\"lines\":[\"allow \\\"web\\\"\",\"\",\"#12\"]}"),
                    new Seen("POST", ChangeCli.PATH,
                            "{\"lines\":[\"allow \\\"web\\\"\",\"\",\"#12\"],\"candidateId\":\"policy-1\"}")), seen);

            seen.clear();
            assertEquals(2, run(cli, "rule-list-resolve"));
            assertEquals(2, run(cli, "rule-list-resolve", home.resolve("absent.txt").toString()));
            assertEquals(List.of(), seen);
        } finally {
            server.stop(0);
        }
    }
}
