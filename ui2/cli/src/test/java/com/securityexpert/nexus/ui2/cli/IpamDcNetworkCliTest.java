package com.securityexpert.nexus.ui2.cli;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** The data center network table from the command line: the routes and bodies the IPAM commands send (synthetic values). */
class IpamDcNetworkCliTest {

    private record Seen(String call, String type, String body) {}

    @Test
    void uploadLookupAndMappingSendTheirRoutes(@TempDir Path home) throws Exception {
        List<Seen> seen = new ArrayList<>();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            String sent = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            seen.add(new Seen(exchange.getRequestMethod() + " " + exchange.getRequestURI(),
                    exchange.getRequestHeaders().getFirst("Content-Type"), sent));
            byte[] out = "{}".getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, out.length);
            exchange.getResponseBody().write(out);
            exchange.close();
        });
        server.start();
        try {
            new NexusSessionCli(home).saveSession(new NexusSessionCli.Session(
                    "http://127.0.0.1:" + server.getAddress().getPort(), "opaque-cookie", "csrf-9"));
            NexusSessionCli cli = new NexusSessionCli(home);
            String table = "network;VRF\n192.0.2.0/24;VRF-ALPHA\n";
            Path file = Files.writeString(home.resolve("table.csv"), table);
            String digest = "a".repeat(64);

            assertEquals(0, cli.run(new String[] {"ipam-dc-preview", file.toString()}));
            assertEquals(new Seen("POST /api/v2/ipam/dc-networks/preview", "text/csv", table), seen.get(0));
            assertEquals(0, cli.run(new String[] {"ipam-dc-commit", file.toString(), digest, "--yes"}));
            assertEquals("POST /api/v2/ipam/dc-networks/commit?sha256=" + digest, seen.get(1).call());
            assertEquals(0, cli.run(new String[] {"ipam-dc-lookup", "192.0.2.0/24"}));
            assertEquals("GET /api/v2/ipam/dc-networks/lookup?address=192.0.2.0%2F24", seen.get(2).call());
            assertEquals(0, cli.run(new String[] {"ipam-dc-networks", "page=1"}));
            assertEquals("GET /api/v2/ipam/dc-networks?page=1", seen.get(3).call());
            assertEquals(0, cli.run(new String[] {"ipam-vrf-mapping"}));
            assertEquals("GET /api/v2/ipam/vrf-mapping", seen.get(4).call());
            String entries = "{\"entries\":[{\"vrf\":\"VRF-ALPHA\",\"target\":\"SWITCH\"}]}";
            assertEquals(0, cli.run(new String[] {"ipam-vrf-mapping-set", entries}));
            assertEquals("PUT /api/v2/ipam/vrf-mapping", seen.get(5).call());
            assertEquals(entries, seen.get(5).body());

            seen.clear();
            assertEquals(2, cli.run(new String[] {"ipam-dc-commit", file.toString(), digest}));
            assertEquals(2, cli.run(new String[] {"ipam-dc-lookup", "not-an-address"}));
            assertTrue(seen.isEmpty(), seen.toString());
        } finally {
            server.stop(0);
        }
    }
}
