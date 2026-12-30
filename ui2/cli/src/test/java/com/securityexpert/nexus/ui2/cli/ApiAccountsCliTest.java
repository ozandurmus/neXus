package com.securityexpert.nexus.ui2.cli;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Path;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** The API account commands send what the API accounts screen sends; a malformed command sends nothing. */
class ApiAccountsCliTest {

    private static final String VIEW = "{\"access\":{\"enabled\":false,\"key_validity_days\":180},\"accounts\":[{\"account_id\":\"a-1\","
            + "\"display_name\":\"Inventory reader\",\"purpose\":\"Reporting\",\"responsible_person\":\"Synthetic person\","
            + "\"names\":\"MASKED\",\"allowed_addresses\":[\"192.0.2.10/32\"],\"revision\":3,"
            + "\"limits\":{\"requests_per_minute\":600,\"device_lists_per_minute\":30,\"parallel_requests\":4}}]}";

    @Test
    void everyCommandCallsTheRouteOfTheScreen(@TempDir Path home) throws Exception {
        try (RecordingServer server = new RecordingServer(200, VIEW)) {
            NexusSessionCli cli = server.cli(home);
            String keyId = "0f".repeat(8);
            for (String[] command : new String[][] {
                    {"api-accounts"},
                    {"api-account-add", "name=Reader", "purpose=Reporting", "person=Synthetic person", "reason=why",
                            "addresses=192.0.2.10,198.51.100.0/24"},
                    {"api-account-switch", "a-1", "on", "why"},
                    {"api-account-rotate", "a-1", "why"},
                    {"api-account-revoke", "a-1", "why", "--yes"},
                    {"api-key-revoke", keyId, "why", "--yes"},
                    {"api-access-revoke-all", "why", "--yes"}}) {
                assertEquals(0, cli.run(command), command[0]);
            }
            assertEquals(List.of("GET /api/v2/api-accounts", "POST /api/v2/api-accounts",
                    "POST /api/v2/api-accounts/a-1/switch", "POST /api/v2/api-accounts/a-1/keys",
                    "POST /api/v2/api-accounts/a-1/revoke", "POST /api/v2/api-account-keys/" + keyId + "/revoke",
                    "POST /api/v2/api-access/revoke-all"), server.lines());
            assertEquals("csrf-9", server.seen.get(1).csrf());
            assertTrue(server.seen.get(1).body().contains("\"allowed_addresses\":[\"192.0.2.10\",\"198.51.100.0/24\"]"));
            assertEquals("{\"enabled\":true,\"reason\":\"why\"}", server.seen.get(2).body());
        }
    }

    @Test
    void aChangeSendsTheAccountInFullWithItsRevision(@TempDir Path home) throws Exception {
        try (RecordingServer server = new RecordingServer(200, VIEW)) {
            assertEquals(0, server.cli(home).run(new String[] {"api-account-set", "a-1", "reason=why", "names=real", "parallel=2"}));
            assertEquals(List.of("GET /api/v2/api-accounts", "PUT /api/v2/api-accounts/a-1"), server.lines());
            String body = server.seen.get(1).body();
            for (String part : List.of("\"display_name\":\"Inventory reader\"", "\"names\":\"REAL\"", "\"revision\":3",
                    "\"allowed_addresses\":[\"192.0.2.10/32\"]", "\"requests_per_minute\":600", "\"parallel_requests\":2")) {
                assertTrue(body.contains(part), part);
            }
        }
    }

    @Test
    void theSwitchKeepsTheStoredValidityUnlessOneIsGiven(@TempDir Path home) throws Exception {
        try (RecordingServer server = new RecordingServer(200, VIEW)) {
            NexusSessionCli cli = server.cli(home);
            assertEquals(0, cli.run(new String[] {"api-access", "on", "why"}));
            assertEquals(0, cli.run(new String[] {"api-access", "off", "why", "days=90"}));
            assertEquals("{\"enabled\":true,\"key_validity_days\":180,\"reason\":\"why\"}", server.seen.get(1).body());
            assertEquals("{\"enabled\":false,\"key_validity_days\":90,\"reason\":\"why\"}", server.seen.get(2).body());
        }
    }

    @Test
    void aMalformedCommandSendsNothing(@TempDir Path home) throws Exception {
        try (RecordingServer server = new RecordingServer(200, VIEW)) {
            NexusSessionCli cli = server.cli(home);
            for (String[] command : new String[][] {
                    {"api-accounts", "extra"}, {"api-account-add", "name=x"}, {"api-account-set", "a-1", "parallel=2"},
                    {"api-account-set", "a-1", "reason=r", "bogus=1"}, {"api-account-switch", "a-1", "yes", "why"},
                    {"api-account-revoke", "a-1", "why"}, {"api-key-revoke", "k", "why"}, {"api-access", "on"},
                    {"api-access-revoke-all", "why"}}) {
                assertEquals(2, cli.run(command), String.join(" ", command));
            }
            assertTrue(server.seen.isEmpty());
        }
    }

    @Test
    void theUsageAndTheDocumentNameEveryCommand() throws Exception {
        String usage = RecordingServer.usageText();
        String doc = RecordingServer.doc();
        for (String one : ApiAccountsCli.USAGES) {
            assertTrue(usage.contains(one), one);
            assertTrue(doc.contains("`" + one.split(" ")[0]), one);
        }
    }
}
