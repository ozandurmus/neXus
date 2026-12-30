package com.securityexpert.nexus.ui2.cli;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Path;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** The API account commands send what the API accounts screen sends; a malformed command sends nothing. */
class ApiAccountsCliTest {

    private static final String VIEW = "{\"access\":{\"enabled\":false,\"key_validity_days\":180},\"accounts\":[{\"account_id\":\"a-1\","
            + "\"display_name\":\"Inventory reader\",\"purpose\":\"Reporting\",\"responsible_person\":\"Synthetic person\","
            + "\"names\":\"MASKED\",\"allowed_addresses\":[\"192.0.2.10/32\"],\"features\":[\"IPAM\"],\"revision\":3,"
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
    void whatAnAccountMayReadIsSentWhenItIsNamedAndLeftOutOtherwise(@TempDir Path home) throws Exception {
        try (RecordingServer server = new RecordingServer(200, VIEW)) {
            NexusSessionCli cli = server.cli(home);
            for (String[] command : new String[][] {
                    {"api-account-add", "name=Reader", "purpose=Reporting", "person=Synthetic person", "reason=why",
                            "features=ipam, network_map"},
                    {"api-account-add", "name=Reader", "purpose=Reporting", "person=Synthetic person", "reason=why"},
                    {"api-account-set", "a-1", "reason=why", "features=policy"},
                    {"api-account-set", "a-1", "reason=why", "features="},
                    {"api-account-set", "a-1", "reason=why", "parallel=2"}}) {
                assertEquals(0, cli.run(command), String.join(" ", command));
            }
            List<String> bodies = server.seen.stream().filter(one -> one.body() != null && !one.body().isEmpty())
                    .map(one -> one.body()).toList();
            assertEquals(5, bodies.size());
            assertTrue(bodies.get(0).contains("\"features\":[\"IPAM\",\"NETWORK_MAP\"]"), bodies.get(0));
            assertFalse(bodies.get(1).contains("features"), "the server's start is nothing");
            assertTrue(bodies.get(2).contains("\"features\":[\"POLICY\"]"), bodies.get(2));
            assertTrue(bodies.get(3).contains("\"features\":[]"), bodies.get(3));
            assertFalse(bodies.get(4).contains("features"), "a change that does not name them keeps them");
        }
    }

    /** The listing prints what the server answers, so it says what each account may read. */
    @Test
    void theListingShowsWhatAnAccountMayRead(@TempDir Path home) throws Exception {
        var printed = new java.io.ByteArrayOutputStream();
        var out = System.out;
        try (RecordingServer server = new RecordingServer(200, VIEW)) {
            System.setOut(new java.io.PrintStream(printed, true, java.nio.charset.StandardCharsets.UTF_8));
            assertEquals(0, server.cli(home).run(new String[] {"api-accounts"}));
        } finally {
            System.setOut(out);
        }
        assertTrue(printed.toString(java.nio.charset.StandardCharsets.UTF_8).contains("\"features\":[\"IPAM\"]"));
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
