package com.securityexpert.nexus.ui2.cli;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Path;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** {@code credentials}, {@code device-credential-set}, {@code device-secret-set}: the device screen's calls as commands. */
class DeviceCredentialCliTest {

    private static final String LIST = "{\"credentials\":[{\"credential_id\":\"cred-1\",\"credential_reference_id\":\"ref-a\","
            + "\"display_name\":\"LAB-ADMIN-01\",\"kind\":\"ssh_password\",\"username\":\"svc-lab\",\"allows_check_point\":true,"
            + "\"created_at\":\"2026-11-01T10:00:00Z\"},{\"credential_reference_id\":\"ref-b\",\"display_name\":\"LAB-ADMIN-02\"}]}";

    private static int[] code = new int[1];

    private static String[] run(NexusSessionCli cli, String... args) {
        return RecordingServer.capture(() -> code[0] = cli.run(args));
    }

    @Test
    void credentialsPrintsTheCountAndTheFieldsTheServerSends(@TempDir Path home) throws Exception {
        try (RecordingServer server = new RecordingServer(200, LIST)) {
            String[] out = run(server.cli(home), "credentials");
            assertEquals(0, code[0]);
            assertEquals(List.of("GET /credentials"), server.lines());
            assertTrue(out[0].startsWith("2 credentials\n"));
            assertTrue(out[0].contains("ref-a  LAB-ADMIN-01  kind=ssh_password  created=2026-11-01T10:00:00Z"));
            assertTrue(out[0].contains("ref-b  LAB-ADMIN-02\n"));
            assertFalse(out[0].contains("svc-lab"));
        }
    }

    @Test
    void anEmptyListIsZeroAndAnythingUnreadableOrRefusedIsNever(@TempDir Path home) throws Exception {
        try (RecordingServer server = new RecordingServer(200, "{\"credentials\":[]}")) {
            assertTrue(run(server.cli(home), "credentials")[0].startsWith("0 credentials"));
            assertEquals(0, code[0]);
        }
        for (String answer : List.of("<html>oops</html>", "{\"credentials\":", "{\"other\":[]}", "{\"credentials\":[1]}")) {
            try (RecordingServer server = new RecordingServer(200, answer)) {
                String[] out = run(server.cli(home), "credentials");
                assertEquals(1, code[0], answer);
                assertFalse(out[0].contains("0 credentials"), answer);
                assertTrue(out[1].contains("could not be read"), answer);
            }
        }
        try (RecordingServer server = new RecordingServer(403, "{\"error\":\"FORBIDDEN\"}")) {
            String[] out = run(server.cli(home), "credentials");
            assertEquals(3, code[0]);
            assertFalse(out[0].contains("credentials"));
            assertTrue(out[1].contains("HTTP 403") && out[1].contains("FORBIDDEN"));
        }
        try (RecordingServer server = new RecordingServer(500, "{\"error\":\"X\"}")) {
            run(server.cli(home), "credentials");
            assertEquals(1, code[0]);
        }
    }

    @Test
    void credentialsRefusesArgumentsBeforeAnyCall(@TempDir Path home) throws Exception {
        try (RecordingServer server = new RecordingServer(200, LIST)) {
            run(server.cli(home), "credentials", "extra");
            assertEquals(2, code[0]);
            assertTrue(server.seen.isEmpty());
        }
    }

    @Test
    void deviceCredentialSetSendsTheExactPutAndPrintsBothWords(@TempDir Path home) throws Exception {
        try (RecordingServer server = new RecordingServer(200, "{\"ok\":true,\"changed\":true}")) {
            String[] out = run(server.cli(home), "device-credential-set", "dev-1", "ref-a", "--yes");
            assertEquals(0, code[0]);
            assertEquals(1, server.seen.size());
            RecordingServer.Seen seen = server.seen.get(0);
            assertEquals("PUT /devices/dev-1/credential", seen.line());
            assertEquals("{\"credential_reference_id\":\"ref-a\"}", seen.body());
            assertEquals("csrf-9", seen.csrf());
            assertEquals("credential changed\n", out[0]);
        }
        try (RecordingServer server = new RecordingServer(200, "{\"ok\":true,\"changed\":false}")) {
            assertEquals("already bound, nothing changed\n", run(server.cli(home), "device-credential-set", "dev-1", "ref-a", "--yes")[0]);
            assertEquals(0, code[0]);
        }
        try (RecordingServer server = new RecordingServer(200, "{\"ok\":true}")) {
            String[] out = run(server.cli(home), "device-credential-set", "dev-1", "ref-a", "--yes");
            assertEquals(1, code[0]);
            assertFalse(out[0].contains("changed"));
        }
    }

    @Test
    void deviceCredentialSetRefusesBeforeAnyCall(@TempDir Path home) throws Exception {
        try (RecordingServer server = new RecordingServer(200, "{\"ok\":true,\"changed\":true}")) {
            NexusSessionCli cli = server.cli(home);
            for (String[] args : new String[][] {
                    {"device-credential-set"}, {"device-credential-set", "dev-1"}, {"device-credential-set", "dev-1", "ref-a"},
                    {"device-credential-set", "dev-1", "--yes"}, {"device-credential-set", "", "ref-a", "--yes"},
                    {"device-credential-set", "dev-1", "ref-a", "--yes", "more"}, {"device-credential-set", "dev-1", "ref-a", "x"}}) {
                run(cli, args);
                assertEquals(2, code[0], String.join(" ", args));
            }
            assertTrue(server.seen.isEmpty());
        }
    }

    @Test
    void deviceSecretSetPostsToTheRightPurposePath(@TempDir Path home) throws Exception {
        for (String purpose : List.of("export_passphrase", "backup_receiver")) {
            try (RecordingServer server = new RecordingServer(200, "{\"ok\":true}")) {
                String[] out = run(server.cli(home), "device-secret-set", "dev-1", purpose, "ref-a", "--yes");
                assertEquals(0, code[0]);
                assertEquals(List.of("POST /devices/dev-1/secrets/" + purpose), server.lines());
                assertEquals("{\"credential_reference_id\":\"ref-a\"}", server.seen.get(0).body());
                assertEquals("csrf-9", server.seen.get(0).csrf());
                assertTrue(out[0].contains(purpose));
            }
        }
    }

    @Test
    void deviceSecretSetRefusesAnUnknownPurposeAndMalformedCommandsWithNoCall(@TempDir Path home) throws Exception {
        try (RecordingServer server = new RecordingServer(200, "{\"ok\":true}")) {
            NexusSessionCli cli = server.cli(home);
            String[] out = run(cli, "device-secret-set", "dev-1", "export_passphrase_x", "ref-a", "--yes");
            assertEquals(2, code[0]);
            for (String[] args : new String[][] {
                    {"device-secret-set", "dev-1", "export_passphrase", "ref-a"}, {"device-secret-set", "dev-1", "export_passphrase", "--yes"},
                    {"device-secret-set", "dev-1", "backup_receiver", "ref-a", "--yes", "more"}, {"device-secret-set", "dev-1"}}) {
                run(cli, args);
                assertEquals(2, code[0], String.join(" ", args));
            }
            assertTrue(server.seen.isEmpty());
            assertTrue(out[0].isEmpty());
        }
    }

    @Test
    void refusalsFromTheServerAreKeptWithTheirCodeAndANonZeroExit(@TempDir Path home) throws Exception {
        try (RecordingServer server = new RecordingServer(400, "{\"error\":\"CREDENTIAL_REFERENCE_NOT_FOUND\"}")) {
            NexusSessionCli cli = server.cli(home);
            String[] secret = run(cli, "device-secret-set", "dev-1", "backup_receiver", "ref-x", "--yes");
            assertEquals(1, code[0]);
            assertTrue(secret[1].contains("CREDENTIAL_REFERENCE_NOT_FOUND"));
            assertFalse(secret[0].contains("bound"));
            String[] credential = run(cli, "device-credential-set", "dev-1", "ref-x", "--yes");
            assertEquals(1, code[0]);
            assertTrue(credential[1].contains("CREDENTIAL_REFERENCE_NOT_FOUND"));
        }
        try (RecordingServer server = new RecordingServer(404, "{\"error\":\"NOT_FOUND\"}")) {
            String[] out = run(server.cli(home), "device-credential-set", "dev-9", "ref-a", "--yes");
            assertEquals(1, code[0]);
            assertTrue(out[1].contains("HTTP 404") && out[1].contains("NOT_FOUND"));
        }
    }

    @Test
    void idsThatNeedEscapingAreEncodedInThePathAndEscapedInTheJson(@TempDir Path home) throws Exception {
        try (RecordingServer server = new RecordingServer(200, "{\"ok\":true,\"changed\":true}")) {
            NexusSessionCli cli = server.cli(home);
            run(cli, "device-credential-set", "dev 1/x", "ref\"q\\z", "--yes");
            run(cli, "device-secret-set", "dev 1/x", "backup_receiver", "ref\"q\\z", "--yes");
            assertEquals(List.of("PUT /devices/dev%201%2Fx/credential", "POST /devices/dev%201%2Fx/secrets/backup_receiver"), server.lines());
            for (RecordingServer.Seen seen : server.seen) {
                assertEquals("{\"credential_reference_id\":\"ref\\\"q\\\\z\"}", seen.body());
            }
        }
    }

    @Test
    void theUsageAndTheCliDocumentListTheThreeCommands() throws Exception {
        String usage = RecordingServer.usageText();
        String doc = RecordingServer.doc();
        for (String verb : List.of(DeviceCredentialCli.USAGE_LIST, DeviceCredentialCli.USAGE_CREDENTIAL, DeviceCredentialCli.USAGE_SECRET)) {
            assertTrue(usage.contains(verb), verb);
            assertTrue(doc.contains("`" + verb.replace("|", "\\|") + "`"), verb);
        }
        assertTrue(usage.contains("POST /devices/{id}/confirm"));
    }
}
