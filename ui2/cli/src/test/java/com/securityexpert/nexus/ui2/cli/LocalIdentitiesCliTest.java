package com.securityexpert.nexus.ui2.cli;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * The Local identities panel as commands: list, add, set password, deactivate (the Disable button) and activate (the Enable
 * button), each the screen's own call. Synthetic data only; the password is built at run time and must never reach an output.
 */
class LocalIdentitiesCliTest {

    private static final String ROW_A = "{\"local_identity_id\":\"id-0001\",\"local_identity_name\":\"admin-a\",\"enabled\":true,"
            + "\"must_change_password\":false,\"created_at\":\"2026-12-01T08:00:00Z\",\"password_set_at\":\"2026-12-02T09:00:00Z\"}";
    private static final String ROW_B = "{\"local_identity_id\":\"id-0002\",\"local_identity_name\":\"night watch\",\"enabled\":false,"
            + "\"must_change_password\":true,\"created_at\":\"2026-12-03T08:00:00Z\",\"password_set_at\":\"2026-12-03T08:00:00Z\"}";

    /** A password-shaped value built at run time, never a literal. */
    private static String secret() {
        return String.join("-", "pw", Long.toString(System.nanoTime(), 36), "Zq\"7\\x");
    }

    private int run(RecordingServer server, Path home, String[] out, String... args) throws Exception {
        NexusSessionCli cli = server.cli(home);
        int[] code = new int[1];
        String[] captured = RecordingServer.capture(() -> {
            try {
                code[0] = cli.run(args);
            } catch (Exception e) {
                throw new IllegalStateException(e);
            }
        });
        out[0] = captured[0];
        out[1] = captured[1];
        return code[0];
    }

    private static Path passwordFile(Path dir, String content) throws Exception {
        Path file = dir.resolve("pw-" + System.nanoTime());
        Files.write(file, content.getBytes(StandardCharsets.UTF_8));
        return file;
    }

    // ---- local-identities ---------------------------------------------------------------------------

    @Test
    void listPrintsTheCountAndOneLinePerIdentity(@TempDir Path home) throws Exception {
        try (RecordingServer server = new RecordingServer(200, "{\"identities\":[" + ROW_A + "," + ROW_B + "]}")) {
            String[] out = new String[2];
            assertEquals(0, run(server, home, out, "local-identities"));
            assertEquals(List.of("GET /local-identities"), server.lines());
            String[] lines = out[0].strip().split("\n");
            assertEquals(3, lines.length);
            assertEquals("2 local identities", lines[0]);
            assertTrue(lines[1].startsWith("admin-a") && lines[1].contains("enabled yes") && lines[1].contains("must change password no")
                    && lines[1].contains("created 2026-12-01T08:00:00Z") && lines[1].contains("password set 2026-12-02T09:00:00Z")
                    && lines[1].endsWith("id id-0001"), lines[1]);
            assertTrue(lines[2].startsWith("night watch") && lines[2].contains("enabled no") && lines[2].contains("must change password yes")
                    && lines[2].endsWith("id id-0002"), lines[2]);
        }
    }

    @Test
    void anEmptyArrayIsZeroAndOneIdentityIsSingular(@TempDir Path home) throws Exception {
        try (RecordingServer server = new RecordingServer(200, "{\"identities\":[]}")) {
            String[] out = new String[2];
            assertEquals(0, run(server, home, out, "local-identities"));
            assertEquals("0 local identities", out[0].strip());
        }
        try (RecordingServer server = new RecordingServer(200, "{\"identities\":[" + ROW_A + "]}")) {
            String[] out = new String[2];
            assertEquals(0, run(server, home, out, "local-identities"));
            assertTrue(out[0].startsWith("1 local identity\n"), out[0]);
        }
    }

    @Test
    void aBodyWithoutIdentitiesOrAnUnreadableRowIsAnErrorNeverZero(@TempDir Path home) throws Exception {
        for (String body : new String[] {"{\"items\":[]}", "[]", "{\"identities\":[{\"local_identity_name\":\"x\"}]}",
                "{\"identities\":[" + ROW_A, "{\"identities\":\"none\"}"}) {
            try (RecordingServer server = new RecordingServer(200, body)) {
                String[] out = new String[2];
                assertEquals(1, run(server, home, out, "local-identities"), body);
                assertFalse(out[0].contains("0 local identities"), body);
                assertTrue(out[1].contains("could not be read"), body);
            }
        }
    }

    @Test
    void listRefusalIsPrintedWithTheStatusAndExitsNonZero(@TempDir Path home) throws Exception {
        try (RecordingServer server = new RecordingServer(403, "{\"error\":\"FORBIDDEN\"}")) {
            String[] out = new String[2];
            assertEquals(3, run(server, home, out, "local-identities"));
            assertTrue(out[1].contains("HTTP 403") && out[1].contains("FORBIDDEN"));
            assertEquals("", out[0]);
        }
    }

    @Test
    void listWithAnExtraArgumentIsAUsageErrorWithNoRequest(@TempDir Path home) throws Exception {
        try (RecordingServer server = new RecordingServer(200, "{\"identities\":[]}")) {
            String[] out = new String[2];
            assertEquals(2, run(server, home, out, "local-identities", "now"));
            assertTrue(server.seen.isEmpty());
        }
    }

    // ---- local-identity-add -------------------------------------------------------------------------

    @Test
    void addSendsTheEscapedNameAndThePasswordFromTheFileWithAndWithoutATrailingNewline(@TempDir Path home) throws Exception {
        String pw = secret();
        for (String content : new String[] {pw, pw + "\n", pw + "\r\n"}) {
            try (RecordingServer server = new RecordingServer(200, ROW_A)) {
                Path file = passwordFile(home, content);
                String[] out = new String[2];
                assertEquals(0, run(server, home, out, "local-identity-add", "na\"me\\ é\t", "--password-file", file.toString()));
                assertEquals(List.of("POST /local-identities"), server.lines());
                assertEquals("csrf-9", server.seen.get(0).csrf());
                assertEquals("{\"local_identity_name\":\"na\\\"me\\\\ é\\t\",\"initial_password\":\"" + pw.replace("\\", "\\\\").replace("\"", "\\\"")
                        + "\"}", server.seen.get(0).body());
                assertTrue(out[0].startsWith("admin-a  enabled yes"), out[0]);
                assertFalse((out[0] + out[1]).contains(pw));
            }
        }
    }

    @Test
    void addKeepsALeadingAndInnerSpaceOfThePassword(@TempDir Path home) throws Exception {
        String pw = " " + secret() + " x ";
        try (RecordingServer server = new RecordingServer(200, ROW_A)) {
            String[] out = new String[2];
            assertEquals(0, run(server, home, out, "local-identity-add", "n", "--password-file", passwordFile(home, pw + "\n").toString()));
            assertTrue(server.seen.get(0).body().contains("\"initial_password\":\"" + pw.replace("\\", "\\\\").replace("\"", "\\\"") + "\""));
        }
    }

    @Test
    void addWithoutAPasswordSourceOrWithBadArgumentsIsAUsageErrorWithNoRequest(@TempDir Path home) throws Exception {
        Path empty = passwordFile(home, "\n");
        try (RecordingServer server = new RecordingServer(200, ROW_A)) {
            String[] out = new String[2];
            // no file and no console in a test run
            assertEquals(2, run(server, home, out, "local-identity-add", "n"));
            assertTrue(out[1].contains("--password-file"), out[1]);
            assertEquals(2, run(server, home, out, "local-identity-add"));
            assertEquals(2, run(server, home, out, "local-identity-add", "--password-file", empty.toString()));
            assertEquals(2, run(server, home, out, "local-identity-add", "n", "--password-file"));
            assertEquals(2, run(server, home, out, "local-identity-add", "n", "extra", "--password-file", empty.toString()));
            assertEquals(2, run(server, home, out, "local-identity-add", "n", "--password-file", empty.toString()));
            assertEquals(2, run(server, home, out, "local-identity-add", "n", "--password-file", empty.toString(), "--password-file", empty.toString()));
            assertEquals(2, run(server, home, out, "local-identity-add", "n", "--yes"));
            assertTrue(server.seen.isEmpty());
        }
    }

    @Test
    void theConsolePromptIsAskedTwiceAndAMismatchIsAUsageErrorBeforeAnyCall(@TempDir Path home) throws Exception {
        String pw = secret();
        try (RecordingServer server = new RecordingServer(200, ROW_A)) {
            NexusSessionCli cli = server.cli(home);
            Deque<String> typed = new ArrayDeque<>(List.of(pw, pw + "-other"));
            Deque<String> prompts = new ArrayDeque<>();
            LocalIdentitiesCli mismatch = new LocalIdentitiesCli(cli, prompt -> {
                prompts.add(prompt);
                return typed.poll().toCharArray();
            });
            IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> mismatch.run(new String[] {"local-identity-add", "n"}));
            assertFalse(e.getMessage().contains(pw));
            assertEquals(2, prompts.size());
            assertTrue(server.seen.isEmpty());

            Deque<String> again = new ArrayDeque<>(List.of(pw, pw));
            LocalIdentitiesCli match = new LocalIdentitiesCli(cli, prompt -> again.poll().toCharArray());
            String[] out = new String[1];
            String[] captured = RecordingServer.capture(() -> {
                try {
                    out[0] = String.valueOf(match.run(new String[] {"local-identity-add", "n"}));
                } catch (Exception ex) {
                    throw new IllegalStateException(ex);
                }
            });
            assertEquals("0", out[0]);
            assertTrue(server.seen.get(0).body().contains("\"initial_password\":\"" + pw.replace("\\", "\\\\").replace("\"", "\\\"") + "\""));
            assertFalse((captured[0] + captured[1]).contains(pw));
        }
    }

    // ---- local-identity-password --------------------------------------------------------------------

    @Test
    void passwordNeedsYesAndASourceAndSendsTheFileValue(@TempDir Path home) throws Exception {
        String pw = secret();
        Path file = passwordFile(home, pw + "\n");
        try (RecordingServer server = new RecordingServer(200, ROW_A)) {
            String[] out = new String[2];
            assertEquals(2, run(server, home, out, "local-identity-password", "id-0001", "--password-file", file.toString()));
            assertEquals(2, run(server, home, out, "local-identity-password", "id-0001", "--yes"));
            assertEquals(2, run(server, home, out, "local-identity-password", "--yes", "--password-file", file.toString()));
            assertEquals(2, run(server, home, out, "local-identity-password", "id-0001", "x", "--yes", "--password-file", file.toString()));
            assertEquals(2, run(server, home, out, "local-identity-password", "id-0001", "--yes", "--yes", "--password-file", file.toString()));
            assertTrue(server.seen.isEmpty());
            assertEquals(0, run(server, home, out, "local-identity-password", "id-0001", "--yes", "--password-file", file.toString()));
            assertEquals(List.of("POST /local-identities/set-password"), server.lines());
            assertEquals("{\"local_identity_id\":\"id-0001\",\"new_password\":\"" + pw.replace("\\", "\\\\").replace("\"", "\\\"") + "\"}",
                    server.seen.get(0).body());
            assertFalse((out[0] + out[1]).contains(pw));
        }
    }

    // ---- deactivate / activate ----------------------------------------------------------------------

    @Test
    void deactivateAndActivateNeedYesAndPostTheIdToTheirRoute(@TempDir Path home) throws Exception {
        try (RecordingServer server = new RecordingServer(200, ROW_B)) {
            String[] out = new String[2];
            for (String verb : new String[] {"local-identity-deactivate", "local-identity-activate"}) {
                assertEquals(2, run(server, home, out, verb, "id-0002"));
                assertEquals(2, run(server, home, out, verb, "--yes"));
                assertEquals(2, run(server, home, out, verb, "id-0002", "--yes", "x"));
                assertEquals(2, run(server, home, out, verb));
            }
            assertTrue(server.seen.isEmpty());
            assertEquals(0, run(server, home, out, "local-identity-deactivate", "id-0002", "--yes"));
            assertEquals(0, run(server, home, out, "local-identity-activate", "id\"2", "--yes"));
            assertEquals(List.of("POST /local-identities/disable", "POST /local-identities/enable"), server.lines());
            assertEquals("{\"local_identity_id\":\"id-0002\"}", server.seen.get(0).body());
            assertEquals("{\"local_identity_id\":\"id\\\"2\"}", server.seen.get(1).body());
            assertTrue(out[0].startsWith("night watch  enabled no"), out[0]);
        }
    }

    @Test
    void theDeploymentToolsVerbNamesAreNotReused() {
        String usage = RecordingServer.usageText();
        for (String taken : new String[] {"local-identity-create", "local-identity-list", "local-identity-set-password",
                "local-identity-disable", "local-identity-enable"}) {
            assertFalse(usage.contains("  " + taken + " <localIdentityId>"), taken);
        }
        for (String verb : new String[] {LocalIdentitiesCli.USAGE_LIST, LocalIdentitiesCli.USAGE_ADD, LocalIdentitiesCli.USAGE_PASSWORD,
                LocalIdentitiesCli.USAGE_DISABLE, LocalIdentitiesCli.USAGE_ENABLE}) {
            assertTrue(usage.contains(verb), verb);
            assertFalse(verb.startsWith("local-identity-disable") || verb.startsWith("local-identity-enable"), verb);
        }
    }

    // ---- refusals and secrecy -----------------------------------------------------------------------

    @Test
    void theServersRefusalsArePrintedWithTheirCodesAndExitNonZeroWithoutTheSecret(@TempDir Path home) throws Exception {
        String pw = secret();
        Path file = passwordFile(home, pw);
        Object[][] cases = {
                {404, "{\"error\":\"LOCAL_IDENTITY_NOT_FOUND\"}", "LOCAL_IDENTITY_NOT_FOUND"},
                {409, "{\"error\":\"LAST_SECURITY_ADMIN_REFUSED\"}", "LAST_SECURITY_ADMIN_REFUSED"},
                {422, "{\"error\":\"VALIDATION_FAILED\",\"reason_code\":\"LOCAL_IDENTITY_FIELDS_REQUIRED\"}", "LOCAL_IDENTITY_FIELDS_REQUIRED"},
                {422, "{\"error\":\"VALIDATION_FAILED\",\"reason_code\":\"PASSWORD_TOO_SHORT\"}", "PASSWORD_TOO_SHORT"},
        };
        String[][] commands = {
                {"local-identity-add", "n", "--password-file", file.toString()},
                {"local-identity-password", "id-0001", "--yes", "--password-file", file.toString()},
                {"local-identity-deactivate", "id-0001", "--yes"},
                {"local-identity-activate", "id-0001", "--yes"},
        };
        for (Object[] refusal : cases) {
            for (String[] command : commands) {
                try (RecordingServer server = new RecordingServer((Integer) refusal[0], (String) refusal[1])) {
                    String[] out = new String[2];
                    assertEquals(1, run(server, home, out, command), command[0] + " " + refusal[2]);
                    assertTrue(out[1].contains("HTTP " + refusal[0]) && out[1].contains((String) refusal[2]), out[1]);
                    assertEquals("", out[0]);
                    assertEquals(1, server.seen.size());
                    assertFalse((out[0] + out[1]).contains(pw));
                }
            }
        }
    }

    @Test
    void anUnreadableSuccessAnswerIsNeverPrintedAsASuccess(@TempDir Path home) throws Exception {
        String pw = secret();
        try (RecordingServer server = new RecordingServer(200, "{}")) {
            String[] out = new String[2];
            assertEquals(1, run(server, home, out, "local-identity-add", "n", "--password-file", passwordFile(home, pw).toString()));
            assertTrue(out[1].contains("could not be read"), out[1]);
            assertEquals("", out[0]);
            assertFalse((out[0] + out[1]).contains(pw));
        }
    }

    @Test
    void aMissingPasswordFileFailsWithoutARequestAndWithoutTheSecret(@TempDir Path home) throws Exception {
        try (RecordingServer server = new RecordingServer(200, ROW_A)) {
            String[] out = new String[2];
            assertEquals(1, run(server, home, out, "local-identity-add", "n", "--password-file", home.resolve("absent").toString()));
            assertTrue(server.seen.isEmpty());
        }
    }

    @Test
    void theUsageNamesTheRoleAndSaysThePasswordIsNeverAnArgument() {
        String usage = RecordingServer.usageText();
        assertTrue(usage.contains("security_admin: the local identities"));
        assertTrue(usage.contains("never an argument"));
        assertTrue(usage.contains("--yes is"));
    }

    @Test
    void theDocumentNamesAllFiveVerbs() throws Exception {
        String doc = RecordingServer.doc();
        for (String verb : new String[] {LocalIdentitiesCli.USAGE_LIST, LocalIdentitiesCli.USAGE_ADD, LocalIdentitiesCli.USAGE_PASSWORD,
                LocalIdentitiesCli.USAGE_DISABLE, LocalIdentitiesCli.USAGE_ENABLE}) {
            assertTrue(doc.contains("`" + verb + "`"), verb);
        }
    }
}
