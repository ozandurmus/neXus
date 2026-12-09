package com.securityexpert.nexus.ui2.cli;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Path;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * {@code sessions}, {@code session-revoke}, {@code device-delete}, {@code backup-orphan-delete}: the screens' calls as commands;
 * every write needs {@code --yes} and is refused before any call when its arguments are wrong. Synthetic ids only.
 */
class PlatformDeleteCliTest {

    private static final String LIST = "{\"sessions\":["
            + "{\"session_id\":\"s-alpha-1\",\"actor_fingerprint\":\"fp-1\",\"created_at\":\"2026-12-09T08:00:00Z\","
            + "\"last_seen_at\":\"2026-12-09T08:30:00Z\",\"idle_deadline_at\":\"2026-12-09T09:30:00Z\","
            + "\"absolute_expires_at\":\"2026-12-09T20:00:00Z\",\"state\":\"ACTIVE\",\"end_reason\":null,"
            + "\"ended_by_actor_fingerprint\":null,\"superseded_by_session_id\":null,\"machine\":false},"
            + "{\"session_id\":\"s-bravo-2\",\"actor_fingerprint\":\"fp-2\",\"created_at\":\"2026-12-09T07:00:00Z\","
            + "\"last_seen_at\":\"2026-12-09T08:31:00Z\",\"idle_deadline_at\":\"2026-12-09T09:31:00Z\","
            + "\"absolute_expires_at\":\"2026-12-09T19:00:00Z\",\"state\":\"ACTIVE\",\"end_reason\":null,"
            + "\"ended_by_actor_fingerprint\":null,\"superseded_by_session_id\":null,\"machine\":true}],"
            + "\"identity_labels\":{\"s-alpha-1\":\"admin-tango\"},\"idle_timeout_seconds\":3600,\"absolute_lifetime_seconds\":43200}";

    // ---- sessions ---------------------------------------------------------------------------------------------------------

    @Test
    void sessionsPrintsTheCountsLineAndOneLinePerSessionWithItsLabel(@TempDir Path home) throws Exception {
        try (RecordingServer server = new RecordingServer(200, LIST)) {
            int[] code = new int[1];
            String[] out = RecordingServer.capture(() -> code[0] = run(server, home, "sessions"));
            assertEquals(0, code[0]);
            assertEquals(List.of("GET /sessions"), server.lines());
            String[] lines = out[0].strip().split("\n");
            assertEquals(3, lines.length);
            assertEquals("2 active sessions; idle timeout 3600 s, absolute lifetime 43200 s", lines[0]);
            assertTrue(lines[1].startsWith("s-alpha-1  ACTIVE"), lines[1]);
            assertTrue(lines[1].contains("created 2026-12-09T08:00:00Z"));
            assertTrue(lines[1].contains("last seen 2026-12-09T08:30:00Z"));
            assertTrue(lines[1].contains("idle deadline 2026-12-09T09:30:00Z"));
            assertTrue(lines[1].contains("expires 2026-12-09T20:00:00Z"));
            assertTrue(lines[1].contains("machine no"));
            assertTrue(lines[1].endsWith("identity admin-tango"), lines[1]);
            assertTrue(lines[2].contains("machine yes"));
            assertFalse(lines[2].contains("identity"));
        }
    }

    @Test
    void aNonSuccessOrUnreadableSessionListIsPrintedAndNeverZeroSessions(@TempDir Path home) throws Exception {
        for (String[] answer : new String[][] {{"403", "{\"error\":\"FORBIDDEN\"}"}, {"200", "<html>login</html>"},
                {"200", "{\"sessions\":[{\"state\":\"ACTIVE\"}]}"}, {"200", "{\"sessions\":[{\"session_id\":\"s-1\""}}) {
            try (RecordingServer server = new RecordingServer(Integer.parseInt(answer[0]), answer[1])) {
                int[] code = new int[1];
                String[] out = RecordingServer.capture(() -> code[0] = run(server, home, "sessions"));
                assertTrue(code[0] != 0, answer[1]);
                assertFalse(out[0].contains("0 active"), answer[1]);
                assertFalse(out[0].contains("0 sessions"), answer[1]);
                assertTrue(out[1].contains(answer[1]), "the answer is printed: " + answer[1]);
            }
        }
    }

    @Test
    void anEmptyListSaysZeroSessionsBecauseTheServerSaidSo(@TempDir Path home) throws Exception {
        try (RecordingServer server = new RecordingServer(200,
                "{\"sessions\":[],\"identity_labels\":{},\"idle_timeout_seconds\":60,\"absolute_lifetime_seconds\":120}")) {
            String[] out = RecordingServer.capture(() -> run(server, home, "sessions"));
            assertEquals("0 active sessions; idle timeout 60 s, absolute lifetime 120 s", out[0].strip());
        }
    }

    // ---- session-revoke ---------------------------------------------------------------------------------------------------

    @Test
    void sessionRevokeSendsTheExactBodyAndTheCsrfHeader(@TempDir Path home) throws Exception {
        try (RecordingServer server = new RecordingServer(200, "{\"ok\":true}")) {
            int[] code = new int[1];
            String[] out = RecordingServer.capture(() -> code[0] = run(server, home, "session-revoke", "s-alpha-1", "--yes"));
            assertEquals(0, code[0]);
            assertEquals(1, server.seen.size());
            RecordingServer.Seen seen = server.seen.get(0);
            assertEquals("POST /sessions/revoke", seen.line());
            assertEquals("{\"sessionId\":\"s-alpha-1\"}", seen.body());
            assertEquals("csrf-9", seen.csrf());
            assertTrue(out[0].contains("{\"ok\":true}"));
        }
    }

    @Test
    void sessionRevokeWithoutYesIdOrWithExtrasMakesNoCall(@TempDir Path home) throws Exception {
        try (RecordingServer server = new RecordingServer(200, "{\"ok\":true}")) {
            NexusSessionCli cli = server.cli(home);
            assertEquals(2, quiet(cli, "session-revoke", "s-alpha-1"));
            assertEquals(2, quiet(cli, "session-revoke", "--yes"));
            assertEquals(2, quiet(cli, "session-revoke"));
            assertEquals(2, quiet(cli, "session-revoke", "a", "b", "--yes"));
            assertEquals(2, quiet(cli, "sessions", "extra"));
            assertTrue(server.seen.isEmpty());
        }
    }

    @Test
    void aRefusedRevokeIsPrintedWithItsStatusAndExitsNonZero(@TempDir Path home) throws Exception {
        try (RecordingServer server = new RecordingServer(403, "{\"error\":\"FORBIDDEN\"}")) {
            int[] code = new int[1];
            String[] out = RecordingServer.capture(() -> code[0] = run(server, home, "session-revoke", "s-1", "--yes"));
            assertEquals(3, code[0]);
            assertTrue(out[1].contains("FORBIDDEN"));
        }
    }

    // ---- device-delete ----------------------------------------------------------------------------------------------------

    @Test
    void deviceDeleteSendsNoBodyWithoutBackupsAndTheChosenDispositionWithIt(@TempDir Path home) throws Exception {
        try (RecordingServer server = new RecordingServer(200, "{\"deleted\":true,\"device_id\":\"d 1\",\"backup_artefact_count\":0}")) {
            NexusSessionCli cli = server.cli(home);
            assertEquals(0, quiet(cli, "device-delete", "d 1", "--yes"));
            assertEquals(0, quiet(cli, "device-delete", "d 1", "--backups", "keep", "--yes"));
            assertEquals(0, quiet(cli, "device-delete", "--yes", "d 1", "--backups", "remove"));
            assertEquals(3, server.seen.size());
            assertEquals("POST /devices/d%201/delete", server.seen.get(0).line());
            assertEquals("", server.seen.get(0).body());
            assertEquals("csrf-9", server.seen.get(0).csrf());
            assertEquals("{\"backup_disposition\":\"KEEP\"}", server.seen.get(1).body());
            assertEquals("{\"backup_disposition\":\"REMOVE\"}", server.seen.get(2).body());
        }
    }

    @Test
    void deviceDeleteRefusesBadArgumentsBeforeAnyCall(@TempDir Path home) throws Exception {
        try (RecordingServer server = new RecordingServer(200, "{}")) {
            NexusSessionCli cli = server.cli(home);
            assertEquals(2, quiet(cli, "device-delete", "d1"));
            assertEquals(2, quiet(cli, "device-delete", "--yes"));
            assertEquals(2, quiet(cli, "device-delete", "d1", "--backups", "maybe", "--yes"));
            assertEquals(2, quiet(cli, "device-delete", "d1", "--backups", "--yes"));
            assertEquals(2, quiet(cli, "device-delete", "d1", "d2", "--yes"));
            assertTrue(server.seen.isEmpty());
        }
    }

    @Test
    void aMissingDispositionPrintsTheServersWordsPlusTheSentenceWithTheCount(@TempDir Path home) throws Exception {
        try (RecordingServer server = new RecordingServer(409, "{\"error\":\"BACKUP_DISPOSITION_REQUIRED\",\"backup_artefact_count\":7}")) {
            int[] code = new int[1];
            String[] out = RecordingServer.capture(() -> code[0] = run(server, home, "device-delete", "d1", "--yes"));
            assertEquals(1, code[0]);
            assertTrue(out[1].contains("BACKUP_DISPOSITION_REQUIRED"));
            assertTrue(out[1].contains("this device still has 7 backup artefacts: run again with --backups keep or --backups remove"), out[1]);
        }
    }

    @Test
    void anUnknownDeviceIsPrintedAsNotFound(@TempDir Path home) throws Exception {
        try (RecordingServer server = new RecordingServer(404, "{\"error\":\"NOT_FOUND\"}")) {
            int[] code = new int[1];
            String[] out = RecordingServer.capture(() -> code[0] = run(server, home, "device-delete", "d9", "--yes"));
            assertEquals(1, code[0]);
            assertTrue(out[1].contains("NOT_FOUND"));
        }
    }

    // ---- backup-orphan-delete ---------------------------------------------------------------------------------------------

    @Test
    void orphanBackupDeleteRefusesAShortAndALongReasonAndAMissingYesWithoutACall(@TempDir Path home) throws Exception {
        try (RecordingServer server = new RecordingServer(202, "{\"queued\":true}")) {
            NexusSessionCli cli = server.cli(home);
            assertEquals(2, quiet(cli, "backup-orphan-delete", "a1", "--reason", "x".repeat(7), "--yes"));
            assertEquals(2, quiet(cli, "backup-orphan-delete", "a1", "--reason", "x".repeat(301), "--yes"));
            assertEquals(2, quiet(cli, "backup-orphan-delete", "a1", "--reason", "device retired long ago"));
            assertEquals(2, quiet(cli, "backup-orphan-delete", "a1", "--yes"));
            assertEquals(2, quiet(cli, "backup-orphan-delete", "--reason", "device retired long ago", "--yes"));
            assertTrue(server.seen.isEmpty());
            assertEquals(0, quiet(cli, "backup-orphan-delete", "a1", "--reason", "x".repeat(8), "--yes"));
            assertEquals(0, quiet(cli, "backup-orphan-delete", "a1", "--reason", "x".repeat(300), "--yes"));
            assertEquals(2, server.seen.size());
        }
    }

    @Test
    void orphanBackupDeleteEscapesQuotesAndSendsTheCsrfHeader(@TempDir Path home) throws Exception {
        try (RecordingServer server = new RecordingServer(202, "{\"queued\":true}")) {
            int[] code = new int[1];
            String[] out = RecordingServer.capture(() -> code[0] = run(server, home, "backup-orphan-delete", "a 1",
                    "--reason", "retired \"FW-TANGO-04\" \\ gone", "--yes"));
            assertEquals(0, code[0]);
            RecordingServer.Seen seen = server.seen.get(0);
            assertEquals("POST /backups/a%201/delete", seen.line());
            assertEquals("{\"reason\":\"retired \\\"FW-TANGO-04\\\" \\\\ gone\"}", seen.body());
            assertEquals("csrf-9", seen.csrf());
            assertTrue(out[0].contains("{\"queued\":true}"));
        }
    }

    @Test
    void orphanBackupDeleteConflictAndNotFoundArePrintedWithExitOne(@TempDir Path home) throws Exception {
        for (String[] answer : new String[][] {{"409", "{\"error\":\"DEVICE_EXISTS\"}"}, {"404", "{\"error\":\"NOT_FOUND\"}"}}) {
            try (RecordingServer server = new RecordingServer(Integer.parseInt(answer[0]), answer[1])) {
                int[] code = new int[1];
                String[] out = RecordingServer.capture(() -> code[0] = run(server, home, "backup-orphan-delete", "a1",
                        "--reason", "device retired long ago", "--yes"));
                assertEquals(1, code[0]);
                assertTrue(out[1].contains(answer[1]));
            }
        }
    }

    // ---- usage and the design document ------------------------------------------------------------------------------------

    @Test
    void theUsageAndTheDesignDocumentListTheFourVerbsAndNameTheirRoles() throws Exception {
        String usage = RecordingServer.usageText();
        String doc = RecordingServer.doc();
        for (String verb : new String[] {SessionAdminCli.USAGE_LIST, SessionAdminCli.USAGE_REVOKE, DeviceDeleteCli.USAGE,
                OrphanBackupDeleteCli.USAGE}) {
            assertTrue(usage.contains(verb), verb);
        }
        for (String row : new String[] {"| `sessions` |", "| `session-revoke <sessionId> --yes` |", "| `device-delete <deviceId> ",
                "| `backup-orphan-delete <artefactId> "}) {
            assertTrue(doc.contains(row), row);
        }
        assertTrue(doc.contains("`security_admin`") && doc.contains("`onboarding_admin`") && doc.contains("`backup_admin`"));
    }

    private static int run(RecordingServer server, Path home, String... args) {
        try {
            return run(server.cli(home), args);
        } catch (java.io.IOException e) {
            throw new IllegalStateException(e);
        }
    }

    private static int run(NexusSessionCli cli, String... args) {
        try {
            return cli.run(args);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private static int quiet(NexusSessionCli cli, String... args) {
        int[] code = new int[1];
        RecordingServer.capture(() -> code[0] = run(cli, args));
        return code[0];
    }
}
