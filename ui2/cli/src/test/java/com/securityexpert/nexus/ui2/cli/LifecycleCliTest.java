package com.securityexpert.nexus.ui2.cli;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * {@code lifecycle-sources}, {@code lifecycle-advisory-sources} and {@code lifecycle-vendor-page}: the Lifecycle sources panels'
 * calls as named commands on the same routes (standing directive {@code cli_parity_for_every_ui_action}); the upload needs
 * {@code --yes}; an unusable file sends nothing (exit 2).
 */
class LifecycleCliTest {

    @Test
    void theTwoReadCommandsMakeExactlyOneGetEachAndPrintTheBodyUnchanged(@TempDir Path home) throws Exception {
        String body = "{\"forms\":[\"form-a\"],\"uploads\":[]}";
        try (RecordingServer server = new RecordingServer(200, body)) {
            NexusSessionCli cli = server.cli(home);
            int[] exit = new int[2];
            String[] first = RecordingServer.capture(() -> exit[0] = cli.run(new String[] {"lifecycle-sources"}));
            String[] second = RecordingServer.capture(() -> exit[1] = cli.run(new String[] {"lifecycle-advisory-sources"}));
            assertEquals(0, exit[0] + exit[1]);
            assertEquals(body, first[0].strip());
            assertEquals(body, second[0].strip());
            assertEquals(List.of("GET /api/v2/lifecycle/catalog-sources", "GET /api/v2/lifecycle/advisory-sources"), server.lines());
            assertEquals(2, cli.run(new String[] {"lifecycle-sources", "x"}));
            assertEquals(2, cli.run(new String[] {"lifecycle-advisory-sources", "x"}));
            assertEquals(2, server.seen.size());
        }
    }

    @Test
    void theUploadReadsTheFileAndPostsFormAndPageToTheScreensRoute(@TempDir Path home) throws Exception {
        Path file = home.resolve("page.html");
        String text = "<table>\n<tr><td>Gaia R81 \"end of support\" é</td></tr>\n</table>\n";
        Files.writeString(file, text, StandardCharsets.UTF_8);
        String answer = "{\"upload_id\":\"u-1\",\"parsed\":4,\"needs_review\":1,\"skipped\":0}";
        try (RecordingServer server = new RecordingServer(200, answer)) {
            NexusSessionCli cli = server.cli(home);
            int[] exit = new int[1];
            String[] out = RecordingServer.capture(() -> exit[0] = cli.run(new String[] {"lifecycle-vendor-page", "form-a", file.toString(), "--yes"}));
            assertEquals(0, exit[0]);
            assertEquals(answer, out[0].strip());
            assertEquals(List.of("POST /api/v2/lifecycle/catalog/vendor-page"), server.lines());
            assertEquals("csrf-9", server.seen.get(0).csrf());
            assertEquals("{\"page_form\":\"form-a\",\"page\":\"<table>\\n<tr><td>Gaia R81 \\\"end of support\\\" é</td></tr>\\n</table>\\n\"}",
                    server.seen.get(0).body());
        }
    }

    @Test
    void withoutYesNothingIsSentAndTheDryRunNamesTheFormAndTheSize(@TempDir Path home) throws Exception {
        Path file = home.resolve("page.html");
        Files.writeString(file, "abc");
        try (RecordingServer server = new RecordingServer(200, "{}")) {
            NexusSessionCli cli = server.cli(home);
            int[] exit = new int[1];
            String[] out = RecordingServer.capture(() -> exit[0] = cli.run(new String[] {"lifecycle-vendor-page", "form-a", file.toString()}));
            assertEquals(2, exit[0]);
            assertTrue(out[0].contains("DRY RUN") && out[0].contains("form-a") && out[0].contains("3 bytes"), out[0]);
            assertTrue(server.seen.isEmpty());
        }
    }

    @Test
    void anUnusableFileOrMalformedCommandSendsNothingAndExitsTwo(@TempDir Path home) throws Exception {
        Path empty = Files.writeString(home.resolve("empty.html"), "");
        Path blank = Files.writeString(home.resolve("blank.html"), " \n\t ");
        Path big = home.resolve("big.html");
        Files.write(big, new byte[(int) LifecycleCli.MAX_PAGE_BYTES + 1]);
        Path notUtf8 = home.resolve("latin.html");
        Files.write(notUtf8, new byte[] {'a', (byte) 0xE9, 'b'});
        Path atLimit = home.resolve("limit.html");
        Files.write(atLimit, "a".repeat((int) LifecycleCli.MAX_PAGE_BYTES).getBytes(StandardCharsets.UTF_8));
        try (RecordingServer server = new RecordingServer(200, "{}")) {
            NexusSessionCli cli = server.cli(home);
            assertEquals(2, cli.run(new String[] {"lifecycle-vendor-page", "form-a", empty.toString(), "--yes"}));
            assertEquals(2, cli.run(new String[] {"lifecycle-vendor-page", "form-a", blank.toString(), "--yes"}));
            assertEquals(2, cli.run(new String[] {"lifecycle-vendor-page", "form-a", big.toString(), "--yes"}));
            assertEquals(2, cli.run(new String[] {"lifecycle-vendor-page", "form-a", notUtf8.toString(), "--yes"}));
            assertEquals(2, cli.run(new String[] {"lifecycle-vendor-page", "form-a", home.resolve("missing.html").toString(), "--yes"}));
            assertEquals(2, cli.run(new String[] {"lifecycle-vendor-page", "form-a", home.toString(), "--yes"}));
            assertEquals(2, cli.run(new String[] {"lifecycle-vendor-page", " ", atLimit.toString(), "--yes"}));
            assertEquals(2, cli.run(new String[] {"lifecycle-vendor-page", "form-a", "--yes"}));
            assertEquals(2, cli.run(new String[] {"lifecycle-vendor-page", "--yes"}));
            assertEquals(2, cli.run(new String[] {"lifecycle-vendor-page"}));
            assertEquals(2, cli.run(new String[] {"lifecycle-vendor-page", "form-a", atLimit.toString(), "extra", "--yes"}));
            assertTrue(server.seen.isEmpty());
            // a file of exactly 2 MiB is allowed
            assertEquals(0, cli.run(new String[] {"lifecycle-vendor-page", "form-a", atLimit.toString(), "--yes"}));
            assertEquals(1, server.seen.size());
        }
    }

    @Test
    void theServersRefusalIsPrintedWithItsErrorAndReason(@TempDir Path home) throws Exception {
        Path file = Files.writeString(home.resolve("page.html"), "text");
        for (int[] pair : new int[][] {{400, 1}, {403, 3}}) {
            try (RecordingServer server = new RecordingServer(pair[0], "{\"error\":\"UNKNOWN_PAGE_FORM\",\"reason\":\"not a listed form\"}")) {
                NexusSessionCli cli = server.cli(home);
                int[] exit = new int[1];
                String[] out = RecordingServer.capture(() -> exit[0] = cli.run(new String[] {"lifecycle-vendor-page", "nope", file.toString(), "--yes"}));
                assertEquals(pair[1], exit[0]);
                assertTrue(out[1].contains("UNKNOWN_PAGE_FORM") && out[1].contains("not a listed form"), out[1]);
            }
        }
    }

    @Test
    void theUsageAndTheCommandTableNameEveryCommand() throws Exception {
        String usage = RecordingServer.usageText();
        String doc = RecordingServer.doc();
        assertTrue(usage.contains(LifecycleCli.SOURCES_USAGE) && usage.contains(LifecycleCli.ADVISORY_SOURCES_USAGE));
        assertTrue(usage.contains(LifecycleCli.VENDOR_PAGE_USAGE));
        for (String command : new String[] {"lifecycle-sources", "lifecycle-advisory-sources", "lifecycle-vendor-page"}) {
            assertTrue(doc.contains("`" + command), "NEXUS_CLI.md has a row for " + command);
        }
    }
}
