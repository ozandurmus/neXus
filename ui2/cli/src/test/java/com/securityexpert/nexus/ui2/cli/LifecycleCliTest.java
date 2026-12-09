package com.securityexpert.nexus.ui2.cli;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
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

    private static final String CATALOG = "{\"entries\":[{\"catalog_id\":\"cat-1\",\"vendor\":\"Example Vendor\",\"kind\":\"HARDWARE\","
            + "\"product\":\"FW-TANGO-04\",\"end_of_sale\":\"2026-01-31\",\"end_of_support\":\"2028-02-29\",\"end_of_engineering\":null,"
            + "\"source\":\"MANUAL\",\"note\":\"contract {A}, \\\"x\\\"\",\"imported_by\":\"admin\",\"imported_at\":\"2026-12-01T00:00:00Z\"}],\"can_manage\":true}";

    private static Map<String, Object> bodyOf(RecordingServer.Seen seen) {
        @SuppressWarnings("unchecked")
        Map<String, Object> parsed = (Map<String, Object>) new JsonProbe(seen.body()).parse();
        return parsed;
    }

    /** Re-reads a recorded body with the CLI's own reader through its public entry, so the test checks the wire text, not the builder. */
    private static final class JsonProbe {
        private final String text;

        JsonProbe(String text) {
            this.text = text;
        }

        Object parse() {
            // wrap as a catalog answer so LifecycleCli.findEntry's reader parses the object
            Map<String, Object> row = LifecycleCli.findEntry("{\"entries\":[" + text.replaceFirst("^\\{", "{\"catalog_id\":\"probe\",") + "]}", "probe");
            row.remove("catalog_id");
            return row;
        }
    }

    @Test
    void theCatalogReadPrintsTheServersAnswer(@TempDir Path home) throws Exception {
        try (RecordingServer server = new RecordingServer(200, CATALOG)) {
            NexusSessionCli cli = server.cli(home);
            int[] exit = new int[1];
            String[] out = RecordingServer.capture(() -> exit[0] = runQuietly(cli, "lifecycle-catalog"));
            assertEquals(0, exit[0]);
            assertEquals(CATALOG, out[0].strip());
            assertEquals(List.of("GET /api/v2/lifecycle/catalog"), server.lines());
            assertEquals(2, cli.run(new String[] {"lifecycle-catalog", "x"}));
        }
    }

    private static int runQuietly(NexusSessionCli cli, String... args) {
        try {
            return cli.run(args);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    @Test
    void addPostsExactlyTheGivenKeysWithTheCsrfHeader(@TempDir Path home) throws Exception {
        try (RecordingServer server = new RecordingServer(200, "{\"saved\":true}")) {
            NexusSessionCli cli = server.cli(home);
            assertEquals(0, cli.run(new String[] {"lifecycle-catalog-add", "vendor=Example Vendor", "kind=SOFTWARE", "product=Gaia R81.20", "end_of_support=2027-06-30", "end_of_sale=none"}));
            assertEquals(List.of("POST /api/v2/lifecycle/catalog"), server.lines());
            assertEquals("csrf-9", server.seen.get(0).csrf());
            assertEquals("{\"vendor\":\"Example Vendor\",\"kind\":\"SOFTWARE\",\"product\":\"Gaia R81.20\",\"end_of_support\":\"2027-06-30\",\"end_of_sale\":null}",
                    server.seen.get(0).body());
        }
    }

    @Test
    void setKeepsTheStoredKeysItWasNotGivenAndNullsOneGivenAsNone(@TempDir Path home) throws Exception {
        try (RecordingServer server = new RecordingServer(200, CATALOG)) {
            NexusSessionCli cli = server.cli(home);
            assertEquals(0, cli.run(new String[] {"lifecycle-catalog-set", "cat-1", "end_of_sale=none", "end_of_engineering=2029-12-31"}));
            assertEquals(List.of("GET /api/v2/lifecycle/catalog", "PUT /api/v2/lifecycle/catalog/cat-1"), server.lines());
            assertEquals("csrf-9", server.seen.get(1).csrf());
            Map<String, Object> body = bodyOf(server.seen.get(1));
            assertEquals("Example Vendor", body.get("vendor"));
            assertEquals("HARDWARE", body.get("kind"));
            assertEquals("FW-TANGO-04", body.get("product"));
            assertEquals(null, body.get("end_of_sale"));
            assertTrue(body.containsKey("end_of_sale"));
            assertEquals("2028-02-29", body.get("end_of_support"));
            assertEquals("2029-12-31", body.get("end_of_engineering"));
            assertEquals("contract {A}, \"x\"", body.get("note"));
            assertEquals(7, body.size());
        }
    }

    @Test
    void setOnAnUnknownIdAsksTheServerOnlyWhenTheRequiredKeysAreGiven(@TempDir Path home) throws Exception {
        try (RecordingServer server = new RecordingServer(200, CATALOG)) {
            NexusSessionCli cli = server.cli(home);
            assertEquals(1, cli.run(new String[] {"lifecycle-catalog-set", "nope", "end_of_sale=2026-01-01"}));
            assertEquals(List.of("GET /api/v2/lifecycle/catalog"), server.lines());
            assertEquals(0, cli.run(new String[] {"lifecycle-catalog-set", "nope", "vendor=Example Vendor", "kind=HARDWARE", "product=FW-TANGO-05"}));
            assertEquals("PUT /api/v2/lifecycle/catalog/nope", server.lines().get(server.lines().size() - 1));
        }
    }

    @Test
    void deleteWithoutYesReadsTheRowAndSendsNoPost(@TempDir Path home) throws Exception {
        try (RecordingServer server = new RecordingServer(200, CATALOG)) {
            NexusSessionCli cli = server.cli(home);
            int[] exit = new int[1];
            String[] out = RecordingServer.capture(() -> exit[0] = runQuietly(cli, "lifecycle-catalog-delete", "cat-1"));
            assertEquals(2, exit[0]);
            assertTrue(out[0].contains("DRY RUN") && out[0].contains("Example Vendor") && out[0].contains("HARDWARE") && out[0].contains("FW-TANGO-04"), out[0]);
            assertEquals(List.of("GET /api/v2/lifecycle/catalog"), server.lines());
            assertEquals(0, cli.run(new String[] {"lifecycle-catalog-delete", "cat-1", "--yes"}));
            assertEquals("POST /api/v2/lifecycle/catalog/cat-1/delete", server.lines().get(1));
            assertEquals("csrf-9", server.seen.get(1).csrf());
            assertEquals(2, server.seen.size());
        }
    }

    @Test
    void malformedCatalogCommandsAreRefusedBeforeAnyCall(@TempDir Path home) throws Exception {
        String longProduct = "p".repeat(201);
        String[][] refused = {
            {"lifecycle-catalog-add", "vendor=Example Vendor", "kind=firmware", "product=FW-TANGO-04"},
            {"lifecycle-catalog-add", "vendor=Example Vendor", "kind=hardware", "product=FW-TANGO-04"},
            {"lifecycle-catalog-add", "vendor=Example Vendor", "kind=HARDWARE", "product=FW-TANGO-04", "end_of_support=2026-13-40"},
            {"lifecycle-catalog-add", "vendor=Example Vendor", "kind=HARDWARE", "product=FW-TANGO-04", "end_of_support=2026-02-30"},
            {"lifecycle-catalog-add", "vendor=Example Vendor", "kind=HARDWARE", "product=FW-TANGO-04", "end_of_support=2026-2-3"},
            {"lifecycle-catalog-add", "vendor=Example Vendor", "kind=HARDWARE", "product=FW-TANGO-04", "end_of_support=2027-02-29"},
            {"lifecycle-catalog-add", "vendor=Example Vendor", "kind=HARDWARE", "product=FW-TANGO-04", "kind=SOFTWARE"},
            {"lifecycle-catalog-add", "vendor=Example Vendor", "kind=HARDWARE", "product=FW-TANGO-04", "colour=red"},
            {"lifecycle-catalog-add", "vendor=Example Vendor", "kind=HARDWARE", "product=  "},
            {"lifecycle-catalog-add", "vendor=Example Vendor", "kind=HARDWARE", "product=" + longProduct},
            {"lifecycle-catalog-add", "vendor=Example Vendor", "kind=HARDWARE", "product=x", "note=" + "n".repeat(2001)},
            {"lifecycle-catalog-add", "vendor=Example Vendor", "kind=HARDWARE"},
            {"lifecycle-catalog-add", "vendor=Example Vendor", "kind=HARDWARE", "product"},
            {"lifecycle-catalog-set", "cat-1", "end_of_support=2026-02-30"},
            {"lifecycle-catalog-set", "cat-1", "kind=firmware"},
            {"lifecycle-catalog-set", "cat-1", "note=a", "note=b"},
            {"lifecycle-catalog-set", "cat-1"},
            {"lifecycle-catalog-set"},
            {"lifecycle-catalog-delete"},
            {"lifecycle-catalog-delete", "--yes"},
            {"lifecycle-catalog-delete", "cat-1", "cat-2", "--yes"},
        };
        try (RecordingServer server = new RecordingServer(200, CATALOG)) {
            NexusSessionCli cli = server.cli(home);
            for (String[] args : refused) {
                assertEquals(2, cli.run(args), String.join(" ", args));
            }
            assertTrue(server.seen.isEmpty(), server.lines().toString());
            // the limits themselves are allowed
            assertEquals(0, cli.run(new String[] {"lifecycle-catalog-add", "vendor=Example Vendor", "kind=HARDWARE", "product=" + "p".repeat(200), "note=" + "n".repeat(2000), "end_of_support=2028-02-29"}));
            assertEquals(1, server.seen.size());
        }
    }

    @Test
    void importSendsTheFileAsOneEscapedJsonString(@TempDir Path home) throws Exception {
        String csv = "vendor,kind,product,end_of_sale,end_of_support,end_of_engineering,note\r\n"
                + "Example Vendor,HARDWARE,FW-TANGO-04,,2028-02-29,,\"a \"\"quoted\"\", note\"\n"
                + "Example Vendor,SOFTWARE,Gaia R81.20,none,2027-06-30,,tab\there \\ é\n";
        Path file = Files.writeString(home.resolve("catalog.csv"), csv, StandardCharsets.UTF_8);
        try (RecordingServer server = new RecordingServer(200, "{\"imported\":2}")) {
            NexusSessionCli cli = server.cli(home);
            int[] exit = new int[1];
            String[] out = RecordingServer.capture(() -> exit[0] = runQuietly(cli, "lifecycle-catalog-import", file.toString(), "--yes"));
            assertEquals(0, exit[0]);
            assertEquals("{\"imported\":2}", out[0].strip());
            assertEquals(List.of("POST /api/v2/lifecycle/catalog/import"), server.lines());
            assertEquals("csrf-9", server.seen.get(0).csrf());
            assertEquals(csv, bodyOf(server.seen.get(0)).get("csv"));
        }
    }

    @Test
    void importWithoutYesOrWithAnUnusableFileSendsNothing(@TempDir Path home) throws Exception {
        Path ok = Files.writeString(home.resolve("ok.csv"), "a,b\nc,d\n");
        Path empty = Files.writeString(home.resolve("empty.csv"), "");
        Path big = home.resolve("big.csv");
        Files.write(big, new byte[(int) LifecycleCli.MAX_CSV_BYTES + 1]);
        Path latin = home.resolve("latin.csv");
        Files.write(latin, new byte[] {'a', (byte) 0xE9, 'b'});
        Path atLimit = home.resolve("limit.csv");
        Files.write(atLimit, "a".repeat((int) LifecycleCli.MAX_CSV_BYTES).getBytes(StandardCharsets.UTF_8));
        try (RecordingServer server = new RecordingServer(200, "{\"imported\":0}")) {
            NexusSessionCli cli = server.cli(home);
            int[] exit = new int[1];
            String[] out = RecordingServer.capture(() -> exit[0] = runQuietly(cli, "lifecycle-catalog-import", ok.toString()));
            assertEquals(2, exit[0]);
            assertTrue(out[0].contains("DRY RUN") && out[0].contains("8 bytes") && out[0].contains("2 lines"), out[0]);
            assertEquals(2, cli.run(new String[] {"lifecycle-catalog-import", empty.toString(), "--yes"}));
            assertEquals(2, cli.run(new String[] {"lifecycle-catalog-import", big.toString(), "--yes"}));
            assertEquals(2, cli.run(new String[] {"lifecycle-catalog-import", latin.toString(), "--yes"}));
            assertEquals(2, cli.run(new String[] {"lifecycle-catalog-import", home.resolve("missing.csv").toString(), "--yes"}));
            assertEquals(2, cli.run(new String[] {"lifecycle-catalog-import", "--yes"}));
            assertEquals(2, cli.run(new String[] {"lifecycle-catalog-import"}));
            assertTrue(server.seen.isEmpty());
            assertEquals(0, cli.run(new String[] {"lifecycle-catalog-import", atLimit.toString(), "--yes"}));
            assertEquals(1, server.seen.size());
        }
    }

    private static final String SHA = "0123456789abcdef".repeat(4);

    @Test
    void theAdvisoryReadAndTheFixRuleDecisionUseTheScreensRoutes(@TempDir Path home) throws Exception {
        try (RecordingServer server = new RecordingServer(200, "{\"advisory_id\":\"ADV-1\",\"state\":\"CONFIRMED\"}")) {
            NexusSessionCli cli = server.cli(home);
            assertEquals(0, cli.run(new String[] {"lifecycle-advisory", "ADV-1"}));
            assertEquals(0, cli.run(new String[] {"lifecycle-fix-rule", "ADV-1", "example_product", "R81.20", "90", SHA, "confirm", "--yes"}));
            assertEquals(0, cli.run(new String[] {"lifecycle-fix-rule", "ADV-1", "example_product", "R81.20", "90", SHA, "reject", "--yes"}));
            assertEquals(List.of("GET /api/v2/lifecycle/advisories/ADV-1", "POST /api/v2/lifecycle/advisories/ADV-1/fix-rule-decision",
                    "POST /api/v2/lifecycle/advisories/ADV-1/fix-rule-decision"), server.lines());
            assertEquals("csrf-9", server.seen.get(1).csrf());
            assertEquals("{\"product_key\":\"example_product\",\"train\":\"R81.20\",\"take\":90,\"line_sha256\":\"" + SHA + "\",\"decision\":\"CONFIRMED\"}", server.seen.get(1).body());
            assertTrue(server.seen.get(2).body().endsWith("\"decision\":\"REJECTED\"}"));
        }
    }

    @Test
    void aMalformedFixRuleCommandOrAMissingYesSendsNothing(@TempDir Path home) throws Exception {
        String[][] refused = {
            {"lifecycle-fix-rule", "ADV-1", "example_product", "R81.20", "90", SHA, "confirm"},
            {"lifecycle-fix-rule", "ADV-1", "example_product", "R81.20", "90", SHA.substring(1), "confirm", "--yes"},
            {"lifecycle-fix-rule", "ADV-1", "example_product", "R81.20", "90", SHA.toUpperCase(), "confirm", "--yes"},
            {"lifecycle-fix-rule", "ADV-1", "example_product", "R81.20", "ninety", SHA, "confirm", "--yes"},
            {"lifecycle-fix-rule", "ADV-1", "example_product", "R81.20", "-1", SHA, "confirm", "--yes"},
            {"lifecycle-fix-rule", "ADV-1", "example_product", "R81.20", "9.5", SHA, "confirm", "--yes"},
            {"lifecycle-fix-rule", "ADV-1", "example_product", "R81.20", "90", SHA, "maybe", "--yes"},
            {"lifecycle-fix-rule", "ADV-1", " ", "R81.20", "90", SHA, "confirm", "--yes"},
            {"lifecycle-fix-rule", "ADV-1", "example_product", "R81.20", "90", "confirm", "--yes"},
            {"lifecycle-fix-rule", "--yes"},
            {"lifecycle-advisory"},
            {"lifecycle-advisory", "a", "b"},
        };
        try (RecordingServer server = new RecordingServer(200, "{}")) {
            NexusSessionCli cli = server.cli(home);
            for (String[] args : refused) {
                assertEquals(2, cli.run(args), String.join(" ", args));
            }
            assertTrue(server.seen.isEmpty(), server.lines().toString());
        }
    }

    @Test
    void aStaleRuleIsPrintedAndTheExitCodeIsNonZero(@TempDir Path home) throws Exception {
        try (RecordingServer server = new RecordingServer(409, "{\"error\":\"FIX_RULE_STALE\"}")) {
            NexusSessionCli cli = server.cli(home);
            int[] exit = new int[1];
            String[] out = RecordingServer.capture(() -> exit[0] = runQuietly(cli, "lifecycle-fix-rule", "ADV-1", "example_product", "R81.20", "90", SHA, "confirm", "--yes"));
            assertEquals(1, exit[0]);
            assertTrue(out[1].contains("409") && out[1].contains("FIX_RULE_STALE"), out[1]);
        }
    }

    @Test
    void theUsageAndTheCommandTableNameEveryCommand() throws Exception {
        String usage = RecordingServer.usageText();
        String doc = RecordingServer.doc();
        assertTrue(usage.contains(LifecycleCli.SOURCES_USAGE) && usage.contains(LifecycleCli.ADVISORY_SOURCES_USAGE));
        assertTrue(usage.contains(LifecycleCli.VENDOR_PAGE_USAGE));
        for (String line : new String[] {LifecycleCli.CATALOG_USAGE, LifecycleCli.CATALOG_ADD_USAGE, LifecycleCli.CATALOG_SET_USAGE,
                LifecycleCli.CATALOG_DELETE_USAGE, LifecycleCli.CATALOG_IMPORT_USAGE, LifecycleCli.ADVISORY_USAGE, LifecycleCli.FIX_RULE_USAGE}) {
            assertTrue(usage.contains(line), line);
        }
        for (String command : new String[] {"lifecycle-sources", "lifecycle-advisory-sources", "lifecycle-vendor-page", "lifecycle-catalog",
                "lifecycle-catalog-add", "lifecycle-catalog-set", "lifecycle-catalog-delete", "lifecycle-catalog-import", "lifecycle-advisory <",
                "lifecycle-fix-rule"}) {
            assertTrue(doc.contains("`" + command), "NEXUS_CLI.md has a row for " + command);
        }
    }
}
