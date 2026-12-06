package com.securityexpert.nexus.ui2.cli;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * {@code jobs-stats}, {@code jobs-facets} and {@code job-reconcile}: the Jobs screen calls as named commands on the same routes
 * (standing directive {@code cli_parity_for_every_ui_action}); the reconcile needs {@code --yes}; a malformed command sends
 * nothing (exit 2); the server's refusals map to exit 1 and 3.
 */
class JobsCliTest {

    private static final String[] STATE_WORDS = {"success", "failure", "still-unknown"};
    private static final String[] SERVER_WORDS = {"RECONCILED_SUCCESS", "RECONCILED_FAILURE", "RECONCILED_STILL_UNKNOWN"};

    @Test
    void statsAndFacetsMakeExactlyOneGetEachAndPrintTheBodyUnchanged(@TempDir Path home) throws Exception {
        String stats = "{\"total\":3,\"outcome_unknown\":1}";
        try (RecordingServer server = new RecordingServer(200, stats)) {
            NexusSessionCli cli = server.cli(home);
            String[] out;
            int[] exit = new int[2];
            out = RecordingServer.capture(() -> exit[0] = cli.run(new String[] {"jobs-stats"}));
            assertEquals(0, exit[0]);
            assertEquals(stats, out[0].strip());
            out = RecordingServer.capture(() -> exit[1] = cli.run(new String[] {"jobs-facets"}));
            assertEquals(0, exit[1]);
            assertEquals(stats, out[0].strip());
            assertEquals(List.of("GET /api/v2/jobs/stats", "GET /api/v2/jobs/facets"), server.lines());
            assertEquals("", server.seen.get(0).body());
        }
    }

    @Test
    void theReadCommandsTakeNoArguments(@TempDir Path home) throws Exception {
        try (RecordingServer server = new RecordingServer(200, "{}")) {
            NexusSessionCli cli = server.cli(home);
            assertEquals(2, cli.run(new String[] {"jobs-stats", "state=FAILED"}));
            assertEquals(2, cli.run(new String[] {"jobs-facets", "x"}));
            assertTrue(server.seen.isEmpty());
        }
    }

    @Test
    void reconcileWithYesPostsTheOutcomeAndEvidenceToTheJobsRoute(@TempDir Path home) throws Exception {
        for (int i = 0; i < STATE_WORDS.length; i++) {
            try (RecordingServer server = new RecordingServer(200, "{\"jobId\":\"job-1\",\"state\":\"RECONCILED\"}")) {
                NexusSessionCli cli = server.cli(home);
                String word = STATE_WORDS[i];
                int[] exit = new int[1];
                String[] out = RecordingServer.capture(() -> exit[0] = cli.run(
                        new String[] {"job-reconcile", "job-1", word, "Checked the object on FW-TANGO-04: present", "--yes"}));
                assertEquals(0, exit[0]);
                assertEquals(List.of("POST /api/v2/jobs/job-1/reconcile"), server.lines());
                assertEquals("csrf-9", server.seen.get(0).csrf());
                assertEquals("{\"outcome\":\"" + SERVER_WORDS[i] + "\",\"evidence\":\"Checked the object on FW-TANGO-04: present\"}",
                        server.seen.get(0).body());
                assertEquals("{\"jobId\":\"job-1\",\"state\":\"RECONCILED\"}", out[0].strip());
            }
        }
    }

    @Test
    void theJobIdIsUrlEncodedAndTheEvidenceIsSentAsTyped(@TempDir Path home) throws Exception {
        try (RecordingServer server = new RecordingServer(200, "{}")) {
            NexusSessionCli cli = server.cli(home);
            assertEquals(0, cli.run(new String[] {"job-reconcile", "job/1 x", "success", "  \"quoted\" line\nsecond  ", "--yes"}));
            assertEquals(List.of("POST /api/v2/jobs/job%2F1+x/reconcile"), server.lines());
            assertEquals("{\"outcome\":\"RECONCILED_SUCCESS\",\"evidence\":\"  \\\"quoted\\\" line\\nsecond  \"}", server.seen.get(0).body());
        }
    }

    @Test
    void reconcileWithoutYesPrintsWhatItWouldSendAndMakesNoCall(@TempDir Path home) throws Exception {
        try (RecordingServer server = new RecordingServer(200, "{}")) {
            NexusSessionCli cli = server.cli(home);
            int[] exit = new int[1];
            String[] out = RecordingServer.capture(() -> exit[0] = cli.run(new String[] {"job-reconcile", "job-1", "failure", "Verified absent"}));
            assertEquals(2, exit[0]);
            assertTrue(out[0].contains("DRY RUN"));
            assertTrue(out[0].contains("POST /api/v2/jobs/job-1/reconcile"));
            assertTrue(out[0].contains("RECONCILED_FAILURE") && out[0].contains("Verified absent"));
            assertTrue(!out[0].contains("csrf-9") && !out[0].contains("opaque-cookie"));
            assertTrue(server.seen.isEmpty());
        }
    }

    @Test
    void aMalformedReconcileSendsNothingAndExitsTwo(@TempDir Path home) throws Exception {
        try (RecordingServer server = new RecordingServer(200, "{}")) {
            NexusSessionCli cli = server.cli(home);
            assertEquals(2, cli.run(new String[] {"job-reconcile", "job-1", "success", "   ", "--yes"}));      // blank evidence
            assertEquals(2, cli.run(new String[] {"job-reconcile", "job-1", "success", "", "--yes"}));         // empty evidence
            assertEquals(2, cli.run(new String[] {"job-reconcile", "job-1", "success", "--yes"}));             // evidence missing
            assertEquals(2, cli.run(new String[] {"job-reconcile", "job-1", "unknown", "text", "--yes"}));     // outcome outside the three
            assertEquals(2, cli.run(new String[] {"job-reconcile", "job-1", "RECONCILED_SUCCESS", "text", "--yes"}));
            assertEquals(2, cli.run(new String[] {"job-reconcile", "job-1", "--yes"}));                        // outcome missing
            assertEquals(2, cli.run(new String[] {"job-reconcile", "--yes"}));                                  // job id missing
            assertEquals(2, cli.run(new String[] {"job-reconcile"}));
            assertEquals(2, cli.run(new String[] {"job-reconcile", " ", "success", "text", "--yes"}));         // blank job id
            assertEquals(2, cli.run(new String[] {"job-reconcile", "job-1", "success", "text", "more", "--yes"}));
            assertTrue(server.seen.isEmpty());
        }
    }

    @Test
    void serverRefusalsAreAnsweredAsTheyComeWithTheirExitCodes(@TempDir Path home) throws Exception {
        for (int[] pair : new int[][] {{400, 1}, {404, 1}, {409, 1}, {403, 3}, {401, 3}}) {
            try (RecordingServer server = new RecordingServer(pair[0], "{\"error\":\"JOB_NOT_OUTCOME_UNKNOWN\"}")) {
                NexusSessionCli cli = server.cli(home);
                int[] exit = new int[1];
                String[] out = RecordingServer.capture(() -> exit[0] = cli.run(new String[] {"job-reconcile", "job-1", "success", "evidence", "--yes"}));
                assertEquals(pair[1], exit[0]);
                assertTrue(out[1].contains("HTTP " + pair[0]) && out[1].contains("JOB_NOT_OUTCOME_UNKNOWN"), out[1]);
                assertEquals(1, server.seen.size());
            }
        }
    }

    @Test
    void theUsageAndTheCommandTableNameEveryCommand() throws Exception {
        String usage = RecordingServer.usageText();
        String doc = RecordingServer.doc();
        for (String text : new String[] {JobsCli.STATS_USAGE, JobsCli.FACETS_USAGE, JobsCli.RECONCILE_USAGE}) {
            assertTrue(usage.contains(text.split(" ")[0]), "printUsage lists " + text);
        }
        assertTrue(usage.contains(JobsCli.RECONCILE_USAGE));
        for (String command : new String[] {"jobs-stats", "jobs-facets", "job-reconcile"}) {
            assertTrue(doc.contains("`" + command), "NEXUS_CLI.md has a row for " + command);
        }
    }
}
