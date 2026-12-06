package com.securityexpert.nexus.ui2.cli;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** {@code log-pipeline}: the Log detection pipeline panel's one GET as a named command (standing directive {@code cli_parity_for_every_ui_action}). */
class LogPipelineCliTest {

    @Test
    void makesExactlyTheScreensGetAndPrintsTheBodyUnchanged(@TempDir Path home) throws Exception {
        String body = "{\"stages\":[{\"name\":\"collected\",\"lines\":12}]}";
        try (RecordingServer server = new RecordingServer(200, body)) {
            NexusSessionCli cli = server.cli(home);
            int[] exit = new int[1];
            String[] out = RecordingServer.capture(() -> exit[0] = cli.run(new String[] {"log-pipeline"}));
            assertEquals(0, exit[0]);
            assertEquals(body, out[0].strip());
            assertEquals(List.of("GET /api/v2/log-findings/pipeline"), server.lines());
        }
    }

    @Test
    void anArgumentSendsNothingAndAServerRefusalKeepsItsExitCode(@TempDir Path home) throws Exception {
        try (RecordingServer server = new RecordingServer(403, "{\"error\":\"FORBIDDEN\"}")) {
            NexusSessionCli cli = server.cli(home);
            assertEquals(2, cli.run(new String[] {"log-pipeline", "FW-TANGO-04"}));
            assertTrue(server.seen.isEmpty());
            assertEquals(3, cli.run(new String[] {"log-pipeline"}));
            assertEquals(1, server.seen.size());
        }
    }

    @Test
    void theUsageAndTheCommandTableNameTheCommand() throws Exception {
        assertTrue(RecordingServer.usageText().contains(LogPipelineCli.USAGE));
        assertTrue(RecordingServer.doc().contains("`log-pipeline`"), "NEXUS_CLI.md has a row for log-pipeline");
    }
}
