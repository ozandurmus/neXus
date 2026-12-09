package com.securityexpert.nexus.ui2.cli;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Path;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** {@code discovery-run}, {@code discovery-run-read}, {@code discovery-import}: the Add device discovery calls as commands. */
class DiscoveryCliTest {

    private static final String RUN = "{\"run_id\":\"run-1\",\"vendor\":\"fortigate\",\"state\":\"FINISHED\",\"job_id\":\"job-1\","
            + "\"outcome_summary\":{\"candidates\":2},\"candidates\":["
            + "{\"candidate_id\":\"cand-1\",\"kind\":\"firewall\",\"importable\":true,\"display_name\":\"FW-TANGO-04\","
            + "\"own_address\":\"192.0.2.10\",\"management_address\":\"192.0.2.10\",\"cluster_reference\":null,\"parent_candidate_id\":null,"
            + "\"model\":\"M1\",\"software_version\":\"7.4\",\"connection_state\":null,\"import_outcome\":null,"
            + "\"registry_state\":\"new\",\"existing_device_id\":null},"
            + "{\"candidate_id\":\"cand-2\",\"kind\":\"firewall\",\"importable\":false,\"display_name\":\"FW-JULIET-06\","
            + "\"registry_state\":\"already_imported\",\"existing_device_id\":\"dev-9\"}]}";

    @Test
    void runSendsTheExactBodyAndTheCsrfHeaderAndPrintsTheIds(@TempDir Path home) throws Exception {
        try (RecordingServer server = new RecordingServer(202, "{\"run_id\":\"run-1\",\"job_id\":\"job-1\"}")) {
            NexusSessionCli cli = cliOf(server, home);
            String[] out = RecordingServer.capture(() -> assertEquals(0,
                    run(cli, "discovery-run", "192.0.2.10", "fortigate", "cred \"1\"", "--yes")));
            assertEquals(List.of("POST /discovery/runs"), server.lines());
            assertEquals("csrf-9", server.seen.get(0).csrf());
            assertEquals("{\"management_address\":\"192.0.2.10\",\"vendor\":\"fortigate\",\"credential_reference_id\":\"cred \\\"1\\\"\"}",
                    server.seen.get(0).body());
            assertTrue(out[0].contains("run-1") && out[0].contains("job-1"));
        }
    }

    @Test
    void runWithoutYesOrWithAWrongArgumentCountMakesNoCall(@TempDir Path home) throws Exception {
        try (RecordingServer server = new RecordingServer(202, "{}")) {
            NexusSessionCli cli = cliOf(server, home);
            RecordingServer.capture(() -> {
                assertEquals(2, run(cli, "discovery-run", "192.0.2.10", "fortigate", "c1"));
                assertEquals(2, run(cli, "discovery-run", "192.0.2.10", "fortigate", "--yes"));
                assertEquals(2, run(cli, "discovery-run", "192.0.2.10", "fortigate", "c1", "extra", "--yes"));
                assertEquals(2, run(cli, "discovery-run", "192.0.2.10", "", "c1", "--yes"));
            });
            assertTrue(server.seen.isEmpty());
        }
    }

    @Test
    void aValidationRefusalAndAnAdmissionRefusalArePrintedWithExitOne(@TempDir Path home) throws Exception {
        try (RecordingServer server = new RecordingServer(422, "{\"error\":\"VALIDATION_FAILED\",\"reason_code\":\"VENDOR_UNSUPPORTED\"}")) {
            String[] out = RecordingServer.capture(() -> assertEquals(1,
                    run(cliOf(server, home), "discovery-run", "192.0.2.10", "nosuch", "c1", "--yes")));
            assertTrue(out[1].contains("422") && out[1].contains("VENDOR_UNSUPPORTED"));
        }
        try (RecordingServer server = new RecordingServer(409,
                "{\"error\":\"ADMISSION_REFUSED\",\"code\":\"JOB_WINDOW_CLOSED\",\"reason\":\"outside the job window\"}")) {
            String[] out = RecordingServer.capture(() -> assertEquals(1,
                    run(cliOf(server, home), "discovery-run", "192.0.2.10", "fortigate", "c1", "--yes")));
            assertTrue(out[1].contains("409") && out[1].contains("JOB_WINDOW_CLOSED") && out[1].contains("outside the job window"));
        }
    }

    @Test
    void anAcceptedAnswerWithoutARunIdIsNotReportedAsSuccess(@TempDir Path home) throws Exception {
        try (RecordingServer server = new RecordingServer(202, "not json")) {
            String[] out = RecordingServer.capture(() -> assertEquals(1,
                    run(cliOf(server, home), "discovery-run", "192.0.2.10", "fortigate", "c1", "--yes")));
            assertTrue(out[1].contains("could not be read"));
        }
    }

    @Test
    void readPrintsTheHeaderAndOneLinePerCandidate(@TempDir Path home) throws Exception {
        try (RecordingServer server = new RecordingServer(200, RUN)) {
            String[] out = RecordingServer.capture(() -> assertEquals(0, run(cliOf(server, home), "discovery-run-read", "run 1")));
            assertEquals(List.of("GET /discovery/runs/run%201"), server.lines());
            String[] lines = out[0].strip().split("\n");
            assertEquals(4, lines.length);
            assertTrue(lines[0].contains("run run-1") && lines[0].contains("state=FINISHED") && lines[0].contains("2 candidates"));
            assertTrue(lines[1].startsWith("outcome_summary:") && lines[1].contains("candidates=2"));
            assertTrue(lines[2].startsWith("cand-1") && lines[2].contains("kind=firewall") && lines[2].contains("registry_state=new")
                    && lines[2].contains("display_name=FW-TANGO-04") && lines[2].contains("own_address=192.0.2.10"));
            assertFalse(lines[2].contains("cluster_reference"));
            assertTrue(lines[3].startsWith("cand-2") && lines[3].contains("registry_state=already_imported")
                    && lines[3].contains("existing_device_id=dev-9"));
        }
    }

    @Test
    void aReplayViewerSeesTheWithheldSentenceNotZeroCandidates(@TempDir Path home) throws Exception {
        try (RecordingServer server = new RecordingServer(200, "{\"run_id\":\"run-1\",\"vendor\":\"fortigate\",\"state\":\"FINISHED\","
                + "\"job_id\":\"job-1\",\"outcome_summary\":{},\"candidate_count\":3,\"candidates\":[],\"candidates_withheld\":true}")) {
            String[] out = RecordingServer.capture(() -> assertEquals(0, run(cliOf(server, home), "discovery-run-read", "run-1")));
            assertTrue(out[0].contains("candidates withheld for this role") && out[0].contains("3"));
            assertFalse(out[0].contains("0 candidates"));
            assertEquals(1, out[0].strip().split("\n").length);
        }
    }

    @Test
    void aRunningRunIsShownAsItsState(@TempDir Path home) throws Exception {
        try (RecordingServer server = new RecordingServer(200, "{\"run_id\":\"run-1\",\"vendor\":\"fortigate\",\"state\":\"RUNNING\","
                + "\"job_id\":\"job-1\",\"outcome_summary\":{},\"candidates\":[]}")) {
            String[] out = RecordingServer.capture(() -> assertEquals(0, run(cliOf(server, home), "discovery-run-read", "run-1")));
            assertTrue(out[0].contains("state=RUNNING") && out[0].contains("not listed yet"));
            assertFalse(out[0].contains("0 candidates"));
        }
    }

    @Test
    void aMissingRunIsPrintedWithExitOneAndAnUnreadableAnswerIsNeverSuccess(@TempDir Path home) throws Exception {
        try (RecordingServer server = new RecordingServer(404, "{\"error\":\"NOT_FOUND\"}")) {
            String[] out = RecordingServer.capture(() -> assertEquals(1, run(cliOf(server, home), "discovery-run-read", "nope")));
            assertTrue(out[1].contains("404") && out[1].contains("NOT_FOUND"));
        }
        try (RecordingServer server = new RecordingServer(200, "")) {
            String[] out = RecordingServer.capture(() -> assertEquals(1, run(cliOf(server, home), "discovery-run-read", "run-1")));
            assertTrue(out[1].contains("could not be read"));
        }
        try (RecordingServer server = new RecordingServer(200, "{\"run_id\":\"run-1\",\"vendor\":\"fortigate\",\"state\":\"FINISHED\"}")) {
            RecordingServer.capture(() -> assertEquals(1, run(cliOf(server, home), "discovery-run-read", "run-1")));
        }
    }

    @Test
    void importSendsAnArrayOmitsAbsentCredentialsAndCountsOutcomes(@TempDir Path home) throws Exception {
        String answer = "{\"results\":[{\"candidate_id\":\"cand-1\",\"outcome\":\"new\",\"device_id\":\"dev-1\",\"job_id\":\"job-2\",\"reason\":null},"
                + "{\"candidate_id\":\"cand-2\",\"outcome\":\"already_imported\",\"device_id\":\"dev-9\",\"job_id\":null,\"reason\":null}]}";
        try (RecordingServer server = new RecordingServer(200, answer)) {
            String[] out = RecordingServer.capture(() -> assertEquals(0,
                    run(cliOf(server, home), "discovery-import", "run-1", "cand-1,cand-2", "--yes")));
            assertEquals(List.of("POST /discovery/runs/run-1/import"), server.lines());
            assertEquals("csrf-9", server.seen.get(0).csrf());
            assertEquals("{\"candidate_ids\":[\"cand-1\",\"cand-2\"]}", server.seen.get(0).body());
            assertTrue(out[0].contains("cand-1  outcome=new  device=dev-1  job=job-2  reason=-"));
            assertTrue(out[0].contains("cand-2  outcome=already_imported  device=dev-9"));
            assertTrue(out[0].contains("new: 1") && out[0].contains("already_imported: 1") && out[0].contains("refused: 0"));
        }
    }

    @Test
    void importSendsTheCredentialReferencesWhenGiven(@TempDir Path home) throws Exception {
        try (RecordingServer server = new RecordingServer(200,
                "{\"results\":[{\"candidate_id\":\"cand-1\",\"outcome\":\"new\",\"device_id\":\"dev-1\",\"job_id\":null,\"reason\":null}]}")) {
            RecordingServer.capture(() -> assertEquals(0, run(cliOf(server, home), "discovery-import", "run-1", "cand-1",
                    "--credential", "cred-a", "--export-passphrase", "cred-b", "--yes")));
            assertEquals("{\"candidate_ids\":[\"cand-1\"],\"credential_reference_id\":\"cred-a\","
                    + "\"export_passphrase_credential_reference_id\":\"cred-b\"}", server.seen.get(0).body());
        }
    }

    @Test
    void aRefusedOrConflictingResultExitsNonZero(@TempDir Path home) throws Exception {
        try (RecordingServer server = new RecordingServer(200,
                "{\"results\":[{\"candidate_id\":\"cand-1\",\"outcome\":\"refused\",\"device_id\":null,\"job_id\":null,\"reason\":\"CREDENTIAL_MISSING\"}]}")) {
            String[] out = RecordingServer.capture(() -> assertEquals(1,
                    run(cliOf(server, home), "discovery-import", "run-1", "cand-1", "--yes")));
            assertTrue(out[0].contains("outcome=refused") && out[0].contains("reason=CREDENTIAL_MISSING") && out[0].contains("refused: 1"));
        }
        try (RecordingServer server = new RecordingServer(200,
                "{\"results\":[{\"candidate_id\":\"cand-1\",\"outcome\":\"conflicting\",\"device_id\":\"dev-2\",\"job_id\":null,\"reason\":null}]}")) {
            RecordingServer.capture(() -> assertEquals(1, run(cliOf(server, home), "discovery-import", "run-1", "cand-1", "--yes")));
        }
    }

    @Test
    void importRefusesBeforeAnyCallAndPrintsServerRefusals(@TempDir Path home) throws Exception {
        try (RecordingServer server = new RecordingServer(409, "{\"error\":\"RUN_NOT_FINISHED\"}")) {
            NexusSessionCli cli = cliOf(server, home);
            RecordingServer.capture(() -> {
                assertEquals(2, run(cli, "discovery-import", "run-1", "cand-1"));
                assertEquals(2, run(cli, "discovery-import", "run-1", "--yes"));
                assertEquals(2, run(cli, "discovery-import", "run-1", "cand-1,,cand-2", "--yes"));
                assertEquals(2, run(cli, "discovery-import", "run-1", "cand-1,", "--yes"));
                assertEquals(2, run(cli, "discovery-import", "run-1", "cand-1", "--credential", "--yes"));
            });
            assertTrue(server.seen.isEmpty());
            String[] out = RecordingServer.capture(() -> assertEquals(1, run(cli, "discovery-import", "run-1", "cand-1", "--yes")));
            assertTrue(out[1].contains("409") && out[1].contains("RUN_NOT_FINISHED"));
        }
    }

    @Test
    void theUsageAndTheDocListTheCommands() throws Exception {
        String usage = RecordingServer.usageText();
        assertTrue(usage.contains(DiscoveryCli.USAGE_RUN) && usage.contains(DiscoveryCli.USAGE_READ) && usage.contains(DiscoveryCli.USAGE_IMPORT));
        String doc = RecordingServer.doc();
        assertTrue(doc.contains("`" + DiscoveryCli.USAGE_RUN + "`") && doc.contains("`" + DiscoveryCli.USAGE_READ + "`")
                && doc.contains("`" + DiscoveryCli.USAGE_IMPORT + "`"));
    }

    private static NexusSessionCli cliOf(RecordingServer server, Path home) {
        try {
            return server.cli(home);
        } catch (Exception e) {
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
}
