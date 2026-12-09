package com.securityexpert.nexus.ui2.cli;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Path;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** {@code device-add}, {@code device-confirm}, {@code device-onboarding-retry}: the same routes the screens call; every write needs {@code --yes}. */
class DeviceOnboardingCliTest {

    @Test
    void deviceAddSendsTheExactBodyAndTheCsrfHeader(@TempDir Path home) throws Exception {
        try (RecordingServer server = new RecordingServer(200, "{\"device_id\":\"d-1\",\"job_id\":\"j-1\",\"enrollment_state\":\"DRAFT\"}")) {
            NexusSessionCli cli = server.cli(home);
            String[][] out = new String[1][];
            int[] code = new int[1];
            out[0] = RecordingServer.capture(() -> {
                try {
                    code[0] = cli.run(new String[] {"device-add", "192.0.2.10", "FIREWALL", "CHECKPOINT", "cred-1", "--yes"});
                } catch (Exception e) {
                    throw new IllegalStateException(e);
                }
            });
            assertEquals(0, code[0]);
            assertEquals(1, server.seen.size());
            assertEquals("POST /api/v2/devices/add-single", server.seen.get(0).line());
            assertEquals("csrf-9", server.seen.get(0).csrf());
            assertEquals("{\"address\":\"192.0.2.10\",\"role\":\"FIREWALL\",\"vendor\":\"CHECKPOINT\",\"credential_reference_id\":\"cred-1\"}",
                    server.seen.get(0).body());
            assertTrue(out[0][0].contains("\"enrollment_state\":\"DRAFT\""));
        }
    }

    @Test
    void theExportPassphraseFieldIsSentOnlyWithTheFlagAndIsEscaped(@TempDir Path home) throws Exception {
        try (RecordingServer server = new RecordingServer(200, "{}")) {
            NexusSessionCli cli = server.cli(home);
            assertEquals(0, cli.run(new String[] {"device-add", "192.0.2.10", "R", "V", "c\"1", "--export-passphrase", "exp\\2", "--yes"}));
            assertEquals("{\"address\":\"192.0.2.10\",\"role\":\"R\",\"vendor\":\"V\",\"credential_reference_id\":\"c\\\"1\","
                    + "\"export_passphrase_credential_reference_id\":\"exp\\\\2\"}", server.seen.get(0).body());
        }
    }

    @Test
    void deviceAddMakesNoCallWithoutYesOrWithBadArguments(@TempDir Path home) throws Exception {
        try (RecordingServer server = new RecordingServer(200, "{}")) {
            NexusSessionCli cli = server.cli(home);
            assertEquals(2, cli.run(new String[] {"device-add", "192.0.2.10", "R", "V", "c"}));
            assertEquals(2, cli.run(new String[] {"device-add", "192.0.2.10", "R", "V", "--yes"}));
            assertEquals(2, cli.run(new String[] {"device-add", "192.0.2.10", "R", "V", "c", "extra", "--yes"}));
            assertEquals(2, cli.run(new String[] {"device-add", "192.0.2.10", "R", "V", "c", "--export-passphrase", "--yes"}));
            assertEquals(2, cli.run(new String[] {"device-add", "192.0.2.10", "R", "V", "c", "--export-passphrase", "e", "--export-passphrase", "f", "--yes"}));
            assertEquals(2, cli.run(new String[] {"device-add", "192.0.2.10", "", "V", "c", "--yes"}));
            assertTrue(server.seen.isEmpty());
        }
    }

    @Test
    void validationAndAdmissionRefusalsArePrintedWithTheirCodesAndExitOne(@TempDir Path home) throws Exception {
        try (RecordingServer server = new RecordingServer(422, "{\"error\":\"VALIDATION_FAILED\",\"reason_code\":\"UNKNOWN_VENDOR\"}")) {
            String[] out = new String[2];
            int[] code = new int[1];
            NexusSessionCli cli = server.cli(home);
            String[] captured = RecordingServer.capture(() -> {
                try {
                    code[0] = cli.run(new String[] {"device-add", "192.0.2.10", "R", "V", "c", "--yes"});
                } catch (Exception e) {
                    throw new IllegalStateException(e);
                }
            });
            assertEquals(1, code[0]);
            assertTrue(captured[1].contains("VALIDATION_FAILED") && captured[1].contains("UNKNOWN_VENDOR"));
            assertEquals("", captured[0]);
        }
        try (RecordingServer server = new RecordingServer(409, "{\"error\":\"ADMISSION_REFUSED\",\"code\":\"BUSY\",\"reason\":\"a job is running\"}")) {
            int[] code = new int[1];
            NexusSessionCli cli = server.cli(home);
            String[] captured = RecordingServer.capture(() -> {
                try {
                    code[0] = cli.run(new String[] {"device-confirm", "d-1", "--yes"});
                } catch (Exception e) {
                    throw new IllegalStateException(e);
                }
            });
            assertEquals(1, code[0]);
            assertTrue(captured[1].contains("ADMISSION_REFUSED") && captured[1].contains("BUSY"));
        }
    }

    @Test
    void confirmAndRetrySendAnEmptyBodyToTheRightPath(@TempDir Path home) throws Exception {
        try (RecordingServer server = new RecordingServer(200, "{\"admitted\":true}")) {
            NexusSessionCli cli = server.cli(home);
            assertEquals(0, cli.run(new String[] {"device-confirm", "d 1/x", "--yes"}));
            assertEquals(0, cli.run(new String[] {"device-onboarding-retry", "d-2", "--yes"}));
            assertEquals(java.util.List.of("POST /api/v2/devices/d%201%2Fx/confirm", "POST /api/v2/devices/d-2/onboarding/retry"), server.lines());
            assertEquals("", server.seen.get(0).body());
            assertEquals("", server.seen.get(1).body());
            assertEquals("csrf-9", server.seen.get(1).csrf());
        }
    }

    @Test
    void confirmAndRetryRefuseBeforeAnyCallWithoutYesOrWithExtraArguments(@TempDir Path home) throws Exception {
        try (RecordingServer server = new RecordingServer(200, "{}")) {
            NexusSessionCli cli = server.cli(home);
            for (String verb : new String[] {"device-confirm", "device-onboarding-retry"}) {
                assertEquals(2, cli.run(new String[] {verb, "d-1"}));
                assertEquals(2, cli.run(new String[] {verb, "--yes"}));
                assertEquals(2, cli.run(new String[] {verb, "d-1", "d-2", "--yes"}));
                assertEquals(2, cli.run(new String[] {verb, " ", "--yes"}));
            }
            assertTrue(server.seen.isEmpty());
        }
    }

    @Test
    void aStoppedFlowThatIsNotStoppedIsPrintedWithExitOne(@TempDir Path home) throws Exception {
        try (RecordingServer server = new RecordingServer(409, "{\"error\":\"NOT_STOPPED\"}")) {
            int[] code = new int[1];
            NexusSessionCli cli = server.cli(home);
            String[] captured = RecordingServer.capture(() -> {
                try {
                    code[0] = cli.run(new String[] {"device-onboarding-retry", "d-1", "--yes"});
                } catch (Exception e) {
                    throw new IllegalStateException(e);
                }
            });
            assertEquals(1, code[0]);
            assertTrue(captured[1].contains("NOT_STOPPED"));
        }
    }

    @Test
    void theUsageAndTheDocListTheVerbsAndTheirRole() throws Exception {
        String usage = RecordingServer.usageText();
        String doc = RecordingServer.doc();
        for (String verb : new String[] {DeviceOnboardingCli.USAGE_ADD, DeviceOnboardingCli.USAGE_CONFIRM, DeviceOnboardingCli.USAGE_RETRY}) {
            assertTrue(usage.contains(verb), verb);
            assertTrue(doc.contains("`" + verb.replace("|", "\\|") + "`"), verb);
        }
        assertTrue(usage.contains("onboarding_admin"));
    }
}
