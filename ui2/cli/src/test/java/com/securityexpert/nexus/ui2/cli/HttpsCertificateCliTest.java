package com.securityexpert.nexus.ui2.cli;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Path;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** {@code https-cert}, {@code https-cert-accept}, {@code https-cert-strict}: the HTTPS certificate panel as commands. */
class HttpsCertificateCliTest {

    private static final String CHANGED = "{\"available\":true,\"strict\":false,\"certificate_changed\":true,\"can_accept\":true,\"can_set_strict\":false,"
            + "\"certificates\":[{\"trust_entry_id\":\"te-1\",\"status\":\"ACTIVE\",\"fingerprint_sha256\":\"AA:BB\",\"subject_cn\":\"fw-tango-04.example.test\","
            + "\"issuer_cn\":\"Test CA\",\"not_after\":\"2027-01-01T00:00:00Z\"},"
            + "{\"trust_entry_id\":\"te-2\",\"status\":\"PENDING\",\"fingerprint_sha256\":\"CC:DD\",\"subject_cn\":\"\",\"issuer_cn\":\"Test CA 2\","
            + "\"not_after\":\"2028-01-01T00:00:00Z\"}]}";

    private static String[] run(NexusSessionCli cli, int[] code, String... args) {
        return RecordingServer.capture(() -> {
            try {
                code[0] = cli.run(args);
            } catch (Exception e) {
                throw new IllegalStateException(e);
            }
        });
    }

    @Test
    void aChangedCertificateIsPrintedWithItsPendingEntry(@TempDir Path home) throws Exception {
        try (RecordingServer server = new RecordingServer(200, CHANGED)) {
            int[] code = new int[1];
            String[] out = run(server.cli(home), code, "https-cert", "d-1");
            assertEquals(0, code[0]);
            assertEquals(java.util.List.of("GET /api/v2/devices/d-1/https-certificate"), server.lines());
            assertTrue(out[0].contains("strict: false"));
            assertTrue(out[0].contains("certificate_changed: true"));
            assertTrue(out[0].contains("can_accept: true  can_set_strict: false"));
            assertTrue(out[0].contains("te-1  ACTIVE  sha256=AA:BB  subject=fw-tango-04.example.test  issuer=Test CA  not_after=2027-01-01T00:00:00Z"));
            assertTrue(out[0].contains("te-2  PENDING  sha256=CC:DD  subject=  issuer=Test CA 2  not_after=2028-01-01T00:00:00Z"));
        }
    }

    @Test
    void anUnavailableEndpointIsTheNoEndpointSentenceNeverAnEmptyList(@TempDir Path home) throws Exception {
        try (RecordingServer server = new RecordingServer(200, "{\"available\":false}")) {
            int[] code = new int[1];
            String[] out = run(server.cli(home), code, "https-cert", "d-1");
            assertEquals(0, code[0]);
            assertEquals(HttpsCertificateCli.NO_ENDPOINT + System.lineSeparator(), out[0]);
            assertFalse(out[0].contains("certificates"));
        }
    }

    @Test
    void anUnreadableAnswerIsAnErrorNotAnEmptyResult(@TempDir Path home) throws Exception {
        for (String answer : new String[] {"<html>proxy</html>", "", "{\"available\":true,\"strict\":false}", "[1,2]",
                "{\"available\":true,\"strict\":false,\"certificate_changed\":false,\"certificates\":[1]}", "{\"available\":\"yes\"}"}) {
            try (RecordingServer server = new RecordingServer(200, answer)) {
                int[] code = new int[1];
                String[] out = run(server.cli(home), code, "https-cert", "d-1");
                assertEquals(1, code[0], answer);
                assertEquals("", out[0], answer);
                assertTrue(out[1].contains("could not be read"), answer);
            }
        }
    }

    @Test
    void aServerRefusalOnTheReadIsPrintedWithExitOne(@TempDir Path home) throws Exception {
        try (RecordingServer server = new RecordingServer(404, "{\"error\":\"NOT_FOUND\"}")) {
            int[] code = new int[1];
            String[] out = run(server.cli(home), code, "https-cert", "d-1");
            assertEquals(1, code[0]);
            assertTrue(out[1].contains("NOT_FOUND"));
        }
    }

    @Test
    void acceptWithoutThePhraseOrYesMakesNoCall(@TempDir Path home) throws Exception {
        try (RecordingServer server = new RecordingServer(200, "{\"accepted\":true}")) {
            NexusSessionCli cli = server.cli(home);
            assertEquals(2, cli.run(new String[] {"https-cert-accept", "d-1", "te-2", "--yes"}));
            assertEquals(2, cli.run(new String[] {"https-cert-accept", "d-1", "te-2", "accept new certificate", "--yes"}));
            assertEquals(2, cli.run(new String[] {"https-cert-accept", "d-1", "te-2", HttpsCertificateCli.PHRASE}));
            assertEquals(2, cli.run(new String[] {"https-cert-accept", "d-1", HttpsCertificateCli.PHRASE, "--yes"}));
            assertEquals(2, cli.run(new String[] {"https-cert-accept", "d-1", " ", HttpsCertificateCli.PHRASE, "--yes"}));
            assertTrue(server.seen.isEmpty());
        }
    }

    @Test
    void acceptWithThePhraseSendsTheTrustEntryId(@TempDir Path home) throws Exception {
        try (RecordingServer server = new RecordingServer(200, "{\"accepted\":true}")) {
            int[] code = new int[1];
            String[] out = run(server.cli(home), code, "https-cert-accept", "d-1", "te-\"2", HttpsCertificateCli.PHRASE, "--yes");
            assertEquals(0, code[0]);
            assertEquals(java.util.List.of("POST /api/v2/devices/d-1/https-certificate/accept"), server.lines());
            assertEquals("{\"trustEntryId\":\"te-\\\"2\"}", server.seen.get(0).body());
            assertEquals("csrf-9", server.seen.get(0).csrf());
            assertTrue(out[0].contains("\"accepted\":true"));
        }
    }

    @Test
    void aChangedPendingCertificateIsPrintedWithTheServersWordsAndExitOne(@TempDir Path home) throws Exception {
        try (RecordingServer server = new RecordingServer(409, "{\"error\":\"PENDING_CERTIFICATE_CHANGED\"}")) {
            int[] code = new int[1];
            String[] out = run(server.cli(home), code, "https-cert-accept", "d-1", "te-2", HttpsCertificateCli.PHRASE, "--yes");
            assertEquals(1, code[0]);
            assertEquals("", out[0]);
            assertTrue(out[1].contains("PENDING_CERTIFICATE_CHANGED"));
        }
    }

    @Test
    void strictRefusesAnyWordButOnOrOffBeforeAnyCall(@TempDir Path home) throws Exception {
        try (RecordingServer server = new RecordingServer(200, "{\"strict\":true}")) {
            NexusSessionCli cli = server.cli(home);
            assertEquals(2, cli.run(new String[] {"https-cert-strict", "d-1", "true", "--yes"}));
            assertEquals(2, cli.run(new String[] {"https-cert-strict", "d-1", "ON", "--yes"}));
            assertEquals(2, cli.run(new String[] {"https-cert-strict", "d-1", "on"}));
            assertEquals(2, cli.run(new String[] {"https-cert-strict", "d-1", "--yes"}));
            assertTrue(server.seen.isEmpty());
        }
    }

    @Test
    void strictSendsTheBoolean(@TempDir Path home) throws Exception {
        try (RecordingServer server = new RecordingServer(200, "{\"strict\":true}")) {
            NexusSessionCli cli = server.cli(home);
            assertEquals(0, cli.run(new String[] {"https-cert-strict", "d-1", "on", "--yes"}));
            assertEquals(0, cli.run(new String[] {"https-cert-strict", "d-1", "off", "--yes"}));
            assertEquals(java.util.List.of("PUT /api/v2/devices/d-1/https-certificate/strict", "PUT /api/v2/devices/d-1/https-certificate/strict"),
                    server.lines());
            assertEquals("{\"strict\":true}", server.seen.get(0).body());
            assertEquals("{\"strict\":false}", server.seen.get(1).body());
            assertEquals("csrf-9", server.seen.get(0).csrf());
        }
    }

    @Test
    void theUsageAndTheDocListTheVerbsAndTheirRole() throws Exception {
        String usage = RecordingServer.usageText();
        String doc = RecordingServer.doc();
        for (String verb : new String[] {HttpsCertificateCli.USAGE_READ, HttpsCertificateCli.USAGE_ACCEPT, HttpsCertificateCli.USAGE_STRICT}) {
            assertTrue(usage.contains(verb), verb);
            assertTrue(doc.contains("`" + verb.replace("|", "\\|") + "`"), verb);
        }
        assertTrue(usage.contains("security_admin"));
        assertTrue(usage.contains(HttpsCertificateCli.PHRASE));
    }
}
