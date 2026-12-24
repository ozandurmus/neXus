package com.securityexpert.nexus.ui2.service.accesspath;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.ServiceLoader;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.platform.CliCommand;

class TufinQueryCommandTest {

    private static final String LINE = "192.0.2.10 198.51.100.20 TCP 443";

    private final AccessPathServiceTest.Store store = new AccessPathServiceTest.Store();
    private final ByteArrayOutputStream out = new ByteArrayOutputStream();
    private final ByteArrayOutputStream err = new ByteArrayOutputStream();

    private int execute(String text, Duration wait) throws Exception {
        AccessPathService service = new AccessPathService(store, null, null);
        return new TufinQueryCommand().execute(store, service, "synthetic-operator", text, wait, time -> { },
                new PrintStream(out, true, StandardCharsets.UTF_8), new PrintStream(err, true, StandardCharsets.UTF_8));
    }

    private int execute() throws Exception {
        return execute(LINE, Duration.ofMinutes(1));
    }

    private String printed() {
        return out.toString(StandardCharsets.UTF_8);
    }

    private void assertNoConnectionDetail() {
        String all = printed() + err.toString(StandardCharsets.UTF_8);
        for (String secret : List.of("tufin.example", "cred-1", "credentialReference", "\"host\" : \"tufin")) {
            assertFalse(all.contains(secret), secret);
        }
    }

    @Test
    void theBootJarFindsTheCommand() {
        assertTrue(ServiceLoader.load(CliCommand.class).stream().map(ServiceLoader.Provider::get)
                .anyMatch(c -> c.name().equals("tufin-query")));
    }

    @Test
    void aCompleteRunPrintsSummaryAndRulesUnderTheNamedActor() throws Exception {
        store.unreadable = List.of();
        assertEquals(TufinQueryCommand.OK, execute());
        String json = printed();
        for (String expected : List.of("\"summary\"", "\"rules\"", "\"verdict\" : \"BLOCKED\"", "\"service\" : \"tcp:443\"",
                "FW-TANGO-04", "synthetic-rule-name", "192.0.2.10", "\"sourceMembers\"", "\"actor\" : \"synthetic-operator\"")) {
            assertTrue(json.contains(expected), expected);
        }
        assertEquals(List.of("cli:synthetic-operator"), store.actors);
        assertEquals(List.of("create", "run:TUFIN"), store.writes);
        assertNoConnectionDetail();
    }

    @Test
    void offNotSetUpAndRefusedLoginHaveTheirOwnExitCodes() throws Exception {
        store.enabled = false;
        assertEquals(TufinQueryCommand.OFF, execute());
        store.enabled = true;
        store.reference = null;
        assertEquals(TufinQueryCommand.NOT_SET_UP, execute());
        assertTrue(store.writes.isEmpty(), "nothing is queued for a connection that cannot be asked");
        store.reference = "cred-1";
        store.state = "FAILED";
        store.failure = "AUTH_REFUSED";
        store.failedPairs = 1;
        assertEquals(TufinQueryCommand.LOGIN_REFUSED, execute());
        assertNoConnectionDetail();
    }

    @Test
    void anUnreadableLineAFailedPairOrAnEndedWaitIsAPartialResult() throws Exception {
        assertEquals(TufinQueryCommand.PARTIAL, execute());
        assertTrue(err.toString(StandardCharsets.UTF_8).contains("unreadable input lines [4]"));
        store.unreadable = List.of();
        store.failedPairs = 1;
        assertEquals(TufinQueryCommand.PARTIAL, execute());
        store.failedPairs = 0;
        store.state = "RUNNING";
        assertEquals(TufinQueryCommand.PARTIAL, execute(LINE, Duration.ZERO));
        assertNoConnectionDetail();
    }

    @Test
    void theArgumentsAreCheckedAndTheHelpWarnsAboutRealNames() {
        PrintStream original = System.out;
        System.setOut(new PrintStream(out, true, StandardCharsets.UTF_8));
        try {
            assertEquals(TufinQueryCommand.OK, new TufinQueryCommand().run(new String[] {"tufin-query", "--help"}));
            assertEquals(TufinQueryCommand.USAGE, new TufinQueryCommand().run(new String[] {"tufin-query"}));
            assertEquals(TufinQueryCommand.USAGE,
                    new TufinQueryCommand().run(new String[] {"tufin-query", "--actor", "two words"}));
        } finally {
            System.setOut(original);
        }
        assertTrue(printed().contains("REAL") && printed().contains("out of the repository"));
    }
}
