package com.securityexpert.nexus.ui2.worker.transport.ssh;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.time.Duration;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.testsupport.TestTimeouts;

/**
 * A large answer arriving in small pieces (a Panorama's text configuration, about 1.3 KB per poll): the read loop's own
 * work must stay far below the read limit, and a read that does not finish reports its counters. Synthetic text only.
 */
class InteractiveShellLargeReadTest {
    private static final String PROMPT = "admin@pano-tango-04(primary-active)>";
    private static final String COMMAND = "show config running";

    /**
     * A guard against per-piece work that grows with the whole answer: about 3 900 pieces of a 5 MB answer finish in a
     * few seconds, work over everything received so far would not. Without an echo the prompt counts after the grace.
     */
    @Test
    void aFiveMegabyteEchoedAnswerInSmallPiecesIsReadWholeInSeconds() {
        readsFiveMegabytesWhole(true);
    }

    @Test
    void aFiveMegabyteAnswerWithoutAnEchoIsReadWholeInSeconds() {
        readsFiveMegabytesWhole(false);
    }

    private static void readsFiveMegabytesWhole(boolean echo) {
        StringBuilder body = new StringBuilder(5_100_000);
        for (int i = 0; body.length() < 5_000_000; i++) {
            body.append("    description synthetic-object-").append(i).append(";\r\n");
        }
        var in = new Pieces(((echo ? COMMAND + "\r\n" : "") + body + PROMPT + " ").getBytes(StandardCharsets.UTF_8));

        var result = assertTimeoutPreemptively(TestTimeouts.scaled(Duration.ofSeconds(30)), () -> new InteractiveShellSession(
                in, new ByteArrayOutputStream(), PROMPT).runForResult(COMMAND, 60_000));

        assertEquals(InteractiveShellSession.Result.Kind.OUTPUT, result.kind());
        assertEquals(body.toString().replace("\r\n", "\n").strip(), result.text());
    }

    @Test
    void aReadThatDoesNotFinishCountsWhatArrivedAndThatTheCommandWasEchoed() {
        countsAnUnfinishedRead(true);
    }

    @Test
    void aReadThatDoesNotFinishSaysWhenTheCommandWasNeverEchoed() {
        countsAnUnfinishedRead(false);
    }

    private static void countsAnUnfinishedRead(boolean echo) {
        byte[] partial = ((echo ? COMMAND + "\r\n" : "") + "config {\r\n  section {\r\n").getBytes(StandardCharsets.UTF_8);

        var result = new InteractiveShellSession(new Pieces(partial), new ByteArrayOutputStream(), PROMPT)
                .runForResult(COMMAND, 1000);

        assertEquals(InteractiveShellSession.Result.Kind.TIMED_OUT, result.kind());
        assertEquals(partial.length, result.bytes());
        assertEquals(echo, result.echoSeen());
        assertTrue(result.firstByteMs() >= 0 && result.firstByteMs() < 1000);
    }

    @Test
    void onlyTheServerToClientCipherAndMacNamesAreKeptFromTheSshLibraryLog() {
        var negotiated = new NegotiatedAlgorithms();
        negotiated.log(com.jcraft.jsch.Logger.INFO, "Connecting to 192.0.2.10 port 22");
        negotiated.log(com.jcraft.jsch.Logger.INFO, "kex: client->server cipher: aes256-ctr MAC: hmac-sha1 compression: none");
        assertEquals("unknown", negotiated.cipher());

        negotiated.log(com.jcraft.jsch.Logger.INFO,
                "kex: server->client cipher: aes128-gcm@openssh.com MAC: <implicit> compression: none");
        assertEquals("aes128-gcm", negotiated.cipher());
        assertEquals("implicit", negotiated.mac());

        negotiated.log(com.jcraft.jsch.Logger.INFO,
                "kex: server->client cipher: aes128-ctr MAC: hmac-sha2-256-etm@openssh.com compression: none");
        assertEquals("aes128-ctr", negotiated.cipher());
        assertEquals("hmac-sha2-256-etm", negotiated.mac());
    }

    /**
     * About 1.3 KB per poll: after each piece, available() answers 0 once, so the loop processes every piece alone. The
     * very first poll answers 0 too: it is the drain before the command is sent, which must not eat the answer.
     */
    private static final class Pieces extends InputStream {
        private final byte[] data;
        private int at;
        private boolean pause = true;

        Pieces(byte[] data) {
            this.data = data;
        }

        @Override
        public int available() {
            if (pause) {
                pause = false;
                return 0;
            }
            return Math.min(1300, data.length - at);
        }

        @Override
        public int read() {
            return at < data.length ? data[at++] & 0xff : -1;
        }

        @Override
        public int read(byte[] b, int off, int len) {
            if (at >= data.length) return -1;
            int n = Math.min(Math.min(1300, len), data.length - at);
            System.arraycopy(data, at, b, off, n);
            at += n;
            pause = true;
            return n;
        }
    }
}
