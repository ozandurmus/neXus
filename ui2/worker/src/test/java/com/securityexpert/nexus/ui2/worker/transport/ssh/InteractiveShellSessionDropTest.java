package com.securityexpert.nexus.ui2.worker.transport.ssh;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTimeout;

import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.concurrent.atomic.AtomicBoolean;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.testsupport.TestTimeouts;

class InteractiveShellSessionDropTest {

    private static final String PROMPT = "FGT-TANGO-04 #";

    /** Serves the scripted text once, after the command's newline was written. */
    private static final class Script extends InputStream {
        private final byte[] data;
        private int pos;
        volatile boolean released;
        Script(String text) { data = text.getBytes(StandardCharsets.UTF_8); }
        /** An output stream that releases the script once the command is written. */
        OutputStream out() {
            return new OutputStream() {
                @Override public void write(int b) { if (b == '\n') released = true; }
            };
        }
        @Override public int available() { return released ? data.length - pos : 0; }
        @Override public int read() { return pos < data.length ? data[pos++] : -1; }
        @Override public int read(byte[] b, int off, int len) {
            if (pos >= data.length) return -1;
            int n = Math.min(len, data.length - pos);
            System.arraycopy(data, pos, b, off, n);
            pos += n;
            return n;
        }
    }

    @Test
    void channelClosedAfterTheWriteIsReportedAtOnceNotAsATimeout() {
        var gone = new AtomicBoolean(true);
        assertTimeout(TestTimeouts.scaled(Duration.ofSeconds(3)), () -> {
            var script = new Script("");
            var result = new InteractiveShellSession(script, script.out(), PROMPT, gone::get)
                    .runForResult("execute ha failover set 1", 30_000);
            assertEquals(InteractiveShellSession.Result.Kind.CHANNEL_CLOSED, result.kind());
        });
    }

    @Test
    void confirmationQuestionWithoutACliPromptIsReportedAndNotAnswered() {
        for (String question : new String[] {"Do you want to continue? (y/n)", "Proceed [y/n]", "Do you want to continue?"}) {
            var written = new StringBuilder();
            var script = new Script("execute ha failover set 1\r\n" + question);
            var out = new OutputStream() {
                @Override public void write(int b) { written.append((char) b); if (b == 10) script.released = true; }
            };
            assertTimeout(TestTimeouts.scaled(Duration.ofSeconds(10)), () -> {
                var result = new InteractiveShellSession(script, out, PROMPT)
                        .runForResult("execute ha failover set 1", 30_000);
                assertEquals(InteractiveShellSession.Result.Kind.PROMPT_PENDING, result.kind());
            });
            assertEquals("execute ha failover set 1\n", written.toString());
        }
    }

    @Test
    void normalOutputIsUnchanged() {
        var script = new Script("get system status\r\nVersion: x\r\n" + PROMPT);
        var result = new InteractiveShellSession(script, script.out(), PROMPT, () -> false).runForResult("get system status", 5000);
        assertEquals(InteractiveShellSession.Result.Kind.OUTPUT, result.kind());
        assertEquals("Version: x", result.text());
    }

    @Test
    void outputBufferedBeforeTheDropIsStillRead() {
        var script = new Script("get system status\r\nVersion: x\r\n" + PROMPT);
        var result = new InteractiveShellSession(script, script.out(), PROMPT, () -> true).runForResult("get system status", 5000);
        assertEquals(InteractiveShellSession.Result.Kind.OUTPUT, result.kind());
    }
}
