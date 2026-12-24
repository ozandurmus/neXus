package com.securityexpert.nexus.ui2.worker.diagnostic;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.mockito.ArgumentMatchers.any;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayDeque;
import java.util.Deque;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.jobs.diagnostic.F5BigIpSshMeasurement.Row;
import com.securityexpert.nexus.ui2.jobs.transport.DeviceTransport;
import com.securityexpert.nexus.ui2.jobs.transport.ShellChannel;
import com.securityexpert.nexus.ui2.jobs.transport.TransportSession;

/** The two endings a device test would need the full row timeout or 16 MiB for: timeout and over limit. */
class F5TmshShellTest {
    private static final String PROMPT = "synthetic@(FW-TANGO-04)(tmos)# ";

    /** A channel that prints the prompt for the empty line, and for a command what {@code answer} holds. */
    private static final class Channel implements ShellChannel {
        final Deque<byte[]> screen = new ArrayDeque<>();
        String answer = "";
        int interrupts;

        @Override public void sendLine(String line) {
            screen.add((line.isEmpty() ? "\r\n" + PROMPT : line + "\r\n" + answer).getBytes(StandardCharsets.UTF_8));
        }

        @Override public int read(byte[] buffer, Duration wait) throws IOException {
            byte[] next = screen.poll();
            if (next == null) return 0;
            System.arraycopy(next, 0, buffer, 0, next.length);
            return next.length;
        }

        @Override public void interrupt() { interrupts++; }
        @Override public void close() { }
    }

    private static F5TmshShell shell(Channel channel) throws F5TmshShell.Unavailable {
        DeviceTransport ssh = mock(DeviceTransport.class);
        TransportSession session = () -> "session";
        when(ssh.openShell(any(), any())).thenReturn(channel);
        channel.screen.add(PROMPT.getBytes(StandardCharsets.UTF_8));
        return F5TmshShell.open(ssh, session, new F5TmshShell.Waits(Duration.ofSeconds(1), Duration.ofMillis(10),
                Duration.ofMillis(10), Duration.ofMillis(10)));
    }

    @Test
    void anAnswerWithoutAPromptTimesOut() throws Exception {
        var channel = new Channel();
        var shell = shell(channel);
        channel.answer = "net self Common/TANGO {\r\n";
        var answer = shell.run("list net self", Duration.ofMillis(200), 1024);
        assertEquals(F5TmshShell.Kind.TIMED_OUT, answer.kind());
        assertEquals("TIMEOUT", F5TmshMeasurementProjection.project(Row.S4, answer, false, 200).get("outcome"));
    }

    @Test
    void anAnswerPastTheBoundIsInterruptedAndNotKept() throws Exception {
        var channel = new Channel();
        var shell = shell(channel);
        channel.answer = "synthetic line\r\n".repeat(20) + PROMPT;
        var answer = shell.run("list net self", Duration.ofSeconds(1), 64);
        assertEquals(F5TmshShell.Kind.OVER_LIMIT, answer.kind());
        assertEquals("", answer.text());
        assertEquals(1, channel.interrupts);
        var projection = F5TmshMeasurementProjection.project(Row.S4, answer, false, 1);
        assertEquals("OVER_LIMIT", projection.get("outcome"));
        assertTrue(!projection.containsKey("propertyNames"));
    }
}
