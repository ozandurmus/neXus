package com.securityexpert.nexus.ui2.worker.transport.ssh;

import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;

import com.securityexpert.nexus.ui2.jobs.transport.LineSink;
import com.securityexpert.nexus.ui2.jobs.transport.StreamedInteractiveResult;

/** The real streaming read of {@link InteractiveShellSession} over scripted terminal bytes: no channel, no device. */
public final class ScriptedShellStream {
    private ScriptedShellStream() {}

    public static StreamedInteractiveResult run(String command, String terminal, String prompt, LineSink sink) {
        var bytes = new ByteArrayInputStream(terminal.getBytes(StandardCharsets.UTF_8));
        boolean[] sent = {false};
        InputStream in = new InputStream() {
            @Override public int available() { return sent[0] ? bytes.available() : 0; }
            @Override public int read() { return bytes.read(); }
            @Override public int read(byte[] buffer, int off, int len) { return bytes.read(buffer, off, len); }
        };
        OutputStream out = new OutputStream() {
            @Override public void write(int value) { sent[0] = true; }
        };
        return new InteractiveShellSession(in, out, prompt).runStreaming(command, 5000, "--More--", sink);
    }
}
