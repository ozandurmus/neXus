package com.securityexpert.nexus.ui2.jobs.transport;

/**
 * The raw, unparsed outcome of one {@code exec} call -- the transport
 * "reports what happened" (contract §5) and never interprets output beyond
 * what the caller already asked it to bound (byte cap). The parser
 * framework (§6), not the transport, turns this into a {@code
 * ParsedStepResult}.
 */
public sealed interface ExecResult {

    record Completed(String output, int exitStatus) implements ExecResult {
    }

    /**
     * Streaming at the deadline, or an already-used streaming extension, forbids page retry. {@code counters} is
     * {@code null} unless the transport measured the read (the interactive SSH shell does).
     */
    record TimedOut(boolean streaming, ReadCounters counters) implements ExecResult {
        public TimedOut() { this(false, null); }
        public TimedOut(boolean streaming) { this(streaming, null); }
    }

    /**
     * Safe counters of a read that did not finish, to tell a slow device from a slow reader: sizes, times, a flag and
     * two protocol algorithm names. Never any device text, address, host name or credential. {@code firstByteMs} is -1
     * when nothing arrived.
     */
    record ReadCounters(long bytesReceived, long firstByteMs, boolean echoSeen, String cipher, String mac) {
        public String summary() {
            return "bytes=" + bytesReceived + ", first_byte_ms=" + firstByteMs + ", echo=" + echoSeen
                    + ", cipher=" + cipher + ", mac=" + mac;
        }
    }

    record ChannelFailed(String reason) implements ExecResult {
    }
}
