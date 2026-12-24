package com.securityexpert.nexus.ui2.jobs.transport;

import java.io.IOException;
import java.time.Duration;

/**
 * One raw interactive shell channel on an already open, trusted {@link TransportSession}: one login shell on the
 * device for as long as the channel is open (docs/design/CP_FAILOVER_ONE_SHELL_SESSION_2026_10_22.md). It moves bytes
 * only: no prompt detection, no framing, no interpretation -- the caller frames its own commands. Never used
 * concurrently.
 */
public interface ShellChannel extends AutoCloseable {

    /**
     * Sends {@code line} followed by a newline. The adapter checks endpoint admission and job cancellation first, as it
     * does before every {@code exec}. {@code line} must not contain CR or LF.
     */
    void sendLine(String line) throws IOException;

    /**
     * Sends {@code keys} as they are, with no newline: the answer to a pager prompt or to a one-key question of the
     * foreground command, never a command. Same admission and cancellation checks as {@link #sendLine}. {@code keys}
     * must not contain CR or LF. Default: not implemented.
     */
    default void sendKeys(String keys) throws IOException {
        throw new TransportNotImplementedException("shell_send_keys");
    }

    /**
     * Reads at most {@code buffer.length} bytes, waiting at most {@code wait} for the first one. Returns the number of
     * bytes read, {@code 0} when nothing arrived in time, or {@code -1} when the channel is closed.
     */
    int read(byte[] buffer, Duration wait) throws IOException;

    /**
     * Sends Ctrl-C (one 0x03 byte, the terminal interrupt character) to stop the foreground command before the caller
     * gives up on it. A terminal signal, not a device command. Default: nothing.
     */
    default void interrupt() throws IOException {
    }

    /** Closes the channel; the device's shell ends. Idempotent, never throws. */
    @Override
    void close();
}
