package com.securityexpert.nexus.ui2.service.eventintake.receiver;

import com.securityexpert.nexus.ui2.service.eventtrigger.SyslogOctetFrameReader;

import java.io.IOException;
import java.io.InputStream;
import java.io.PushbackInputStream;
import java.util.Arrays;
import java.util.Objects;
import java.util.Optional;

/**
 * Splits a plain TCP syslog stream into frames, RFC 6587 style: a frame that starts with a digit
 * {@code 1-9} is octet-counted ({@code MSG-LEN SP SYSLOG-MSG}, read by {@link SyslogOctetFrameReader});
 * any other frame is newline-delimited (LF, an optional CR before it is dropped). The method is
 * decided per frame, so a sender may mix them.
 *
 * <p>No frame is longer than {@value #MAX_FRAME_BYTES} bytes in memory. An over-long newline frame
 * is drained to its LF and reported {@link Kind#OVERSIZE}; the stream stays usable. An octet-counted
 * frame that declares too many bytes or has a broken header cannot be resynchronised: it is reported
 * and {@link Frame#closeConnection()} is {@code true}.</p>
 */
public final class TcpSyslogFrameReader {

    public static final int MAX_FRAME_BYTES = SyslogOctetFrameReader.MAX_FRAME_BYTES;

    /** Closed frame kinds. */
    public enum Kind {
        FRAME,
        OVERSIZE,
        FRAMING_ERROR
    }

    /** Longest run of blank bytes (CR/LF) tolerated between frames; past it the stream is refused. */
    static final int MAX_BLANK_RUN = MAX_FRAME_BYTES;
    /** Most bytes drained past an over-long newline frame; past it the connection is closed. */
    static final int MAX_DRAIN_BYTES = 16 * MAX_FRAME_BYTES;
    private static final int MAX_LENGTH_DIGITS = SyslogOctetFrameReader.MAX_LENGTH_DIGITS;

    /**
     * One frame; {@code bytes} is present only for {@link Kind#FRAME} (raw wire bytes, never decoded;
     * the caller zeroes them). {@code wireBytes} is what was consumed from the stream for it, for
     * flood accounting.
     */
    public record Frame(Kind kind, byte[] bytes, boolean closeConnection, int wireBytes) {
        public Frame {
            Objects.requireNonNull(kind, "kind");
            if ((kind == Kind.FRAME) != (bytes != null)) {
                throw new IllegalArgumentException("only FRAME carries bytes");
            }
        }
    }

    private final PushbackInputStream in;

    public TcpSyslogFrameReader(InputStream in) {
        this.in = new PushbackInputStream(Objects.requireNonNull(in, "in"), 1);
    }

    /** The next frame, or empty at a clean end of stream. */
    public Optional<Frame> next() throws IOException {
        int first;
        int blanks = 0;
        do {
            first = in.read();
            if (first == -1) {
                return Optional.empty();
            }
            if ((first == '\n' || first == '\r') && ++blanks > MAX_BLANK_RUN) {
                return Optional.of(new Frame(Kind.FRAMING_ERROR, null, true, blanks));
            }
        } while (first == '\n' || first == '\r');

        if (first >= '1' && first <= '9') {
            return Optional.of(readOctetCounted(first));
        }
        return Optional.of(readLine(first));
    }

    /** RFC 5425 header ({@code MSG-LEN SP}) then exactly MSG-LEN raw bytes; no buffer before the length is checked. */
    private Frame readOctetCounted(int firstDigit) throws IOException {
        int declared = firstDigit - '0';
        int digits = 1;
        int wire = 1;
        while (true) {
            int b = in.read();
            wire++;
            if (b == ' ') {
                break;
            }
            if (b < '0' || b > '9' || ++digits > MAX_LENGTH_DIGITS) {
                return new Frame(Kind.FRAMING_ERROR, null, true, wire);
            }
            declared = declared * 10 + (b - '0');
        }
        if (declared > MAX_FRAME_BYTES) {
            return new Frame(Kind.OVERSIZE, null, true, wire + declared);
        }
        byte[] buffer = new byte[declared];
        boolean handedOver = false;
        try {
            int offset = 0;
            while (offset < declared) {
                int read = in.read(buffer, offset, declared - offset);
                if (read == -1) {
                    return new Frame(Kind.FRAMING_ERROR, null, true, wire + offset);
                }
                offset += read;
            }
            handedOver = true;
            return new Frame(Kind.FRAME, buffer, false, wire + declared);
        } finally {
            if (!handedOver) {
                Arrays.fill(buffer, (byte) 0);
            }
        }
    }

    private Frame readLine(int first) throws IOException {
        byte[] buffer = new byte[MAX_FRAME_BYTES];
        try {
            int length = 0;
            int b = first;
            while (true) {
                if (b == -1 || b == '\n') {
                    break;
                }
                if (length == MAX_FRAME_BYTES) {
                    int drained = drainLine();
                    boolean tooLong = drained < 0;
                    return new Frame(Kind.OVERSIZE, null, tooLong, length + Math.abs(drained));
                }
                buffer[length++] = (byte) b;
                b = in.read();
            }
            int wire = length + 1;
            if (length > 0 && buffer[length - 1] == '\r') {
                length--;
            }
            return new Frame(Kind.FRAME, Arrays.copyOf(buffer, length), false, wire);
        } finally {
            Arrays.fill(buffer, (byte) 0);
        }
    }

    /** Reads to the LF; returns the byte count, negated when {@link #MAX_DRAIN_BYTES} was hit first. */
    private int drainLine() throws IOException {
        int count = 0;
        int b;
        do {
            b = in.read();
            count++;
            if (count >= MAX_DRAIN_BYTES) {
                return -count;
            }
        } while (b != -1 && b != '\n');
        return count;
    }
}
