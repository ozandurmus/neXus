package com.securityexpert.nexus.ui2.service.eventintake.receiver;

import com.securityexpert.nexus.ui2.service.eventintake.receiver.TcpSyslogFrameReader.Frame;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.TcpSyslogFrameReader.Kind;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** RFC 6587 framing on plain TCP: octet-counted and newline-delimited, decided per frame. */
class TcpSyslogFrameReaderTest {

    private static TcpSyslogFrameReader reader(String stream) {
        return new TcpSyslogFrameReader(new ByteArrayInputStream(stream.getBytes(StandardCharsets.UTF_8)));
    }

    private static String text(Frame frame) {
        return new String(frame.bytes(), StandardCharsets.UTF_8);
    }

    @Test
    void readsOctetCountedAndNewlineFramesMixed() throws IOException {
        TcpSyslogFrameReader r = reader("5 <1>ab<2>line one\r\n\n<3>line two\n7 <4>abcd<5>tail");

        assertEquals("<1>ab", text(r.next().orElseThrow()));
        assertEquals("<2>line one", text(r.next().orElseThrow()));
        assertEquals("<3>line two", text(r.next().orElseThrow()));
        assertEquals("<4>abcd", text(r.next().orElseThrow()));
        assertEquals("<5>tail", text(r.next().orElseThrow()));
        assertEquals(Optional.empty(), r.next());
    }

    @Test
    void overlongNewlineFrameIsDrainedAndTheStreamContinues() throws IOException {
        String big = "<1>" + "a".repeat(TcpSyslogFrameReader.MAX_FRAME_BYTES);
        TcpSyslogFrameReader r = reader(big + "\n<2>next\n");

        Frame oversize = r.next().orElseThrow();
        assertEquals(Kind.OVERSIZE, oversize.kind());
        assertFalse(oversize.closeConnection());
        assertEquals("<2>next", text(r.next().orElseThrow()));
    }

    @Test
    void exactlyMaxNewlineFrameIsKept() throws IOException {
        String exact = "<1>" + "a".repeat(TcpSyslogFrameReader.MAX_FRAME_BYTES - 3);
        assertEquals(TcpSyslogFrameReader.MAX_FRAME_BYTES, reader(exact + "\n").next().orElseThrow().bytes().length);
    }

    @Test
    void octetCountOverTheCapClosesTheConnection() throws IOException {
        Frame frame = reader("9000 <1>x").next().orElseThrow();
        assertEquals(Kind.OVERSIZE, frame.kind());
        assertTrue(frame.closeConnection());
    }

    @Test
    void brokenOctetHeaderIsAFramingErrorAndClosesTheConnection() throws IOException {
        Frame frame = reader("12x <1>abc").next().orElseThrow();
        assertEquals(Kind.FRAMING_ERROR, frame.kind());
        assertTrue(frame.closeConnection());
    }

    @Test
    void octetCountedFrameKeepsItsRawBytesAtTheCap() throws IOException {
        byte[] payload = new byte[TcpSyslogFrameReader.MAX_FRAME_BYTES];
        java.util.Arrays.fill(payload, (byte) 'a');
        payload[10] = (byte) 0xFD; // not valid UTF-8 on its own
        byte[] head = (TcpSyslogFrameReader.MAX_FRAME_BYTES + " ").getBytes(StandardCharsets.US_ASCII);
        byte[] wire = new byte[head.length + payload.length];
        System.arraycopy(head, 0, wire, 0, head.length);
        System.arraycopy(payload, 0, wire, head.length, payload.length);

        Frame frame = new TcpSyslogFrameReader(new ByteArrayInputStream(wire)).next().orElseThrow();

        assertEquals(Kind.FRAME, frame.kind());
        org.junit.jupiter.api.Assertions.assertArrayEquals(payload, frame.bytes());
    }

    @Test
    void endlessBlankBytesAreRefused() throws IOException {
        Frame frame = reader("\n".repeat(TcpSyslogFrameReader.MAX_BLANK_RUN + 5)).next().orElseThrow();
        assertEquals(Kind.FRAMING_ERROR, frame.kind());
        assertTrue(frame.closeConnection());
    }

    @Test
    void endlessLineWithoutLfClosesTheConnectionAfterTheDrainCap() throws IOException {
        Frame frame = reader("a".repeat(TcpSyslogFrameReader.MAX_DRAIN_BYTES + TcpSyslogFrameReader.MAX_FRAME_BYTES + 10)).next().orElseThrow();
        assertEquals(Kind.OVERSIZE, frame.kind());
        assertTrue(frame.closeConnection());
    }
}
