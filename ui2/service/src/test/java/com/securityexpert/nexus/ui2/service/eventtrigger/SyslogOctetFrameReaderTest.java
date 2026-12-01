package com.securityexpert.nexus.ui2.service.eventtrigger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.service.eventtrigger.ParsedPolicyChangeEvent.ParseOutcome;
import com.securityexpert.nexus.ui2.service.eventtrigger.SyslogOctetFrameReader.FrameResult;

class SyslogOctetFrameReaderTest {

    private final SyslogOctetFrameReader reader = new SyslogOctetFrameReader();

    @Test
    void readsMinimumOneByteFrame() throws IOException {
        byte[] wire = "1 x".getBytes(StandardCharsets.US_ASCII);
        FrameResult result = reader.readFrame(new ByteArrayInputStream(wire));
        assertTrue(result.isParsed());
        assertEquals(ParseOutcome.PARSED, result.outcome());
        assertEquals("x", result.payload());
        assertEquals(1, result.declaredLength());
    }

    @Test
    void readsMaximum8192ByteFrameAcrossChunkedStream() throws IOException {
        String body = "A".repeat(SyslogOctetFrameReader.MAX_FRAME_BYTES);
        byte[] wire = ("8192 " + body).getBytes(StandardCharsets.UTF_8);

        // Return at most 17 bytes per read() call to prove full-loop framing.
        InputStream chunked = new InputStream() {
            private int pos = 0;

            @Override
            public int read() {
                return pos < wire.length ? (wire[pos++] & 0xFF) : -1;
            }

            @Override
            public int read(byte[] b, int off, int len) {
                if (pos >= wire.length) {
                    return -1;
                }
                int n = Math.min(Math.min(len, 17), wire.length - pos);
                System.arraycopy(wire, pos, b, off, n);
                pos += n;
                return n;
            }
        };

        FrameResult result = reader.readFrame(chunked);
        assertTrue(result.isParsed());
        assertEquals(8192, result.declaredLength());
        assertEquals(body, result.payload());
    }

    @Test
    void readsMultipleConsecutiveFramesThenCleanEof() throws IOException {
        byte[] wire = "5 hello3 bye".getBytes(StandardCharsets.US_ASCII);
        ByteArrayInputStream in = new ByteArrayInputStream(wire);

        Optional<FrameResult> first = reader.readNextFrame(in);
        Optional<FrameResult> second = reader.readNextFrame(in);
        Optional<FrameResult> eof = reader.readNextFrame(in);

        assertTrue(first.isPresent());
        assertEquals("hello", first.get().payload());
        assertTrue(second.isPresent());
        assertEquals("bye", second.get().payload());
        assertTrue(eof.isEmpty());
    }

    @Test
    void rejects8193AsOversizeWithoutReadingBody() throws IOException {
        byte[] wire = "8193 payload-never-allocated".getBytes(StandardCharsets.US_ASCII);
        AtomicInteger bytesRead = new AtomicInteger();
        InputStream counting = countingStream(wire, bytesRead);

        FrameResult result = reader.readFrame(counting);
        assertFalse(result.isParsed());
        assertEquals(ParseOutcome.OVERSIZE, result.outcome());
        assertEquals(8193, result.declaredLength());
        assertNull(result.payload());
        // Only "8193 " (5 bytes) should be consumed before rejecting.
        assertEquals(5, bytesRead.get());
    }

    @Test
    void rejects999999999AsFrameErrorWithoutOomOrFullRead() throws IOException {
        byte[] wire = "999999999 huge-claimed-frame".getBytes(StandardCharsets.US_ASCII);
        AtomicInteger bytesRead = new AtomicInteger();
        InputStream counting = countingStream(wire, bytesRead);

        FrameResult result = reader.readFrame(counting);
        assertFalse(result.isParsed());
        assertEquals(ParseOutcome.FRAME_ERROR, result.outcome());
        assertNull(result.payload());
        // Stops immediately on the 6th ASCII digit (MAX_LENGTH_DIGITS = 5).
        assertEquals(6, bytesRead.get());
    }

    @Test
    void rejectsNonDigitPrefixZeroAndLeadingZero() throws IOException {
        for (String bad : new String[]{
                "0 ",
                "012 hello1234567",
                "abc 123",
                "-5 hello",
                " 5 hello",
                "12xhello",
                "12\thello",
                "12\nhello"
        }) {
            FrameResult result = reader.readFrame(new ByteArrayInputStream(bad.getBytes(StandardCharsets.US_ASCII)));
            assertEquals(ParseOutcome.FRAME_ERROR, result.outcome(), "expected FRAME_ERROR for input: " + bad);
            assertNull(result.payload());
        }
    }

    @Test
    void rejectsMissingSpaceAndTruncatedStream() throws IOException {
        // Missing SP before EOF
        FrameResult missingSp = reader.readFrame(new ByteArrayInputStream("123".getBytes(StandardCharsets.US_ASCII)));
        assertEquals(ParseOutcome.FRAME_ERROR, missingSp.outcome());

        // Truncated payload (declared 10 bytes, only 5 present)
        FrameResult truncated = reader.readFrame(new ByteArrayInputStream("10 hello".getBytes(StandardCharsets.US_ASCII)));
        assertEquals(ParseOutcome.FRAME_ERROR, truncated.outcome());
        assertNull(truncated.payload());

        // Immediate EOF on readFrame
        FrameResult empty = reader.readFrame(new ByteArrayInputStream(new byte[0]));
        assertEquals(ParseOutcome.FRAME_ERROR, empty.outcome());
    }

    @Test
    void decodesInvalidUtf8WithReplacementCharacter() throws IOException {
        byte[] wire = new byte[]{'4', ' ', 'o', 'k', (byte) 0xFF, (byte) 0xFE};
        FrameResult result = reader.readFrame(new ByteArrayInputStream(wire));
        assertTrue(result.isParsed());
        assertEquals("ok\uFFFD\uFFFD", result.payload());
    }

    private static InputStream countingStream(byte[] data, AtomicInteger counter) {
        return new InputStream() {
            private int pos = 0;

            @Override
            public int read() {
                if (pos >= data.length) {
                    return -1;
                }
                counter.incrementAndGet();
                return data[pos++] & 0xFF;
            }
        };
    }
}
