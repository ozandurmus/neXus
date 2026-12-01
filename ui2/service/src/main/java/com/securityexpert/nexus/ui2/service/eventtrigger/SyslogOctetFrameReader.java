package com.securityexpert.nexus.ui2.service.eventtrigger;

import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CharsetDecoder;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Objects;
import java.util.Optional;

import com.securityexpert.nexus.ui2.service.eventtrigger.ParsedPolicyChangeEvent.ParseOutcome;

/**
 * RFC 5425 pre-allocation octet-count frame reader ({@code MSG-LEN SP SYSLOG-MSG}).
 *
 * <p>Reads at most {@value #MAX_LENGTH_DIGITS} ASCII digits ({@code 1..8192}) before the
 * delimiting space ({@code 0x20}) <em>prior to allocating any frame buffer</em>. Any non-digit
 * prefix, leading zero ({@code 0} or {@code 012}), declared length exceeding {@value #MAX_FRAME_BYTES},
 * header exceeding {@value #MAX_LENGTH_DIGITS} digits, missing space, or premature EOF is rejected
 * fail-closed as {@link ParseOutcome#OVERSIZE} or {@link ParseOutcome#FRAME_ERROR} without
 * allocating a buffer of the claimed length.</p>
 *
 * <p>Valid frame bytes are decoded as UTF-8 with {@link CodingErrorAction#REPLACE} and the
 * temporary byte buffer is zeroed in a {@code finally} block (raw-evidence law).</p>
 */
public final class SyslogOctetFrameReader {

    public static final int MAX_FRAME_BYTES = 8192;
    public static final int MAX_LENGTH_DIGITS = 5;

    /**
     * Closed outcome of a single RFC 5425 frame read attempt.
     */
    public record FrameResult(ParseOutcome outcome, String payload, int declaredLength, String reason) {

        public FrameResult {
            Objects.requireNonNull(outcome, "outcome");
            Objects.requireNonNull(reason, "reason");
            if (outcome == ParseOutcome.PARSED && payload == null) {
                throw new IllegalArgumentException("PARSED frame requires non-null payload");
            }
            if (outcome != ParseOutcome.PARSED && payload != null) {
                throw new IllegalArgumentException("non-PARSED frame must not carry a payload");
            }
        }

        public boolean isParsed() {
            return outcome == ParseOutcome.PARSED;
        }

        public static FrameResult parsed(String payload, int declaredLength) {
            return new FrameResult(ParseOutcome.PARSED, payload, declaredLength, "OK");
        }

        public static FrameResult oversize(int declaredLength) {
            return new FrameResult(ParseOutcome.OVERSIZE, null, declaredLength, "LENGTH_EXCEEDS_MAX");
        }

        public static FrameResult frameError(String reason) {
            return new FrameResult(ParseOutcome.FRAME_ERROR, null, -1, reason);
        }
    }

    /**
     * Reads the next RFC 5425 frame from {@code in}.
     *
     * @return {@link Optional#empty()} on a clean EOF before any header byte; otherwise a
     *         {@link FrameResult} with outcome {@code PARSED}, {@code OVERSIZE}, or {@code FRAME_ERROR}.
     */
    public Optional<FrameResult> readNextFrame(InputStream in) throws IOException {
        Objects.requireNonNull(in, "in");

        int digitsRead = 0;
        int declaredLength = 0;

        while (true) {
            int b = in.read();
            if (b == -1) {
                if (digitsRead == 0) {
                    return Optional.empty();
                }
                return Optional.of(FrameResult.frameError("PREMATURE_EOF"));
            }
            if (b == ' ') {
                if (digitsRead == 0) {
                    return Optional.of(FrameResult.frameError("NON_DIGIT_PREFIX"));
                }
                break;
            }
            if (b < '0' || b > '9') {
                return Optional.of(FrameResult.frameError("NON_DIGIT_PREFIX"));
            }
            if (digitsRead == 0 && b == '0') {
                return Optional.of(FrameResult.frameError("LEADING_ZERO"));
            }
            digitsRead++;
            if (digitsRead > MAX_LENGTH_DIGITS) {
                return Optional.of(FrameResult.frameError("HEADER_TOO_LONG"));
            }
            declaredLength = declaredLength * 10 + (b - '0');
        }

        if (declaredLength <= 0) {
            return Optional.of(FrameResult.frameError("ZERO_LENGTH"));
        }
        if (declaredLength > MAX_FRAME_BYTES) {
            return Optional.of(FrameResult.oversize(declaredLength));
        }

        byte[] buffer = new byte[declaredLength];
        try {
            int offset = 0;
            while (offset < declaredLength) {
                int read = in.read(buffer, offset, declaredLength - offset);
                if (read == -1) {
                    return Optional.of(FrameResult.frameError("PREMATURE_EOF"));
                }
                offset += read;
            }
            String decoded = decodeUtf8Replacing(buffer);
            return Optional.of(FrameResult.parsed(decoded, declaredLength));
        } finally {
            Arrays.fill(buffer, (byte) 0);
        }
    }

    /**
     * Reads one expected RFC 5425 frame from {@code in}. An empty stream (immediate EOF) is
     * reported as {@link ParseOutcome#FRAME_ERROR} ({@code PREMATURE_EOF}).
     */
    public FrameResult readFrame(InputStream in) throws IOException {
        return readNextFrame(in).orElseGet(() -> FrameResult.frameError("PREMATURE_EOF"));
    }

    private static String decodeUtf8Replacing(byte[] buffer) {
        CharsetDecoder decoder = StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPLACE)
                .onUnmappableCharacter(CodingErrorAction.REPLACE);
        try {
            return decoder.decode(ByteBuffer.wrap(buffer)).toString();
        } catch (CharacterCodingException e) {
            // Unreachable under CodingErrorAction.REPLACE, retained fail-closed.
            throw new IllegalStateException("UTF-8 replacement decoder failed unexpectedly", e);
        }
    }
}
