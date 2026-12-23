package com.securityexpert.nexus.ui2.service.eventintake.syslog;

import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Validated RFC 5424 or RFC 3164 syslog frame header metadata.
 *
 * <p>Per {@code AGENTS.md} ("Presentation identity != security identity") and
 * {@code PO_DECISION_RECORD_2026_11_26_POLICY_CHANGE_EVENT_TRIGGER.md} §1.1, the syslog
 * {@code HOSTNAME} field is validated syntactically during header parsing and immediately
 * discarded. It is never stored, exposed, or copied into any identity or target field.</p>
 */
public record SyslogFrameHeader(
        Format format,
        int priority,
        int facility,
        int severity,
        String headerTimestamp
) {

    public static final int MAX_PRIORITY = 191;
    public static final int MAX_TIMESTAMP_LENGTH = 64;

    private static final int MAX_HOSTNAME_LENGTH = 255;
    private static final int MAX_APP_NAME_LENGTH = 48;
    private static final int MAX_PROCID_LENGTH = 128;
    private static final int MAX_MSGID_LENGTH = 32;
    private static final int MAX_VERSION = 999;

    private static final Set<String> RFC3164_MONTHS = Set.of(
            "Jan", "Feb", "Mar", "Apr", "May", "Jun",
            "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"
    );

    /** {@code [:] [Mmm dd [yyyy] hh:mm:ss [TZ]] [:] %ASA-} with bounded blank runs; group 1 is the timestamp. */
    private static final Pattern ASA_WITHOUT_HOSTNAME = Pattern.compile(
            ":? {0,2}([A-Z][a-z]{2} {1,2}[0-9]{1,2}(?: [0-9]{4})? [0-9]{2}:[0-9]{2}:[0-9]{2})?(?: [A-Z]{2,5})? {0,2}:? {0,2}(?=%ASA-)");

    public enum Format {
        RFC5424,
        RFC3164
    }

    public SyslogFrameHeader {
        Objects.requireNonNull(format, "format");
        if (priority < 0 || priority > MAX_PRIORITY) {
            throw new IllegalArgumentException("priority must be in 0..191");
        }
        if (facility != priority / 8 || severity != priority % 8) {
            throw new IllegalArgumentException("facility and severity must match priority");
        }
        if (headerTimestamp != null && headerTimestamp.length() > MAX_TIMESTAMP_LENGTH) {
            throw new IllegalArgumentException("headerTimestamp exceeds " + MAX_TIMESTAMP_LENGTH + " chars");
        }
    }

    /**
     * Parses only the validated header metadata from a decoded syslog frame string, discarding
     * hostname and message body.
     */
    public static Optional<SyslogFrameHeader> parse(String frame) {
        return parseFrame(frame).map(ParsedFrame::header);
    }

    /**
     * Package-private parsed frame carrying transient structured data and message body for
     * immediate in-memory allowlist inspection; never retained outside the parser call stack.
     */
    record ParsedFrame(
            SyslogFrameHeader header,
            String structuredData,
            String body
    ) {
    }

    static Optional<ParsedFrame> parseFrame(String frame) {
        if (frame == null || frame.length() < 4 || frame.charAt(0) != '<') {
            return Optional.empty();
        }
        int closePri = frame.indexOf('>');
        if (closePri < 2 || closePri > 4) {
            return Optional.empty();
        }
        int pri = parseAsciiNonNegativeInt(frame, 1, closePri);
        if (pri < 0 || pri > MAX_PRIORITY) {
            return Optional.empty();
        }
        // Reject leading zeroes on multi-digit PRI values (RFC 5424 §6.2.1).
        if (closePri - 1 > 1 && frame.charAt(1) == '0') {
            return Optional.empty();
        }

        int afterPri = closePri + 1;
        if (afterPri >= frame.length()) {
            return Optional.empty();
        }

        char firstAfterPri = frame.charAt(afterPri);
        if (firstAfterPri >= '1' && firstAfterPri <= '9') {
            return parseRfc5424(frame, afterPri, pri);
        }
        Optional<ParsedFrame> rfc3164 = parseRfc3164(frame, afterPri, pri);
        return rfc3164.isPresent() ? rfc3164 : parseVendorWithoutHeader(frame, afterPri, pri);
    }

    /**
     * The two forms a vendor sends with a valid {@code PRI} and no RFC 3164 header (RFC 3164 section 4.3.3: the rest is
     * content): FortiOS / FortiManager key-value lines that start with {@code date=}, and Cisco ASA lines whose
     * {@code %ASA-} id follows the {@code PRI} directly or after its own timestamp with no host name. Nothing else is
     * accepted without a header.
     */
    private static Optional<ParsedFrame> parseVendorWithoutHeader(String frame, int pos, int pri) {
        String timestamp = null;
        String body;
        if (frame.startsWith("date=", pos)) {
            body = frame.substring(pos);
        } else {
            Matcher asa = ASA_WITHOUT_HOSTNAME.matcher(frame);
            asa.region(pos, frame.length());
            if (!asa.lookingAt()) {
                return Optional.empty();
            }
            timestamp = asa.group(1);
            if (timestamp != null && !RFC3164_MONTHS.contains(timestamp.substring(0, 3))) {
                return Optional.empty();
            }
            body = frame.substring(asa.end());
        }
        SyslogFrameHeader header = new SyslogFrameHeader(Format.RFC3164, pri, pri / 8, pri % 8, timestamp);
        return Optional.of(new ParsedFrame(header, "", body));
    }

    private static Optional<ParsedFrame> parseRfc5424(String frame, int pos, int pri) {
        int len = frame.length();

        // VERSION: 1..999 followed by single SP
        int sp1 = frame.indexOf(' ', pos);
        if (sp1 <= pos || sp1 - pos > 3) {
            return Optional.empty();
        }
        int version = parseAsciiNonNegativeInt(frame, pos, sp1);
        if (version < 1 || version > MAX_VERSION) {
            return Optional.empty();
        }
        pos = sp1 + 1;

        // TIMESTAMP: "-" or RFC 3339 timestamp
        int sp2 = frame.indexOf(' ', pos);
        if (sp2 <= pos) {
            return Optional.empty();
        }
        String tsToken = frame.substring(pos, sp2);
        String headerTimestamp;
        if ("-".equals(tsToken)) {
            headerTimestamp = null;
        } else {
            if (!isValidRfc5424Timestamp(tsToken)) {
                return Optional.empty();
            }
            headerTimestamp = tsToken;
        }
        pos = sp2 + 1;

        // HOSTNAME: validated syntactically (1..255 PRINTUSASCII) and immediately discarded.
        int sp3 = frame.indexOf(' ', pos);
        if (sp3 <= pos || !isPrintUsAscii(frame, pos, sp3, MAX_HOSTNAME_LENGTH)) {
            return Optional.empty();
        }
        pos = sp3 + 1;

        // APP-NAME: 1..48 PRINTUSASCII (validated and discarded)
        int sp4 = frame.indexOf(' ', pos);
        if (sp4 <= pos || !isPrintUsAscii(frame, pos, sp4, MAX_APP_NAME_LENGTH)) {
            return Optional.empty();
        }
        pos = sp4 + 1;

        // PROCID: 1..128 PRINTUSASCII (validated and discarded)
        int sp5 = frame.indexOf(' ', pos);
        if (sp5 <= pos || !isPrintUsAscii(frame, pos, sp5, MAX_PROCID_LENGTH)) {
            return Optional.empty();
        }
        pos = sp5 + 1;

        // MSGID: 1..32 PRINTUSASCII (validated and discarded)
        int sp6 = frame.indexOf(' ', pos);
        if (sp6 <= pos || !isPrintUsAscii(frame, pos, sp6, MAX_MSGID_LENGTH)) {
            return Optional.empty();
        }
        pos = sp6 + 1;
        if (pos >= len) {
            return Optional.empty();
        }

        // STRUCTURED-DATA: "-" or one or more "[...]" blocks
        String structuredData;
        String body;
        char sdStart = frame.charAt(pos);
        if (sdStart == '-') {
            if (pos + 1 == len) {
                structuredData = "";
                body = "";
            } else if (frame.charAt(pos + 1) == ' ') {
                structuredData = "";
                body = stripUtf8Bom(frame.substring(pos + 2));
            } else {
                return Optional.empty();
            }
        } else if (sdStart == '[') {
            int sdEnd = scanStructuredData(frame, pos);
            if (sdEnd < 0) {
                return Optional.empty();
            }
            structuredData = frame.substring(pos, sdEnd);
            if (sdEnd == len) {
                body = "";
            } else if (frame.charAt(sdEnd) == ' ') {
                body = stripUtf8Bom(frame.substring(sdEnd + 1));
            } else {
                return Optional.empty();
            }
        } else {
            return Optional.empty();
        }

        SyslogFrameHeader header = new SyslogFrameHeader(Format.RFC5424, pri, pri / 8, pri % 8, headerTimestamp);
        return Optional.of(new ParsedFrame(header, structuredData, body));
    }

    private static Optional<ParsedFrame> parseRfc3164(String frame, int pos, int pri) {
        int len = frame.length();
        // Minimum: "Jan  1 00:00:00 h m" -> at least 18 chars
        if (len - pos < 16) {
            return Optional.empty();
        }

        // Month: 3 letters
        String month = frame.substring(pos, pos + 3);
        if (!RFC3164_MONTHS.contains(month)) {
            return Optional.empty();
        }
        int tsStart = pos;
        pos += 3;

        // 1 or 2 spaces before day (RFC 3164 uses two spaces for single-digit day)
        int spaces = 0;
        while (pos < len && frame.charAt(pos) == ' ' && spaces < 2) {
            pos++;
            spaces++;
        }
        if (spaces == 0 || pos >= len) {
            return Optional.empty();
        }

        // Day: 1..2 digits (1..31)
        int dayStart = pos;
        while (pos < len && isAsciiDigit(frame.charAt(pos)) && pos - dayStart < 2) {
            pos++;
        }
        int day = parseAsciiNonNegativeInt(frame, dayStart, pos);
        if (day < 1 || day > 31) {
            return Optional.empty();
        }
        if (pos >= len || frame.charAt(pos) != ' ') {
            return Optional.empty();
        }
        pos++;

        // Optional 4-digit year (e.g. Cisco ASA "Nov 26 2026 14:02:01")
        if (pos + 5 < len && isFourAsciiDigits(frame, pos) && frame.charAt(pos + 4) == ' ') {
            int year = parseAsciiNonNegativeInt(frame, pos, pos + 4);
            if (year < 1970 || year > 2999) {
                return Optional.empty();
            }
            pos += 5;
        }

        // hh:mm:ss
        if (pos + 8 > len) {
            return Optional.empty();
        }
        if (frame.charAt(pos + 2) != ':' || frame.charAt(pos + 5) != ':') {
            return Optional.empty();
        }
        int hour = parseAsciiNonNegativeInt(frame, pos, pos + 2);
        int minute = parseAsciiNonNegativeInt(frame, pos + 3, pos + 5);
        int second = parseAsciiNonNegativeInt(frame, pos + 6, pos + 8);
        if (hour < 0 || hour > 23 || minute < 0 || minute > 59 || second < 0 || second > 60) {
            return Optional.empty();
        }
        int tsEnd = pos + 8;
        String headerTimestamp = frame.substring(tsStart, tsEnd);
        if (headerTimestamp.length() > MAX_TIMESTAMP_LENGTH) {
            return Optional.empty();
        }

        pos = tsEnd;
        // Optional trailing colon on ASA timestamp is not standard; require space after timestamp.
        if (pos >= len || frame.charAt(pos) != ' ') {
            return Optional.empty();
        }
        pos++;

        // HOSTNAME: 1..255 PRINTUSASCII, validated and immediately discarded.
        int hostEnd = frame.indexOf(' ', pos);
        if (hostEnd <= pos || !isPrintUsAscii(frame, pos, hostEnd, MAX_HOSTNAME_LENGTH)) {
            return Optional.empty();
        }

        // Remainder after HOSTNAME SP must be non-empty message content (TAG: MSG or vendor payload).
        int msgStart = hostEnd + 1;
        if (msgStart >= len) {
            return Optional.empty();
        }
        String remainder = frame.substring(msgStart);
        if (remainder.isBlank()) {
            return Optional.empty();
        }

        String body = stripRfc3164TagPrefix(remainder);
        if (body == null) {
            return Optional.empty();
        }

        SyslogFrameHeader header = new SyslogFrameHeader(Format.RFC3164, pri, pri / 8, pri % 8, headerTimestamp);
        return Optional.of(new ParsedFrame(header, "", body));
    }

    /**
     * Strips a standard RFC 3164 {@code TAG:} / {@code TAG[pid]:} prefix when present while
     * preserving Cisco ASA {@code %ASA-*-NNNNNN:} headers and tagless vendor payloads
     * (such as PAN-OS CSV or FortiGate KV).
     */
    private static String stripRfc3164TagPrefix(String remainder) {
        if (remainder.startsWith("%ASA-")) {
            return remainder;
        }
        if (remainder.startsWith(": ")) {
            return remainder.substring(2);
        }
        int limit = Math.min(remainder.length(), 96);
        int colonIdx = -1;
        for (int i = 0; i < limit; i++) {
            char c = remainder.charAt(i);
            if (c == ':') {
                colonIdx = i;
                break;
            }
            if (c == ' ' || c == '=' || c == ',' || c < 0x21 || c > 0x7E) {
                break;
            }
        }
        if (colonIdx > 0) {
            // Check TAG syntax: printable ASCII without spaces, optional [pid]
            String tagCandidate = remainder.substring(0, colonIdx);
            if (isValidRfc3164Tag(tagCandidate)) {
                int afterColon = colonIdx + 1;
                // A real TAG: is followed by a space (or ends the message). "key:value" / key:"value"
                // payloads (e.g. Check Point Log Exporter) are not tags and must stay intact.
                if (afterColon >= remainder.length()) {
                    return "";
                }
                if (remainder.charAt(afterColon) == ' ') {
                    return remainder.substring(afterColon + 1);
                }
            }
        }
        // Allow vendor payloads that omit TAG: (e.g., PAN CSV "1,2026/..." or FortiOS "date=...").
        return remainder;
    }

    private static boolean isValidRfc3164Tag(String tag) {
        if (tag.isEmpty() || tag.length() > 64) {
            return false;
        }
        int openBracket = tag.indexOf('[');
        if (openBracket >= 0) {
            if (openBracket == 0 || tag.charAt(tag.length() - 1) != ']') {
                return false;
            }
            for (int i = 0; i < openBracket; i++) {
                if (!isTagChar(tag.charAt(i))) {
                    return false;
                }
            }
            if (tag.length() - openBracket - 2 <= 0) {
                return false;
            }
            for (int i = openBracket + 1; i < tag.length() - 1; i++) {
                char c = tag.charAt(i);
                if (!isTagChar(c)) {
                    return false;
                }
            }
            return true;
        }
        for (int i = 0; i < tag.length(); i++) {
            if (!isTagChar(tag.charAt(i))) {
                return false;
            }
        }
        return true;
    }

    private static boolean isTagChar(char c) {
        return (c >= 'A' && c <= 'Z')
                || (c >= 'a' && c <= 'z')
                || (c >= '0' && c <= '9')
                || c == '_' || c == '-' || c == '.' || c == '/';
    }

    /**
     * Scans one or more RFC 5424 {@code [SD-ELEMENT]} blocks, handling {@code \"}, {@code \\}, and
     * {@code \]} escapes inside quoted values. Returns the index immediately after the final
     * {@code ]}, or {@code -1} if malformed.
     */
    private static int scanStructuredData(String frame, int start) {
        int len = frame.length();
        int i = start;
        boolean parsedAtLeastOne = false;
        while (i < len && frame.charAt(i) == '[') {
            i++;
            if (i >= len || frame.charAt(i) == ']') {
                return -1;
            }
            boolean inQuotes = false;
            boolean escaped = false;
            boolean closed = false;
            while (i < len) {
                char c = frame.charAt(i);
                if (c < 0x20 || c == 0x7F) {
                    return -1;
                }
                if (inQuotes) {
                    if (escaped) {
                        escaped = false;
                    } else if (c == '\\') {
                        escaped = true;
                    } else if (c == '"') {
                        inQuotes = false;
                    }
                } else {
                    if (c == '"') {
                        inQuotes = true;
                    } else if (c == ']') {
                        i++;
                        closed = true;
                        parsedAtLeastOne = true;
                        break;
                    } else if (c == '[') {
                        return -1;
                    }
                }
                i++;
            }
            if (!closed) {
                return -1;
            }
        }
        return parsedAtLeastOne ? i : -1;
    }

    private static boolean isValidRfc5424Timestamp(String ts) {
        int len = ts.length();
        if (len < 20 || len > MAX_TIMESTAMP_LENGTH) {
            return false;
        }
        // YYYY-MM-DDTHH:MM:SS
        if (!isFourAsciiDigits(ts, 0)
                || ts.charAt(4) != '-'
                || ts.charAt(7) != '-'
                || (ts.charAt(10) != 'T' && ts.charAt(10) != 't')
                || ts.charAt(13) != ':'
                || ts.charAt(16) != ':') {
            return false;
        }
        int month = parseAsciiNonNegativeInt(ts, 5, 7);
        int day = parseAsciiNonNegativeInt(ts, 8, 10);
        int hour = parseAsciiNonNegativeInt(ts, 11, 13);
        int minute = parseAsciiNonNegativeInt(ts, 14, 16);
        int second = parseAsciiNonNegativeInt(ts, 17, 19);
        if (month < 1 || month > 12 || day < 1 || day > 31
                || hour < 0 || hour > 23 || minute < 0 || minute > 59 || second < 0 || second > 60) {
            return false;
        }
        int pos = 19;
        if (pos < len && ts.charAt(pos) == '.') {
            pos++;
            int fracStart = pos;
            while (pos < len && isAsciiDigit(ts.charAt(pos)) && pos - fracStart < 9) {
                pos++;
            }
            if (pos == fracStart) {
                return false;
            }
        }
        if (pos >= len) {
            return false;
        }
        char tz = ts.charAt(pos);
        if (tz == 'Z' || tz == 'z') {
            return pos + 1 == len;
        }
        if ((tz == '+' || tz == '-') && pos + 6 == len && ts.charAt(pos + 3) == ':') {
            int offH = parseAsciiNonNegativeInt(ts, pos + 1, pos + 3);
            int offM = parseAsciiNonNegativeInt(ts, pos + 4, pos + 6);
            return offH >= 0 && offH <= 23 && offM >= 0 && offM <= 59;
        }
        return false;
    }

    private static String stripUtf8Bom(String s) {
        if (!s.isEmpty() && s.charAt(0) == '\uFEFF') {
            return s.substring(1);
        }
        return s;
    }

    private static boolean isPrintUsAscii(String s, int start, int end, int maxLen) {
        int count = end - start;
        if (count <= 0 || count > maxLen) {
            return false;
        }
        for (int i = start; i < end; i++) {
            char c = s.charAt(i);
            if (c < 0x21 || c > 0x7E) {
                return false;
            }
        }
        return true;
    }

    private static boolean isFourAsciiDigits(String s, int start) {
        return isAsciiDigit(s.charAt(start))
                && isAsciiDigit(s.charAt(start + 1))
                && isAsciiDigit(s.charAt(start + 2))
                && isAsciiDigit(s.charAt(start + 3));
    }

    private static boolean isAsciiDigit(char c) {
        return c >= '0' && c <= '9';
    }

    private static int parseAsciiNonNegativeInt(String s, int start, int end) {
        if (start >= end) {
            return -1;
        }
        int value = 0;
        for (int i = start; i < end; i++) {
            char c = s.charAt(i);
            if (!isAsciiDigit(c)) {
                return -1;
            }
            value = value * 10 + (c - '0');
        }
        return value;
    }
}
