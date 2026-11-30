package com.securityexpert.nexus.ui2.service.policy;

import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Reads the time cell of an uploaded log export (Rule object usage contract sections 3 and 5; the Cutover upload shares it).
 * Accepted: 10-digit epoch seconds, 13-digit epoch milliseconds, an ISO-8601 instant ending in {@code Z}, an ISO-8601 date-time
 * with a numeric zone offset ({@code +hh:mm}, {@code +hhmm} or {@code +hh}, either sign, optional fraction of 1 to 9 digits), and
 * a value of several lines that are all the same after trimming (a multivalue field written twice), read as that one line.
 * A date-time without a zone is never accepted: a zone is not assumed.
 */
final class OfflineTimeValue {
    private static final Pattern EPOCH_SECONDS = Pattern.compile("[0-9]{10}"), EPOCH_MILLIS = Pattern.compile("[0-9]{13}"),
        OFFSET_DATE_TIME = Pattern.compile("([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\\.[0-9]{1,9})?)([+-])([0-9]{2})(?::?([0-9]{2}))?"),
        LINE_BREAK = Pattern.compile("\r\n|\n|\r");

    private OfflineTimeValue() { }

    /** @throws IllegalArgumentException for every value that is not one of the accepted forms */
    static Instant parse(String value) {
        if (value == null) throw new IllegalArgumentException("no time");
        String text = single(value);
        if (EPOCH_SECONDS.matcher(text).matches()) return Instant.ofEpochSecond(Long.parseLong(text));
        if (EPOCH_MILLIS.matcher(text).matches()) return Instant.ofEpochMilli(Long.parseLong(text));
        Matcher offset = OFFSET_DATE_TIME.matcher(text);
        if (offset.matches()) {
            String minutes = offset.group(4) == null ? "00" : offset.group(4);
            try { return OffsetDateTime.parse(offset.group(1) + offset.group(2) + offset.group(3) + ":" + minutes).toInstant(); }
            catch (RuntimeException invalid) { throw new IllegalArgumentException("not a time", invalid); }
        }
        try { return Instant.parse(text); }
        catch (RuntimeException invalid) { throw new IllegalArgumentException("not a time", invalid); }
    }

    private static String single(String value) {
        String[] lines = LINE_BREAK.split(value, -1);
        String first = lines[0].trim();
        for (int i = 1; i < lines.length; i++) if (!lines[i].trim().equals(first)) throw new IllegalArgumentException("lines differ");
        return first;
    }
}
