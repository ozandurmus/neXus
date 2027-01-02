package com.securityexpert.nexus.ui2.service.eventintake.receiver;

import com.securityexpert.nexus.ui2.service.eventintake.syslog.SyslogEventAllowlistParser.AuditWords;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Map;
import java.util.TreeMap;
import java.util.logging.Logger;
import java.util.stream.Collectors;

/**
 * Counts, for one clock hour, the messages that were not allow-listed and the object types of changes that are on no list, and
 * writes them as one log line, so that the words a real server sends are measured and not guessed
 * ({@code PO_DECISION_RECORD_2026_12_28_POLICY_READ_AT_PUBLISH.md}, addendum of 2027-01-01). An hour with neither writes nothing.
 *
 * <p>Only the shaped values of {@link AuditWords} reach this class. They are read for Check Point sources only: in another
 * vendor's log a key of the same name can hold free text (the {@code subject} of a mail log), so those messages are counted per
 * vendor as {@code NOT_READ}. Not thread-safe; the receiver calls it under its own lock.</p>
 */
final class UnlistedMessageWords {

    static final Logger LOG = Logger.getLogger(UnlistedMessageWords.class.getName());

    /** Different pairs, and different object types, kept per hour; the rest is one count each. */
    static final int MAX_DIFFERENT_PER_HOUR = 50;

    private final Map<String, Long> messages = new TreeMap<>();
    private final Map<String, Long> objectTypes = new TreeMap<>();
    private long otherMessages;
    private long otherObjectTypes;
    private Instant hour;

    /** One message that was not allow-listed; {@code words} null: not read. */
    void notAllowlisted(SourceVendor vendor, AuditWords words, Instant now) {
        startHour(now);
        String pair = words == null ? vendor + " NOT_READ"
                : vendor + " operation=\"" + words.operation() + "\" subject=\"" + words.subject() + '"';
        if (!add(messages, pair)) {
            otherMessages++;
        }
    }

    /** One accepted change whose object type is on no list. */
    void unlistedObjectType(SourceVendor vendor, AuditWords words, Instant now) {
        startHour(now);
        if (!add(objectTypes, vendor + " objecttype=\"" + words.objectType() + '"')) {
            otherObjectTypes++;
        }
    }

    /** Writes the counts of an hour that is over. */
    void writeWhenHourIsOver(Instant now) {
        if (hour != null && !now.truncatedTo(ChronoUnit.HOURS).equals(hour)) {
            write();
        }
    }

    /** Writes what was counted so far (at shutdown). */
    void write() {
        if (hour == null) {
            return;
        }
        LOG.info("[EVENT_INTAKE_UNLISTED] hour " + hour + "; messages not allow-listed: " + text(messages) + ", other pairs "
                + otherMessages + "; object types of changes: " + text(objectTypes) + ", other types " + otherObjectTypes);
        messages.clear();
        objectTypes.clear();
        otherMessages = 0;
        otherObjectTypes = 0;
        hour = null;
    }

    private void startHour(Instant now) {
        writeWhenHourIsOver(now);
        hour = now.truncatedTo(ChronoUnit.HOURS);
    }

    private static boolean add(Map<String, Long> counts, String key) {
        if (!counts.containsKey(key) && counts.size() >= MAX_DIFFERENT_PER_HOUR) {
            return false;
        }
        counts.merge(key, 1L, Long::sum);
        return true;
    }

    private static String text(Map<String, Long> counts) {
        return counts.isEmpty() ? "none"
                : counts.entrySet().stream().map(e -> e.getKey() + " " + e.getValue()).collect(Collectors.joining(", "));
    }
}
