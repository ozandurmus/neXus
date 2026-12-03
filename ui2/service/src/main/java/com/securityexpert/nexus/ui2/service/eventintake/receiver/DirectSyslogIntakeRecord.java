package com.securityexpert.nexus.ui2.service.eventintake.receiver;

import com.securityexpert.nexus.ui2.service.eventintake.syslog.SyslogEventParseResult.EventClass;
import com.securityexpert.nexus.ui2.service.eventintake.syslog.SyslogEventParseResult.EventOutcome;
import com.securityexpert.nexus.ui2.service.eventintake.syslog.SyslogEventParseResult.Vendor;

import java.time.Instant;
import java.util.Objects;

/**
 * One accepted direct-syslog event, as handed to the intake store
 * ({@code PO_DECISION_RECORD_2026_12_02_EVENT_TRIGGER_DIRECT_UDP_SYSLOG.md} section 2, control 7).
 *
 * <p>Closed words, an opaque source id, a keyed dedupe hash and the receive time only: no raw line,
 * no sender address, no host name, no administrator or session name, no device event time text.</p>
 *
 * @param dedupeKey {@code hmac-sha256:<hex>}, or {@code null} when the event carried no dedupe token
 *                  (such an event is never deduplicated)
 */
public record DirectSyslogIntakeRecord(
        String sourceId,
        Vendor vendor,
        EventClass eventClass,
        EventOutcome eventOutcome,
        String dedupeKey,
        Instant receivedAt) {

    public DirectSyslogIntakeRecord {
        Objects.requireNonNull(sourceId, "sourceId");
        Objects.requireNonNull(vendor, "vendor");
        Objects.requireNonNull(eventClass, "eventClass");
        Objects.requireNonNull(eventOutcome, "eventOutcome");
        Objects.requireNonNull(receivedAt, "receivedAt");
        if (dedupeKey != null && !dedupeKey.startsWith("hmac-sha256:")) {
            throw new IllegalArgumentException("dedupeKey must be a keyed hash");
        }
    }
}
