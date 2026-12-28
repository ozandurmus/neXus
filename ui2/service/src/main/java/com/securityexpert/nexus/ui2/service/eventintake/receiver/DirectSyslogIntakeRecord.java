package com.securityexpert.nexus.ui2.service.eventintake.receiver;

import com.securityexpert.nexus.ui2.service.eventintake.syslog.SyslogEventParseResult.EventClass;
import com.securityexpert.nexus.ui2.service.eventintake.syslog.SyslogEventParseResult.EventOutcome;
import com.securityexpert.nexus.ui2.service.eventintake.syslog.SyslogEventParseResult.SessionFields;

import java.time.Instant;
import java.util.Objects;

/**
 * One accepted direct-syslog event, as handed to the intake store
 * ({@code PO_DECISION_RECORD_2026_12_02_EVENT_TRIGGER_DIRECT_UDP_SYSLOG.md} section 2, control 7).
 *
 * <p>Closed words, an opaque source id, a keyed dedupe hash and the receive time only: no raw line,
 * no sender address, no host name, no administrator or session name, no device event time text. A publish or a change frame
 * ({@code PO_DECISION_RECORD_2026_12_28_POLICY_READ_AT_PUBLISH.md}) adds its opaque session uid, for a change the opaque
 * object uid and two closed words, and the event time as an instant.</p>
 *
 * @param dedupeKey {@code hmac-sha256:<hex>}, or {@code null} when the event carried no dedupe token
 *                  (such an event is never deduplicated)
 * @param session   present exactly for a publish and a change frame
 * @param eventTime the frame's own time of a publish or change frame, or {@code null} when it is not an instant
 */
public record DirectSyslogIntakeRecord(
        String sourceId,
        SourceVendor vendor,
        EventClass eventClass,
        EventOutcome eventOutcome,
        String dedupeKey,
        Instant receivedAt,
        SessionFields session,
        Instant eventTime) {

    /** An install, commit, push or heartbeat event: no session. */
    public DirectSyslogIntakeRecord(String sourceId, SourceVendor vendor, EventClass eventClass, EventOutcome eventOutcome,
            String dedupeKey, Instant receivedAt) {
        this(sourceId, vendor, eventClass, eventOutcome, dedupeKey, receivedAt, null, null);
    }

    public DirectSyslogIntakeRecord {
        Objects.requireNonNull(sourceId, "sourceId");
        Objects.requireNonNull(vendor, "vendor");
        Objects.requireNonNull(eventClass, "eventClass");
        Objects.requireNonNull(eventOutcome, "eventOutcome");
        Objects.requireNonNull(receivedAt, "receivedAt");
        if (dedupeKey != null && !dedupeKey.startsWith("hmac-sha256:")) {
            throw new IllegalArgumentException("dedupeKey must be a keyed hash");
        }
        boolean sessionClass = eventClass == EventClass.POLICY_PUBLISHED || eventClass == EventClass.POLICY_CHANGE;
        if (sessionClass != (session != null)
                || (session != null && (eventClass == EventClass.POLICY_CHANGE) != (session.objectUid() != null))) {
            throw new IllegalArgumentException("session fields do not match the event class");
        }
    }
}
