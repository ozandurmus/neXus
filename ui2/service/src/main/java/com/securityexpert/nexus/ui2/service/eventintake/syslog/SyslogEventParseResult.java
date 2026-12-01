package com.securityexpert.nexus.ui2.service.eventintake.syslog;

import java.util.Objects;

/**
 * Closed-schema result of parsing a single syslog frame through {@link SyslogEventAllowlistParser}.
 *
 * <p>Per {@code AGENTS.md} (Raw-evidence law, Identity law, Sensitive identity reporting law) and
 * {@code PO_DECISION_RECORD_2026_11_26_POLICY_CHANGE_EVENT_TRIGGER.md} §1.1 &amp; §2:
 * <ul>
 *   <li>Raw frame text, syslog {@code HOSTNAME}, administrator usernames, comments, IP addresses,
 *       rule/object names, and CLI commands are never retained.</li>
 *   <li>{@code opaqueTargetId} carries only proven opaque identifiers ({@code serial}, {@code devid},
 *       {@code dg_id}, {@code dev_oid}) as exact strings (never case-folded, stripped, or int-cast).</li>
 *   <li>{@code vendorDedupeToken} exists solely for immediate in-memory HMAC hashing via
 *       {@link EventDedupeKeyHasher} and is never emitted in {@link #toString()}.</li>
 * </ul>
 */
public final class SyslogEventParseResult {

    public enum Disposition {
        ACCEPTED,
        OVERSIZE,
        UNPARSABLE,
        NOT_ALLOWLISTED,
        NOT_EVALUABLE
    }

    public enum Vendor {
        CHECK_POINT,
        PALO_ALTO,
        FORTIGATE,
        FORTIMANAGER,
        CISCO_ASA,
        RELAY
    }

    public enum EventClass {
        POLICY_INSTALLED,
        CONFIG_COMMITTED,
        PANORAMA_PUSHED,
        MANAGER_INSTALLED,
        HEARTBEAT
    }

    public enum EventOutcome {
        SUCCEEDED,
        FAILED,
        SUBMITTED,
        /** No outcome field, an empty one, or an unrecognised value: never a successful install/commit. */
        UNKNOWN
    }

    private final Disposition disposition;
    private final SyslogFrameHeader header;
    private final Vendor vendor;
    private final EventClass eventClass;
    private final EventOutcome eventOutcome;
    private final String opaqueTargetId;
    private final String opaqueEmitterKey;
    private final String deviceEventTime;
    private final String vendorDedupeToken;
    private final String failureCode;

    private SyslogEventParseResult(
            Disposition disposition,
            SyslogFrameHeader header,
            Vendor vendor,
            EventClass eventClass,
            EventOutcome eventOutcome,
            String opaqueTargetId,
            String opaqueEmitterKey,
            String deviceEventTime,
            String vendorDedupeToken,
            String failureCode
    ) {
        this.disposition = Objects.requireNonNull(disposition, "disposition");
        this.header = header;
        this.vendor = vendor;
        this.eventClass = eventClass;
        this.eventOutcome = eventOutcome;
        this.opaqueTargetId = opaqueTargetId;
        this.opaqueEmitterKey = opaqueEmitterKey;
        this.deviceEventTime = deviceEventTime;
        this.vendorDedupeToken = vendorDedupeToken;
        this.failureCode = failureCode;
    }

    public static SyslogEventParseResult accepted(
            SyslogFrameHeader header,
            Vendor vendor,
            EventClass eventClass,
            EventOutcome eventOutcome,
            String opaqueTargetId,
            String opaqueEmitterKey,
            String deviceEventTime,
            String vendorDedupeToken
    ) {
        return new SyslogEventParseResult(
                Disposition.ACCEPTED,
                Objects.requireNonNull(header, "header"),
                Objects.requireNonNull(vendor, "vendor"),
                Objects.requireNonNull(eventClass, "eventClass"),
                Objects.requireNonNull(eventOutcome, "eventOutcome"),
                opaqueTargetId,
                opaqueEmitterKey,
                deviceEventTime,
                vendorDedupeToken,
                null
        );
    }

    public static SyslogEventParseResult oversize() {
        return new SyslogEventParseResult(
                Disposition.OVERSIZE, null, null, null, null, null, null, null, null, "FRAME_EXCEEDS_8192_BYTES");
    }

    public static SyslogEventParseResult unparsable(SyslogFrameHeader header, String failureCode) {
        return new SyslogEventParseResult(
                Disposition.UNPARSABLE, header, null, null, null, null, null, null, null, failureCode);
    }

    public static SyslogEventParseResult notAllowlisted(SyslogFrameHeader header) {
        return new SyslogEventParseResult(
                Disposition.NOT_ALLOWLISTED, header, null, null, null, null, null, null, null, null);
    }

    public static SyslogEventParseResult notEvaluable(SyslogFrameHeader header, String failureCode) {
        return new SyslogEventParseResult(
                Disposition.NOT_EVALUABLE, header, null, null, null, null, null, null, null, failureCode);
    }

    public Disposition disposition() {
        return disposition;
    }

    public SyslogFrameHeader header() {
        return header;
    }

    public Vendor vendor() {
        return vendor;
    }

    public EventClass eventClass() {
        return eventClass;
    }

    public EventOutcome eventOutcome() {
        return eventOutcome;
    }

    /** Exact opaque target identifier ({@code serial}, {@code devid}, {@code dg_id}, {@code dev_oid}), or {@code null}. */
    public String opaqueTargetId() {
        return opaqueTargetId;
    }

    /** Optional bounded relay-stamped {@code opaque_emitter_key}, or {@code null}. */
    public String opaqueEmitterKey() {
        return opaqueEmitterKey;
    }

    /** Raw device event timestamp string ({@code <= 64} chars, never timezone-converted), or {@code null}. */
    public String deviceEventTime() {
        return deviceEventTime;
    }

    /**
     * Bounded vendor dedupe token ({@code <= 256} chars) for immediate in-memory hashing via
     * {@link EventDedupeKeyHasher} only; never persisted raw or emitted by {@link #toString()}.
     */
    public String vendorDedupeToken() {
        return vendorDedupeToken;
    }

    /**
     * {@code true} only for an accepted event that carries a dedupe token. An accepted event without
     * one (no vendor id and no parsable event time) must never be deduplicated.
     */
    public boolean dedupable() {
        return disposition == Disposition.ACCEPTED && vendorDedupeToken != null;
    }

    /** Closed constant reason code when disposition is not {@link Disposition#ACCEPTED}, or {@code null}. */
    public String failureCode() {
        return failureCode;
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) {
            return true;
        }
        if (!(o instanceof SyslogEventParseResult other)) {
            return false;
        }
        return disposition == other.disposition
                && Objects.equals(header, other.header)
                && vendor == other.vendor
                && eventClass == other.eventClass
                && eventOutcome == other.eventOutcome
                && Objects.equals(opaqueTargetId, other.opaqueTargetId)
                && Objects.equals(opaqueEmitterKey, other.opaqueEmitterKey)
                && Objects.equals(deviceEventTime, other.deviceEventTime)
                && Objects.equals(vendorDedupeToken, other.vendorDedupeToken)
                && Objects.equals(failureCode, other.failureCode);
    }

    @Override
    public int hashCode() {
        return Objects.hash(
                disposition, header, vendor, eventClass, eventOutcome,
                opaqueTargetId, opaqueEmitterKey, deviceEventTime, vendorDedupeToken, failureCode);
    }

    /**
     * Privacy-safe string representation containing only closed enums, presence booleans, and
     * constant failure codes. Never includes {@code vendorDedupeToken}, {@code opaqueTargetId},
     * {@code opaqueEmitterKey}, or any raw frame values.
     */
    @Override
    public String toString() {
        return "SyslogEventParseResult{"
                + "disposition=" + disposition
                + ", vendor=" + vendor
                + ", eventClass=" + eventClass
                + ", eventOutcome=" + eventOutcome
                + ", hasOpaqueTargetId=" + (opaqueTargetId != null)
                + ", hasOpaqueEmitterKey=" + (opaqueEmitterKey != null)
                + ", hasDeviceEventTime=" + (deviceEventTime != null)
                + ", hasVendorDedupeToken=" + (vendorDedupeToken != null)
                + ", failureCode=" + failureCode
                + '}';
    }
}
