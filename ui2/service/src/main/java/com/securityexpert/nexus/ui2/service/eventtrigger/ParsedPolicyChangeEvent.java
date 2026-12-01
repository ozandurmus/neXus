package com.securityexpert.nexus.ui2.service.eventtrigger;

import java.util.Objects;
import java.util.regex.Pattern;

/**
 * Closed, immutable domain representation of an allowlisted policy-change or relay heartbeat event.
 *
 * <p>Enforces the repository raw-evidence and anti-hostname-join laws ({@code AGENTS.md},
 * {@code PO_DECISION_RECORD_2026_11_26_POLICY_CHANGE_EVENT_TRIGGER.md} Q1 and §2): only closed
 * enums, bounded opaque tokens, a verbatim device timestamp string, and a keyed HMAC-SHA256
 * {@code dedupeKey} may cross the parser boundary. Raw message text, hostnames ({@code Device Name},
 * {@code HOSTNAME}, {@code host}, {@code dvc}, {@code orig_host}), {@code administrator},
 * {@code client_ip}, {@code session_name}, and {@code session_description} are structurally absent.</p>
 */
public record ParsedPolicyChangeEvent(
        Vendor vendor,
        EventClass eventClass,
        EventOutcome eventOutcome,
        Integer operationNo,
        String opaqueEmitterKey,
        String opaqueTargetId,
        String deviceEventTime,
        String dedupeKey) {

    public static final int MAX_OPAQUE_TOKEN_LENGTH = 128;
    public static final int MAX_DEVICE_EVENT_TIME_LENGTH = 64;

    private static final Pattern LOWERCASE_HEX_64 = Pattern.compile("^[0-9a-f]{64}$");

    public enum ParseOutcome {
        PARSED,
        NOT_ALLOWLISTED,
        UNPARSABLE,
        OVERSIZE,
        FRAME_ERROR
    }

    public enum Vendor {
        CHECK_POINT,
        PALO_ALTO,
        FORTIGATE,
        FORTIMANAGER,
        CISCO_ASA
    }

    public enum EventClass {
        POLICY_INSTALLED,
        POLICY_UNINSTALLED,
        CONFIG_COMMITTED,
        PANORAMA_PUSHED,
        MANAGER_INSTALLED,
        HEARTBEAT
    }

    public enum EventOutcome {
        SUCCEEDED,
        FAILED,
        UNKNOWN
    }

    /**
     * Immutable outcome wrapper returned by event parsers. {@code event} is non-null if and only
     * if {@code outcome == ParseOutcome.PARSED}.
     */
    public record ParseResult(ParseOutcome outcome, ParsedPolicyChangeEvent event) {

        public ParseResult {
            Objects.requireNonNull(outcome, "outcome");
            if (outcome == ParseOutcome.PARSED && event == null) {
                throw new IllegalArgumentException("PARSED outcome requires a non-null event");
            }
            if (outcome != ParseOutcome.PARSED && event != null) {
                throw new IllegalArgumentException("non-PARSED outcome must not carry an event");
            }
        }

        public boolean isParsed() {
            return outcome == ParseOutcome.PARSED;
        }

        public static ParseResult parsed(ParsedPolicyChangeEvent event) {
            return new ParseResult(ParseOutcome.PARSED, Objects.requireNonNull(event, "event"));
        }

        public static ParseResult notAllowlisted() {
            return new ParseResult(ParseOutcome.NOT_ALLOWLISTED, null);
        }

        public static ParseResult unparsable() {
            return new ParseResult(ParseOutcome.UNPARSABLE, null);
        }

        public static ParseResult oversize() {
            return new ParseResult(ParseOutcome.OVERSIZE, null);
        }

        public static ParseResult frameError() {
            return new ParseResult(ParseOutcome.FRAME_ERROR, null);
        }
    }

    public ParsedPolicyChangeEvent {
        Objects.requireNonNull(vendor, "vendor");
        Objects.requireNonNull(eventClass, "eventClass");
        Objects.requireNonNull(eventOutcome, "eventOutcome");
        Objects.requireNonNull(dedupeKey, "dedupeKey");
        if (!LOWERCASE_HEX_64.matcher(dedupeKey).matches()) {
            throw new IllegalArgumentException("dedupeKey must be a 64-character lowercase hex HMAC-SHA256 digest");
        }
        validateBoundedOptionalToken("opaqueEmitterKey", opaqueEmitterKey, MAX_OPAQUE_TOKEN_LENGTH);
        validateBoundedOptionalToken("opaqueTargetId", opaqueTargetId, MAX_OPAQUE_TOKEN_LENGTH);
        validateBoundedOptionalToken("deviceEventTime", deviceEventTime, MAX_DEVICE_EVENT_TIME_LENGTH);
    }

    private static void validateBoundedOptionalToken(String fieldName, String value, int maxLength) {
        if (value == null) {
            return;
        }
        if (value.isEmpty() || value.length() > maxLength) {
            throw new IllegalArgumentException(fieldName + " length out of bounds");
        }
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c < 0x20 || c == 0x7F) {
                throw new IllegalArgumentException(fieldName + " must not contain control characters");
            }
        }
    }
}
