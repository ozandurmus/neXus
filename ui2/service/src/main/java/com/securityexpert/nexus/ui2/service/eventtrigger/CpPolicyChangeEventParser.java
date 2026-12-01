package com.securityexpert.nexus.ui2.service.eventtrigger;

import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.core.StreamReadConstraints;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.service.eventtrigger.ParsedPolicyChangeEvent.EventClass;
import com.securityexpert.nexus.ui2.service.eventtrigger.ParsedPolicyChangeEvent.EventOutcome;
import com.securityexpert.nexus.ui2.service.eventtrigger.ParsedPolicyChangeEvent.ParseResult;
import com.securityexpert.nexus.ui2.service.eventtrigger.ParsedPolicyChangeEvent.Vendor;

/**
 * Pure allowlist parser for Check Point MDS audit events (Phase 1 pilot, {@code Q3}).
 *
 * <p>Accepts RFC 5424 syslog, RFC 3164 syslog, or standalone JSON/Splunk payloads carrying
 * Check Point audit operation numbers {@code 7} (Install Security policy), {@code 8} (Uninstall
 * Security policy), {@code 39}/{@code 41} (MDS Install Last Policy), {@code 40} (MDS Assign Global
 * Policy), or an allowlisted relay {@code HEARTBEAT}. Non-allowlisted messages (including Security
 * / traffic logs and other audit operations) are rejected immediately as
 * {@code NOT_ALLOWLISTED} before field extraction.</p>
 *
 * <p>Enforces the repository anti-hostname-join and raw-evidence laws ({@code AGENTS.md},
 * {@code PO_DECISION_RECORD_2026_11_26_POLICY_CHANGE_EVENT_TRIGGER.md} {@code Q1}):
 * {@code Device Name}, {@code HOSTNAME}, {@code host}, {@code dvc}, {@code orig_host},
 * {@code administrator}, {@code client_ip}, and {@code session_description} are explicitly ignored
 * and never populate any field of {@link ParsedPolicyChangeEvent}. {@code loguid} and
 * {@code session_name} are hashed immediately via {@link PolicyChangeDedupeHasher} and discarded.</p>
 */
public final class CpPolicyChangeEventParser {

    public static final int MAX_FRAME_BYTES = SyslogOctetFrameReader.MAX_FRAME_BYTES;
    private static final int MAX_OUTCOME_TOKEN_LENGTH = 32;
    private static final int MAX_LOGUID_LENGTH = 128;
    private static final int MAX_SESSION_NAME_LENGTH = 256;

    private static final Set<Integer> ALLOWLISTED_INSTALL_OPS = Set.of(7, 39, 40, 41);
    private static final int UNINSTALL_OP = 8;

    private static final Pattern RFC5424_TIMESTAMP = Pattern.compile(
            "^(?:-|(\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}(?:\\.\\d{1,6})?(?:Z|[+-]\\d{2}:\\d{2})))$");

    private static final Pattern RFC3164_HEADER = Pattern.compile(
            "^(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) (?: [1-9]|[0-2][0-9]|3[01]|[1-9]) "
                    + "(?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9] ([!-~]{1,255}) (.*)$");

    // Fast pre-filter: checks for allowlisted CP operation numbers (7, 8, 39, 40, 41) or HEARTBEAT
    // before running full KV or JSON extraction.
    private static final Pattern FAST_PREFILTER = Pattern.compile(
            "(?:(?i:operation(?:[ _]number|_no|No))\"?\\s*[:=]\\s*\"?(?:7|8|39|40|41)(?![0-9])|HEARTBEAT)");

    private static final Pattern OPERATION_NO_TOKEN = Pattern.compile("^[0-9]{1,5}$");
    private static final Pattern OPAQUE_TOKEN = Pattern.compile("^[A-Za-z0-9._:@/-]{1,128}$");
    private static final Pattern DEVICE_EVENT_TIME_TOKEN = Pattern.compile("^[0-9A-Za-z :T+._/-]{1,64}$");
    private static final Pattern OUTCOME_TOKEN = Pattern.compile("^[A-Za-z0-9 _.-]{1,32}$");
    private static final Pattern LOGUID_TOKEN = Pattern.compile("^[A-Za-z0-9_{}:.-]{1,128}$");

    private static final Set<String> IGNORED_FIELDS = Set.of(
            "device name", "device_name", "devicename",
            "hostname", "host", "dvc", "orig_host", "orig", "origin",
            "administrator", "admin", "user",
            "client_ip", "src", "dst",
            "session_description", "objectname", "objecttype",
            "fieldschanges", "logic changes", "subject", "msg", "message");

    private static final ObjectMapper STRICT_JSON = createStrictMapper();

    private final PolicyChangeDedupeHasher dedupeHasher;

    public CpPolicyChangeEventParser(PolicyChangeDedupeHasher dedupeHasher) {
        this.dedupeHasher = Objects.requireNonNull(dedupeHasher, "dedupeHasher");
    }

    public ParseResult parse(String rawFrame, String eventSourceId) {
        return parse(rawFrame, eventSourceId, null);
    }

    public ParseResult parse(String rawFrame, String eventSourceId, String resolvedScopeRef) {
        Objects.requireNonNull(eventSourceId, "eventSourceId");
        if (rawFrame == null || rawFrame.isEmpty()) {
            return ParseResult.unparsable();
        }
        byte[] utf8 = rawFrame.getBytes(StandardCharsets.UTF_8);
        int byteLen = utf8.length;
        java.util.Arrays.fill(utf8, (byte) 0);
        if (byteLen > MAX_FRAME_BYTES) {
            return ParseResult.oversize();
        }

        String frame = stripSingleTrailingLineEnding(rawFrame);
        if (frame.isEmpty() || containsDisallowedControlChar(frame)) {
            return ParseResult.unparsable();
        }

        Envelope envelope = parseEnvelope(frame);
        if (envelope == null) {
            return ParseResult.unparsable();
        }

        // Fast pre-filter before any field extraction or JSON object deserialization.
        if (!matchesFastPrefilter(envelope)) {
            if (envelope.standaloneJson && !isSyntacticallyValidJsonObject(envelope.body)) {
                return ParseResult.unparsable();
            }
            return ParseResult.notAllowlisted();
        }

        ExtractedFields extracted = extractClosedFields(envelope);
        if (extracted == null) {
            return ParseResult.unparsable();
        }

        return buildResult(extracted, envelope.headerTimestamp, eventSourceId, resolvedScopeRef);
    }

    private ParseResult buildResult(
            ExtractedFields extracted,
            String headerTimestamp,
            String eventSourceId,
            String resolvedScopeRef) {

        boolean isHeartbeat = "HEARTBEAT".equals(extracted.messageType)
                || "HEARTBEAT".equals(extracted.eventClassToken);

        EventClass eventClass;
        Integer operationNo = null;

        if (extracted.operationNoRaw != null) {
            String opRaw = extracted.operationNoRaw.trim();
            if (!OPERATION_NO_TOKEN.matcher(opRaw).matches()) {
                return ParseResult.unparsable();
            }
            if (isHeartbeat) {
                // Contradictory message type / operation number: fail closed.
                return ParseResult.unparsable();
            }
            int parsedOp = Integer.parseInt(opRaw);
            if (ALLOWLISTED_INSTALL_OPS.contains(parsedOp)) {
                eventClass = EventClass.POLICY_INSTALLED;
                operationNo = parsedOp;
            } else if (parsedOp == UNINSTALL_OP) {
                eventClass = EventClass.POLICY_UNINSTALLED;
                operationNo = parsedOp;
            } else {
                return ParseResult.notAllowlisted();
            }
        } else if (isHeartbeat) {
            eventClass = EventClass.HEARTBEAT;
        } else {
            return ParseResult.notAllowlisted();
        }

        EventOutcome eventOutcome = parseOutcome(extracted.outcomeRaw, eventClass);
        if (eventOutcome == null) {
            return ParseResult.unparsable();
        }

        String opaqueEmitterKey = validateOptionalToken(extracted.opaqueEmitterKeyRaw, OPAQUE_TOKEN,
                ParsedPolicyChangeEvent.MAX_OPAQUE_TOKEN_LENGTH);
        if (extracted.opaqueEmitterKeyRaw != null && opaqueEmitterKey == null) {
            return ParseResult.unparsable();
        }

        String rawEventTime = extracted.deviceEventTimeRaw != null ? extracted.deviceEventTimeRaw : headerTimestamp;
        String deviceEventTime = validateOptionalToken(rawEventTime, DEVICE_EVENT_TIME_TOKEN,
                ParsedPolicyChangeEvent.MAX_DEVICE_EVENT_TIME_LENGTH);
        if (rawEventTime != null && deviceEventTime == null) {
            return ParseResult.unparsable();
        }

        String loguid = validateOptionalToken(extracted.loguidRaw, LOGUID_TOKEN, MAX_LOGUID_LENGTH);
        if (extracted.loguidRaw != null && loguid == null) {
            return ParseResult.unparsable();
        }

        String sessionName = null;
        if (extracted.sessionNameRaw != null) {
            if (extracted.sessionNameRaw.isEmpty()
                    || extracted.sessionNameRaw.length() > MAX_SESSION_NAME_LENGTH
                    || containsAnyControlChar(extracted.sessionNameRaw)) {
                return ParseResult.unparsable();
            }
            sessionName = extracted.sessionNameRaw;
        }

        // Hash dedupe material immediately and discard raw loguid / session_name.
        // When the caller could not resolve the scope before parsing (multiplexed relay), the opaque
        // emitter key is folded into the scope component so distinct domains never share a dedupe key.
        String dedupeScope = resolvedScopeRef;
        if (dedupeScope == null && opaqueEmitterKey != null) {
            dedupeScope = "emitter:" + opaqueEmitterKey;
        }
        String dedupeKey;
        if (loguid != null) {
            dedupeKey = dedupeHasher.computeDedupeKey(eventSourceId, dedupeScope, eventClass, loguid);
        } else {
            String fallbackToken = sessionName != null ? sessionName : opaqueEmitterKey;
            dedupeKey = dedupeHasher.computeFallbackDedupeKey(
                    eventSourceId, dedupeScope, eventClass, operationNo, deviceEventTime, fallbackToken);
        }

        // Hard anti-hostname-join enforcement: opaqueTargetId is always null for Check Point MDS audit events.
        ParsedPolicyChangeEvent event = new ParsedPolicyChangeEvent(
                Vendor.CHECK_POINT,
                eventClass,
                eventOutcome,
                operationNo,
                opaqueEmitterKey,
                null,
                deviceEventTime,
                dedupeKey);
        return ParseResult.parsed(event);
    }

    private static EventOutcome parseOutcome(String rawOutcome, EventClass eventClass) {
        if (rawOutcome == null) {
            return eventClass == EventClass.HEARTBEAT ? EventOutcome.SUCCEEDED : EventOutcome.UNKNOWN;
        }
        String trimmed = rawOutcome.trim();
        if (trimmed.isEmpty() || trimmed.length() > MAX_OUTCOME_TOKEN_LENGTH
                || !OUTCOME_TOKEN.matcher(trimmed).matches()) {
            return null;
        }
        return switch (trimmed.toLowerCase(Locale.ROOT)) {
            case "succeeded", "success", "ok", "passed" -> EventOutcome.SUCCEEDED;
            case "failed", "failure", "error", "denied", "rejected" -> EventOutcome.FAILED;
            case "unknown" -> EventOutcome.UNKNOWN;
            default -> EventOutcome.UNKNOWN;
        };
    }

    private static String validateOptionalToken(String raw, Pattern pattern, int maxLength) {
        if (raw == null) {
            return null;
        }
        if (raw.isEmpty() || raw.length() > maxLength || containsAnyControlChar(raw)) {
            return null;
        }
        if (!pattern.matcher(raw).matches()) {
            return null;
        }
        return raw;
    }

    private static boolean matchesFastPrefilter(Envelope envelope) {
        if ("HEARTBEAT".equals(envelope.msgId)) {
            return true;
        }
        if (envelope.structuredData != null && FAST_PREFILTER.matcher(envelope.structuredData).find()) {
            return true;
        }
        return envelope.body != null && FAST_PREFILTER.matcher(envelope.body).find();
    }

    private record Envelope(
            boolean standaloneJson,
            String headerTimestamp,
            String msgId,
            String structuredData,
            String body) {}

    private static Envelope parseEnvelope(String frame) {
        if (frame.charAt(0) == '{') {
            String trimmed = frame.trim();
            if (!trimmed.endsWith("}")) {
                return null;
            }
            return new Envelope(true, null, null, null, trimmed);
        }
        if (frame.charAt(0) != '<') {
            return null;
        }

        int priEnd = frame.indexOf('>');
        if (priEnd < 2 || priEnd > 4) {
            return null;
        }
        int pri = 0;
        for (int i = 1; i < priEnd; i++) {
            char c = frame.charAt(i);
            if (c < '0' || c > '9') {
                return null;
            }
            pri = pri * 10 + (c - '0');
        }
        if (pri > 191 || priEnd + 1 >= frame.length()) {
            return null;
        }

        String afterPri = frame.substring(priEnd + 1);
        if (afterPri.startsWith("1 ")) {
            return parseRfc5424(afterPri.substring(2));
        }
        return parseRfc3164(afterPri);
    }

    private static Envelope parseRfc5424(String rest) {
        // TIMESTAMP SP HOSTNAME SP APP-NAME SP PROCID SP MSGID SP STRUCTURED-DATA [SP MSG]
        String[] parts = new String[5];
        int pos = 0;
        for (int i = 0; i < 5; i++) {
            int sp = rest.indexOf(' ', pos);
            if (sp <= pos) {
                return null;
            }
            parts[i] = rest.substring(pos, sp);
            if (!isPrintableAsciiToken(parts[i])) {
                return null;
            }
            pos = sp + 1;
            if (pos >= rest.length()) {
                return null;
            }
        }

        String ts = parts[0];
        if (!RFC5424_TIMESTAMP.matcher(ts).matches()) {
            return null;
        }
        String headerTs = "-".equals(ts) ? null : ts;
        // parts[1] is RFC 5424 HOSTNAME — explicitly ignored and never retained.
        String msgId = "-".equals(parts[4]) ? null : parts[4];

        String sdAndMsg = rest.substring(pos);
        String structuredData = null;
        String msg = "";

        if (sdAndMsg.startsWith("-")) {
            if (sdAndMsg.length() == 1) {
                msg = "";
            } else if (sdAndMsg.charAt(1) == ' ') {
                msg = sdAndMsg.substring(2);
            } else {
                return null;
            }
        } else if (sdAndMsg.startsWith("[")) {
            int idx = scanStructuredDataEnd(sdAndMsg);
            if (idx < 0) {
                return null;
            }
            structuredData = sdAndMsg.substring(0, idx);
            if (idx < sdAndMsg.length()) {
                if (sdAndMsg.charAt(idx) != ' ') {
                    return null;
                }
                msg = sdAndMsg.substring(idx + 1);
            }
        } else {
            return null;
        }

        return new Envelope(false, headerTs, msgId, structuredData, msg);
    }

    private static Envelope parseRfc3164(String afterPri) {
        Matcher m = RFC3164_HEADER.matcher(afterPri);
        if (!m.matches()) {
            return null;
        }
        // Group 1 = month; timestamp is up to the space before HOSTNAME (group 2).
        int hostStart = m.start(2);
        String headerTs = afterPri.substring(0, hostStart - 1);
        // Group 2 is RFC 3164 HOSTNAME — explicitly ignored and never retained.
        String msg = m.group(3);
        return new Envelope(false, headerTs, null, null, msg);
    }

    private static int scanStructuredDataEnd(String s) {
        int i = 0;
        int n = s.length();
        boolean sawElement = false;
        while (i < n && s.charAt(i) == '[') {
            sawElement = true;
            i++;
            boolean inQuotes = false;
            boolean closed = false;
            while (i < n) {
                char c = s.charAt(i);
                if (inQuotes) {
                    if (c == '\\') {
                        i += 2;
                        continue;
                    }
                    if (c == '"') {
                        inQuotes = false;
                    }
                } else {
                    if (c == '"') {
                        inQuotes = true;
                    } else if (c == ']') {
                        i++;
                        closed = true;
                        break;
                    } else if (c == '[') {
                        return -1;
                    }
                }
                i++;
            }
            if (!closed || inQuotes) {
                return -1;
            }
        }
        return sawElement ? i : -1;
    }

    private static final class ExtractedFields {
        String operationNoRaw;
        String outcomeRaw;
        String opaqueEmitterKeyRaw;
        String deviceEventTimeRaw;
        String loguidRaw;
        String sessionNameRaw;
        String messageType;
        String eventClassToken;

        void accept(String rawKey, String rawValue) {
            if (rawKey == null || rawValue == null) {
                return;
            }
            String key = rawKey.trim().toLowerCase(Locale.ROOT);
            if (key.isEmpty() || IGNORED_FIELDS.contains(key)) {
                return;
            }
            switch (key) {
                case "operation_number", "operation number", "operation_no", "operationno" -> {
                    if (operationNoRaw == null) {
                        operationNoRaw = rawValue;
                    }
                }
                case "event_outcome", "audit_status", "status", "result", "operation_status" -> {
                    if (outcomeRaw == null) {
                        outcomeRaw = rawValue;
                    }
                }
                case "opaque_emitter_key" -> {
                    if (opaqueEmitterKeyRaw == null) {
                        opaqueEmitterKeyRaw = rawValue;
                    }
                }
                case "device_event_time", "time", "timestamp" -> {
                    if (deviceEventTimeRaw == null) {
                        deviceEventTimeRaw = rawValue;
                    }
                }
                case "loguid" -> {
                    if (loguidRaw == null) {
                        loguidRaw = rawValue;
                    }
                }
                case "session_name" -> {
                    if (sessionNameRaw == null) {
                        sessionNameRaw = rawValue;
                    }
                }
                case "message_type" -> {
                    if (messageType == null) {
                        messageType = rawValue.trim();
                    }
                }
                case "event_class" -> {
                    if (eventClassToken == null) {
                        eventClassToken = rawValue.trim();
                    }
                }
                default -> {
                    // Closed allowlist: all other fields are ignored and discarded.
                }
            }
        }
    }

    private static ExtractedFields extractClosedFields(Envelope envelope) {
        ExtractedFields fields = new ExtractedFields();
        if (envelope.structuredData != null) {
            if (!extractFromStructuredData(envelope.structuredData, fields)) {
                return null;
            }
        }
        String body = envelope.body == null ? "" : envelope.body.trim();
        if (body.startsWith("\uFEFF")) {
            body = body.substring(1).trim();
        }
        int tagEnd = body.indexOf(": {");
        if (tagEnd > 0 && body.indexOf('{') == tagEnd + 2 && isSyslogTag(body.substring(0, tagEnd))) {
            body = body.substring(tagEnd + 2).trim();
        }
        if (!body.isEmpty()) {
            if (body.startsWith("{")) {
                if (!extractFromJson(body, fields)) {
                    return null;
                }
            } else if (!extractFromKvBody(body, fields)) {
                return null;
            }
        }
        return fields;
    }

    private static boolean extractFromStructuredData(String sd, ExtractedFields fields) {
        int i = 0;
        int n = sd.length();
        while (i < n) {
            if (sd.charAt(i) != '[') {
                return false;
            }
            i++;
            // Skip SD-ID up to first space or ']'
            while (i < n && sd.charAt(i) != ' ' && sd.charAt(i) != ']') {
                i++;
            }
            while (i < n && sd.charAt(i) != ']') {
                while (i < n && sd.charAt(i) == ' ') {
                    i++;
                }
                if (i >= n || sd.charAt(i) == ']') {
                    break;
                }
                int eq = i;
                while (eq < n) {
                    char pc = sd.charAt(eq);
                    if (pc == '=') {
                        break;
                    }
                    if (pc == ' ' || pc == ']' || pc == '"') {
                        return false;
                    }
                    eq++;
                }
                if (eq <= i || eq + 1 >= n || sd.charAt(eq + 1) != '"') {
                    return false;
                }
                String key = sd.substring(i, eq);
                i = eq + 2;
                StringBuilder value = new StringBuilder();
                boolean closedQuote = false;
                while (i < n) {
                    char c = sd.charAt(i);
                    if (c == '\\' && i + 1 < n) {
                        value.append(sd.charAt(i + 1));
                        i += 2;
                        continue;
                    }
                    if (c == '"') {
                        i++;
                        closedQuote = true;
                        break;
                    }
                    value.append(c);
                    i++;
                }
                if (!closedQuote) {
                    return false;
                }
                fields.accept(key, value.toString());
            }
            if (i >= n || sd.charAt(i) != ']') {
                return false;
            }
            i++;
        }
        return true;
    }

    private static boolean extractFromJson(String json, ExtractedFields fields) {
        try {
            JsonNode root = STRICT_JSON.readTree(json);
            if (root == null || !root.isObject()) {
                return false;
            }
            var it = root.fields();
            while (it.hasNext()) {
                Map.Entry<String, JsonNode> entry = it.next();
                String key = entry.getKey();
                JsonNode val = entry.getValue();
                if (val == null || val.isNull()) {
                    continue;
                }
                String lower = key.trim().toLowerCase(Locale.ROOT);
                if (IGNORED_FIELDS.contains(lower)) {
                    continue;
                }
                if (!isAllowlistedKey(lower)) {
                    continue;
                }
                if (!val.isValueNode()) {
                    return false;
                }
                fields.accept(key, val.asText());
            }
            return true;
        } catch (JsonProcessingException e) {
            return false;
        }
    }

    private static boolean isAllowlistedKey(String lowerKey) {
        return switch (lowerKey) {
            case "operation_number", "operation number", "operation_no", "operationno",
                    "event_outcome", "audit_status", "status", "result", "operation_status",
                    "opaque_emitter_key",
                    "device_event_time", "time", "timestamp",
                    "loguid", "session_name",
                    "message_type", "event_class" -> true;
            default -> false;
        };
    }

    private static boolean isSyslogTag(String tag) {
        if (tag.isEmpty() || tag.length() > 48) {
            return false;
        }
        for (int i = 0; i < tag.length(); i++) {
            char c = tag.charAt(i);
            if (!(Character.isLetterOrDigit(c) && c < 0x80) && c != '_' && c != '-' && c != '.'
                    && c != '[' && c != ']' && c != '/') {
                return false;
            }
        }
        return true;
    }

    private static boolean extractFromKvBody(String body, ExtractedFields fields) {
        // Linear-time KV scanner supporting both semicolon-delimited ("operation number=\"7\"; ...")
        // and space-delimited ("operation_number=7 audit_status=\"Success\"") Check Point / Splunk KV.
        Map<String, String> seen = new HashMap<>();
        int n = body.length();
        int i = 0;
        String prevBareWord = null;

        while (i < n) {
            while (i < n && isKvSeparator(body.charAt(i))) {
                if (body.charAt(i) == ';' || body.charAt(i) == ',') {
                    prevBareWord = null;
                }
                i++;
            }
            if (i >= n) {
                break;
            }

            // Skip optional syslog tag prefix such as "CheckPoint:" before KV pairs.
            int tokenStart = i;
            while (i < n && body.charAt(i) != '=' && !isKvSeparator(body.charAt(i))) {
                i++;
            }
            if (i >= n || body.charAt(i) != '=') {
                String word = body.substring(tokenStart, i);
                if (word.endsWith(":")) {
                    prevBareWord = null;
                } else {
                    prevBareWord = word;
                }
                continue;
            }

            String key = body.substring(tokenStart, i).trim();
            if ("number".equalsIgnoreCase(key) && "operation".equalsIgnoreCase(prevBareWord)) {
                key = "operation number";
            } else if ("name".equalsIgnoreCase(key) && "device".equalsIgnoreCase(prevBareWord)) {
                key = "device name";
            }
            prevBareWord = null;

            i++; // consume '='
            if (i >= n) {
                break;
            }

            String value;
            if (body.charAt(i) == '"') {
                i++;
                StringBuilder sb = new StringBuilder();
                boolean closedQuote = false;
                while (i < n) {
                    char c = body.charAt(i);
                    if (c == '\\' && i + 1 < n) {
                        sb.append(body.charAt(i + 1));
                        i += 2;
                        continue;
                    }
                    if (c == '"') {
                        i++;
                        closedQuote = true;
                        break;
                    }
                    sb.append(c);
                    i++;
                }
                if (!closedQuote) {
                    return false;
                }
                value = sb.toString();
            } else {
                int valStart = i;
                while (i < n && !isKvSeparator(body.charAt(i))) {
                    i++;
                }
                value = body.substring(valStart, i);
            }

            String lower = key.toLowerCase(Locale.ROOT);
            if (!seen.containsKey(lower)) {
                seen.put(lower, value);
                fields.accept(key, value);
            }
        }
        return true;
    }

    private static boolean isKvSeparator(char c) {
        return c == ' ' || c == '\t' || c == ';' || c == ',';
    }

    private static boolean isSyntacticallyValidJsonObject(String json) {
        try {
            JsonNode root = STRICT_JSON.readTree(json);
            return root != null && root.isObject();
        } catch (JsonProcessingException e) {
            return false;
        }
    }

    private static boolean isPrintableAsciiToken(String s) {
        if (s.isEmpty() || s.length() > 255) {
            return false;
        }
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c < 0x21 || c > 0x7E) {
                return false;
            }
        }
        return true;
    }

    private static String stripSingleTrailingLineEnding(String s) {
        if (s.endsWith("\r\n")) {
            return s.substring(0, s.length() - 2);
        }
        if (s.endsWith("\n") || s.endsWith("\r")) {
            return s.substring(0, s.length() - 1);
        }
        return s;
    }

    private static boolean containsDisallowedControlChar(String s) {
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if ((c < 0x20 && c != '\t') || c == 0x7F) {
                return true;
            }
        }
        return false;
    }

    private static boolean containsAnyControlChar(String s) {
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c < 0x20 || c == 0x7F) {
                return true;
            }
        }
        return false;
    }

    private static ObjectMapper createStrictMapper() {
        ObjectMapper mapper = new ObjectMapper();
        mapper.getFactory().setStreamReadConstraints(StreamReadConstraints.builder()
                .maxNestingDepth(16)
                .maxStringLength(MAX_FRAME_BYTES)
                .build());
        mapper.configure(JsonParser.Feature.STRICT_DUPLICATE_DETECTION, true);
        mapper.configure(DeserializationFeature.FAIL_ON_TRAILING_TOKENS, true);
        return mapper;
    }
}
