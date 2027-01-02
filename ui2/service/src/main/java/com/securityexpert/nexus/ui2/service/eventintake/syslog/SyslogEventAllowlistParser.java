package com.securityexpert.nexus.ui2.service.eventintake.syslog;

import com.securityexpert.nexus.ui2.service.eventintake.syslog.SyslogEventParseResult.ChangeObjectType;
import com.securityexpert.nexus.ui2.service.eventintake.syslog.SyslogEventParseResult.ChangeOperation;
import com.securityexpert.nexus.ui2.service.eventintake.syslog.SyslogEventParseResult.EventClass;
import com.securityexpert.nexus.ui2.service.eventintake.syslog.SyslogEventParseResult.EventOutcome;
import com.securityexpert.nexus.ui2.service.eventintake.syslog.SyslogEventParseResult.SessionFields;
import com.securityexpert.nexus.ui2.service.eventintake.syslog.SyslogEventParseResult.Vendor;

import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharsetDecoder;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.time.DateTimeException;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Pure-Java, closed-allowlist syslog event parser for policy-change triggers
 * ({@code PO_DECISION_RECORD_2026_11_26_POLICY_CHANGE_EVENT_TRIGGER.md} Q1/Q2/§1.1/§2;
 * {@code POLICY_CHANGE_EVENT_TRIGGER_DESIGN_2026_11_26.md} §2.1–§2.5, §4.5).
 *
 * <p>Processing pipeline (strict fail-closed, zero raw retention):
 * <ol>
 *   <li>Enforce the 8 KiB ({@value #MAX_FRAME_BYTES} byte) frame cap prior to decoding.</li>
 *   <li>Decode UTF-8 with {@link CodingErrorAction#REPLACE} ({@code \uFFFD}), never throwing.</li>
 *   <li>Detect and validate RFC 5424 or RFC 3164 header; immediately discard syslog {@code HOSTNAME}.</li>
 *   <li>Run a fast closed-token pre-filter dropping non-allowlisted traffic/noise immediately.</li>
 *   <li>Extract only closed enums and strictly bounded opaque fields; discard all free-text,
 *       usernames, IPs, hostnames, comments, rule/object names, CLI commands, and the frame.</li>
 * </ol>
 */
public final class SyslogEventAllowlistParser {

    public static final int MAX_FRAME_BYTES = 8192;
    public static final int MAX_OPAQUE_TARGET_ID_LENGTH = 128;
    public static final int MAX_OPAQUE_EMITTER_KEY_LENGTH = 128;
    public static final int MAX_DEVICE_EVENT_TIME_LENGTH = 64;
    public static final int MAX_VENDOR_DEDUPE_TOKEN_LENGTH = 256;

    private static final Pattern OPAQUE_TOKEN_PATTERN = Pattern.compile("^[A-Za-z0-9_.:-]{1,128}$");
    // A Check Point uid or session uid: an opaque token of at most 128 characters, bare or in braces; kept exactly as received.
    private static final Pattern CP_UID_PATTERN =
            Pattern.compile("^(?:[A-Za-z0-9_.:-]{1,128}|\\{[A-Za-z0-9_.:-]{1,126}\\})$");

    // Cisco ASA syslog message header: %ASA-<severity>-<message_id>:
    private static final Pattern ASA_ANY_PATTERN = Pattern.compile("%ASA-[0-7]-(\\d{6}):");
    private static final Set<String> ASA_ALLOWLISTED_IDS = Set.of("111004", "111005", "111010");
    private static final Pattern ASA_END_CONFIG_OUTCOME =
            Pattern.compile("end configuration:\\s*([A-Za-z]+)\\b");

    // Check Point sk144192 allowlisted audit operations
    // Operation number -> the one operation name sk144192 lists for it. Number 8 (Uninstall) is
    // pre-filter-recognised but has no event class: an uninstall is not a policy install, so it is
    // rejected as NOT_ALLOWLISTED instead of being mapped to POLICY_INSTALLED.
    private static final Map<String, String> CP_OP_NUMBER_TO_NAME = Map.of(
            "7", "Install Security policy",
            "8", "Uninstall Security policy",
            "39", "Install Last Policy",
            "40", "MDS Assign Global Policy",
            "41", "Install Last Policy"
    );
    private static final Set<String> CP_NO_EVENT_CLASS_OP_NUMBERS = Set.of("8");
    private static final Set<String> CP_NO_EVENT_CLASS_OP_NAMES = Set.of("Uninstall Security policy");
    private static final Set<String> CP_ALLOWLISTED_OP_NAMES = Set.copyOf(CP_OP_NUMBER_TO_NAME.values());

    // Event time, to the second, parsed from the frame: hh:mm:ss (fraction dropped) or an epoch.
    private static final Pattern EVENT_TIME_CLOCK_PATTERN =
            Pattern.compile("(\\d{1,2}:\\d{2}:\\d{2})(?:[.,]\\d+)?");
    private static final Pattern EVENT_TIME_EPOCH_PATTERN = Pattern.compile("^\\d{9,10}$");
    private static final Pattern EVENT_TIME_EPOCH_MILLIS_PATTERN = Pattern.compile("^(\\d{10})\\d{3}$");

    // Fortinet closed logid sets (short and 10-digit FortiOS/FortiManager forms)
    private static final Set<String> FGT_ALLOWLISTED_LOGIDS = Set.of(
            "44546", "44547", "0100044546", "0100044547"
    );
    private static final Set<String> FMG_ALLOWLISTED_LOGIDS = Set.of(
            "21023", "21024", "21015", "0004021023", "0004021024", "0004021015"
    );
    private static final Set<String> FMG_FAILED_LOGIDS = Set.of("21024", "0004021024");

    // Relay heartbeat marker
    private static final String HEARTBEAT_MARKER = "OVERWATCH_EVENT_HEARTBEAT";

    // Closed key allowlists per vendor (explicitly excludes Device Name, device_name, host, dvc,
    // orig_host, device, administrator, user, admin, client_ip, comment, cfgattr, msg, etc.)
    private static final Set<String> EMITTER_ONLY_KEYS = Set.of("opaque_emitter_key");
    private static final Set<String> HEARTBEAT_KEYS = Set.of(
            "message_type", "opaque_emitter_key", "opaque_target_id",
            "serial", "devid", "dg_id", "dev_oid",
            "device_event_time", "signal_id", "heartbeat_id", "event_outcome", "status"
    );
    private static final Set<String> CP_KEYS = Set.of(
            "opaque_emitter_key", "operation_number", "operation number", "operation",
            "loguid", "session_name", "status", "result", "operation_status",
            "time", "device_event_time", "serial"
    );
    private static final Set<String> PAN_KEYS = Set.of(
            "opaque_emitter_key", "type", "log_type", "cmd", "result",
            "serial", "dg_id", "seqno",
            "generated_time", "time_generated", "receive_time", "device_event_time"
    );
    private static final Set<String> FORTINET_KEYS = Set.of(
            "opaque_emitter_key", "logid", "devid", "dev_oid",
            "cfgtid", "session_id", "date", "time", "status", "result"
    );

    // Publish and the changes of its session (PO 2026-12-28): a separate closed key set. administrator, client_ip,
    // session_name, domain_name, fieldschanges, logic_changes, advanced_changes and every name are never read.
    private static final Set<String> CP_SESSION_KEYS = Set.of(
            "operation", "subject", "objecttype", "uid", "session_uid", "loguid", "time", "device_event_time"
    );
    private static final Set<String> CP_SESSION_KEEP_EMPTY_KEYS = Set.of("uid", "session_uid");
    private static final String CP_PUBLISH_OPERATION = "Publish";
    private static final String CP_PUBLISH_SUBJECT = "Revision Control";
    private static final String CP_CHANGE_SUBJECT = "Object Manipulation";
    // Only the words measured on a real server are named; every other word is stored as OTHER, never as text.
    private static final Map<String, ChangeOperation> CP_CHANGE_OPERATIONS = Map.of("Modify Rule", ChangeOperation.MODIFY_RULE);
    private static final Map<String, ChangeObjectType> CP_CHANGE_OBJECT_TYPES =
            Map.of("Access Control Rule", ChangeObjectType.ACCESS_CONTROL_RULE);

    // The three words counted to learn what a real server sends (PO 2027-01-01); no other key is read for it.
    private static final Set<String> CP_AUDIT_WORD_KEYS = Set.of("operation", "subject", "objecttype");
    private static final Pattern PLAIN_WORD_PATTERN = Pattern.compile("[A-Za-z0-9 -]{1,40}");

    private static final Set<String> LOGID_PROBE_KEYS = Set.of("logid");
    private static final Set<String> PAN_PROBE_KEYS = Set.of("type", "log_type", "cmd");
    private static final Set<String> CP_PROBE_KEYS = Set.of("operation_number", "operation number", "operation");

    // Keys whose value decides vendor, identity or outcome: two different values in one frame fail closed.
    private static final Set<String> CONFLICT_CHECKED_KEYS = Set.of(
            "opaque_emitter_key", "opaque_target_id", "serial", "devid", "dev_oid", "dg_id",
            "logid", "cmd", "result", "status", "operation_status", "event_outcome",
            "operation_number", "operation number", "operation", "type", "log_type", "message_type");
    // Keys where an explicitly empty value is kept (never read as absent, which could default to SUCCEEDED).
    private static final Set<String> KEEP_EMPTY_KEYS = Set.of(
            "opaque_emitter_key", "result", "status", "operation_status", "event_outcome");

    private static final int MAX_PAN_CSV_COLUMNS = 32;
    private static final Pattern PAN_ACTION_FLAGS = Pattern.compile("0x[0-9A-Fa-f]{1,16}");

    /**
     * Parses a raw syslog frame according to the closed allowlist contract.
     */
    public SyslogEventParseResult parse(byte[] rawFrame) {
        if (rawFrame == null || rawFrame.length == 0) {
            return SyslogEventParseResult.unparsable(null, "EMPTY_FRAME");
        }
        // Step 1: 8 KiB frame cap enforced BEFORE decoding or allocating strings.
        if (rawFrame.length > MAX_FRAME_BYTES) {
            return SyslogEventParseResult.oversize();
        }

        // Step 2: Safe UTF-8 decoding with replacement (\uFFFD), never throwing.
        String decoded = decodeUtf8ReplacingErrors(rawFrame);
        if (decoded == null || decoded.isEmpty()) {
            return SyslogEventParseResult.unparsable(null, "EMPTY_FRAME");
        }

        // Step 3: RFC 5424 / RFC 3164 header detection (HOSTNAME validated & discarded).
        Optional<SyslogFrameHeader.ParsedFrame> parsedOpt = SyslogFrameHeader.parseFrame(decoded);
        if (parsedOpt.isEmpty()) {
            return SyslogEventParseResult.unparsable(null, "MALFORMED_HEADER");
        }
        SyslogFrameHeader.ParsedFrame frame = parsedOpt.get();
        SyslogFrameHeader header = frame.header();
        String sd = frame.structuredData();
        String body = frame.body();

        // Step 4: Fast pre-filter before any vendor field extraction.
        CandidateKind candidate = preFilter(sd, body);
        if (candidate == CandidateKind.NONE) {
            return SyslogEventParseResult.notAllowlisted(header);
        }

        // Step 5: Closed per-vendor field extraction and strict bounds enforcement.
        return switch (candidate) {
            case HEARTBEAT -> extractHeartbeat(header, sd, body);
            case CISCO_ASA -> extractCiscoAsa(header, sd, body);
            case FORTINET -> extractFortinet(header, sd, body);
            case PALO_ALTO -> extractPaloAlto(header, sd, body);
            case CHECK_POINT -> extractCheckPoint(header, sd, body);
            case NONE -> SyslogEventParseResult.notAllowlisted(header);
        };
    }

    private enum CandidateKind {
        NONE,
        HEARTBEAT,
        CISCO_ASA,
        FORTINET,
        PALO_ALTO,
        CHECK_POINT
    }

    /**
     * Fast allowlist pre-filter checking fixed vendor/event markers before field extraction.
     */
    private static CandidateKind preFilter(String sd, String body) {
        // Cisco ASA: only a frame whose %ASA-*-NNNNNN: header is anchored (nothing before it but
        // relay metadata) is an ASA frame; only 111004/111005/111010 are allowlisted. A non-allowlisted
        // ASA message drops immediately so embedded CLI text can never match another vendor or the
        // heartbeat marker. A "%ASA-" token inside another vendor's free text is ignored here.
        Matcher asaMatcher = anchoredAsa(body);
        if (asaMatcher != null) {
            return ASA_ALLOWLISTED_IDS.contains(asaMatcher.group(1))
                    ? CandidateKind.CISCO_ASA
                    : CandidateKind.NONE;
        }

        // Vendor detection is key-based (parsed keys, never free-text substrings), so a quoted
        // comment/cfgattr that mentions "logid=" or "type=CONFIG" cannot select a vendor.
        // Fortinet: a parsed logid key selects the Fortinet extractor (which rejects non-allowlisted ids).
        KvExtraction logIdProbe = extractKvFields(sd, body, LOGID_PROBE_KEYS, false);
        if (logIdProbe.get("logid") != null) {
            return CandidateKind.FORTINET;
        }

        // Palo Alto CONFIG + commit / commit-all (CSV or KV)
        if (matchesPaloAltoPreFilter(sd, body)) {
            return CandidateKind.PALO_ALTO;
        }

        // Check Point audit operations 7, 8, 39, 40, 41 or allowlisted operation names
        if (matchesCheckPointPreFilter(sd, body)) {
            return CandidateKind.CHECK_POINT;
        }

        // Relay heartbeat: evaluated last and anchored (SD marker, or the body starts with the
        // marker), so vendor frames and ASA text that merely mention it are never heartbeats.
        if (isHeartbeatFrame(sd, body)) {
            return CandidateKind.HEARTBEAT;
        }

        return CandidateKind.NONE;
    }

    /** Returns the ASA header match only when nothing but relay metadata precedes it. */
    private static Matcher anchoredAsa(String body) {
        Matcher m = ASA_ANY_PATTERN.matcher(body);
        if (m.find() && isRelayOnlyPrefix(body, m.start())) {
            return m;
        }
        return null;
    }

    private static boolean isRelayOnlyPrefix(String body, int end) {
        final String marker = "opaque_emitter_key=";
        int i = 0;
        while (true) {
            while (i < end && Character.isWhitespace(body.charAt(i))) {
                i++;
            }
            if (i >= end) {
                return true;
            }
            if (!body.startsWith(marker, i)) {
                return false;
            }
            i += marker.length();
            if (i < end && body.charAt(i) == '"') {
                i = readQuotedValue(body, i, null);
            } else {
                while (i < end && !Character.isWhitespace(body.charAt(i))) {
                    i++;
                }
            }
            if (i > end) {
                return false;
            }
        }
    }

    private static boolean isHeartbeatFrame(String sd, String body) {
        if (containsHeartbeatMarker(sd)) {
            return true;
        }
        String t = body.stripLeading();
        if (t.startsWith(HEARTBEAT_MARKER)) {
            int end = HEARTBEAT_MARKER.length();
            return end == t.length() || !isTokenWordChar(t.charAt(end));
        }
        return t.startsWith("message_type=HEARTBEAT")
                || t.startsWith("message_type=\"HEARTBEAT\"")
                || t.startsWith("message_type:\"HEARTBEAT\"");
    }

    private static boolean containsHeartbeatMarker(String text) {
        if (text.isEmpty()) {
            return false;
        }
        if (containsStandaloneToken(text, HEARTBEAT_MARKER)) {
            return true;
        }
        return text.contains("message_type=HEARTBEAT")
                || text.contains("message_type=\"HEARTBEAT\"")
                || text.contains("message_type:\"HEARTBEAT\"");
    }

    private static boolean containsStandaloneToken(String text, String token) {
        int idx = text.indexOf(token);
        while (idx >= 0) {
            boolean leftOk = idx == 0 || !isTokenWordChar(text.charAt(idx - 1));
            int end = idx + token.length();
            boolean rightOk = end == text.length() || !isTokenWordChar(text.charAt(end));
            if (leftOk && rightOk) {
                return true;
            }
            idx = text.indexOf(token, idx + 1);
        }
        return false;
    }

    private static boolean isTokenWordChar(char c) {
        return (c >= 'A' && c <= 'Z')
                || (c >= 'a' && c <= 'z')
                || (c >= '0' && c <= '9')
                || c == '_';
    }

    private static boolean matchesPaloAltoPreFilter(String sd, String body) {
        if (looksLikePanCsv(body)) {
            return body.contains(",commit,")
                    || body.contains(",commit-all,")
                    || body.contains(",\"commit\",")
                    || body.contains(",\"commit-all\",");
        }
        KvExtraction probe = extractKvFields(sd, body, PAN_PROBE_KEYS, false);
        String type = firstNonNull(probe.get("type"), probe.get("log_type"));
        String cmd = probe.get("cmd");
        return "CONFIG".equals(type) && ("commit".equals(cmd) || "commit-all".equals(cmd));
    }

    private static boolean matchesCheckPointPreFilter(String sd, String body) {
        KvExtraction probe = extractKvFields(sd, body, CP_PROBE_KEYS, false);
        return probe.get("operation_number") != null
                || probe.get("operation number") != null
                || probe.get("operation") != null;
    }

    // -------------------------------------------------------------------------
    // Per-vendor closed field extractors
    // -------------------------------------------------------------------------

    private static SyslogEventParseResult extractHeartbeat(
            SyslogFrameHeader header, String sd, String body) {
        KvExtraction fields = extractKvFields(sd, body, HEARTBEAT_KEYS, true);
        if (fields.conflict) {
            return SyslogEventParseResult.notEvaluable(header, "CONFLICTING_IDENTITY_FIELD");
        }
        String msgType = fields.get("message_type");
        if (msgType != null && !"HEARTBEAT".equals(msgType)) {
            return SyslogEventParseResult.notAllowlisted(header);
        }
        if (msgType == null && !containsStandaloneToken(sd, HEARTBEAT_MARKER)
                && !containsStandaloneToken(body, HEARTBEAT_MARKER)) {
            return SyslogEventParseResult.notAllowlisted(header);
        }

        String emitterKey = fields.get("opaque_emitter_key");
        if (!isValidOptionalOpaqueToken(emitterKey)) {
            return SyslogEventParseResult.notEvaluable(header, "INVALID_OPAQUE_EMITTER_KEY");
        }

        String targetId = firstNonNull(
                fields.get("opaque_target_id"),
                fields.get("serial"),
                fields.get("devid"),
                fields.get("dg_id"),
                fields.get("dev_oid"));
        if (!isValidOptionalOpaqueToken(targetId)) {
            return SyslogEventParseResult.notEvaluable(header, "INVALID_OPAQUE_TARGET_ID");
        }

        String eventTime = resolveEventTime(fields.get("device_event_time"), header.headerTimestamp());
        if (!isValidOptionalEventTime(eventTime)) {
            return SyslogEventParseResult.unparsable(header, "INVALID_DEVICE_EVENT_TIME");
        }

        String dedupeToken = firstNonNull(fields.get("signal_id"), fields.get("heartbeat_id"));
        if (!isValidOptionalDedupeToken(dedupeToken)) {
            return SyslogEventParseResult.unparsable(header, "INVALID_VENDOR_DEDUPE_TOKEN");
        }

        EventOutcome outcome = mapGenericOutcome(firstNonNull(fields.get("event_outcome"), fields.get("status")),
                EventOutcome.SUCCEEDED);

        return SyslogEventParseResult.accepted(
                header, Vendor.RELAY, EventClass.HEARTBEAT, outcome,
                targetId, emitterKey, eventTime, dedupeToken);
    }

    private static SyslogEventParseResult extractCiscoAsa(
            SyslogFrameHeader header, String sd, String body) {
        Matcher m = anchoredAsa(body);
        if (m == null) {
            return SyslogEventParseResult.notAllowlisted(header);
        }
        String msgId = m.group(1);
        if (!ASA_ALLOWLISTED_IDS.contains(msgId)) {
            return SyslogEventParseResult.notAllowlisted(header);
        }

        // Security boundary: extract opaque_emitter_key ONLY from RFC 5424 structured data or
        // the relay prefix strictly BEFORE "%ASA-", never from inside the ASA CLI/body text.
        String prefixBeforeAsa = m.start() > 0 ? body.substring(0, m.start()) : "";
        KvExtraction emitterFields = extractKvFields(sd, prefixBeforeAsa, EMITTER_ONLY_KEYS, true);
        if (emitterFields.conflict) {
            return SyslogEventParseResult.notEvaluable(header, "CONFLICTING_OPAQUE_EMITTER_KEY");
        }
        String emitterKey = emitterFields.get("opaque_emitter_key");
        if (!isValidOptionalOpaqueToken(emitterKey)) {
            return SyslogEventParseResult.notEvaluable(header, "INVALID_OPAQUE_EMITTER_KEY");
        }

        String asaTail = body.substring(m.end());
        EventOutcome outcome;
        if ("111004".equals(msgId) || "111005".equals(msgId)) {
            Matcher om = ASA_END_CONFIG_OUTCOME.matcher(asaTail);
            if (!om.find()) {
                outcome = EventOutcome.UNKNOWN;
            } else {
                String token = om.group(1);
                if ("OK".equalsIgnoreCase(token)) {
                    outcome = EventOutcome.SUCCEEDED;
                } else if ("FAILED".equalsIgnoreCase(token)) {
                    outcome = EventOutcome.FAILED;
                } else {
                    outcome = EventOutcome.UNKNOWN;
                }
            }
        } else {
            // %ASA-*-111010 states only that a command was executed (text discarded): it proves
            // neither that the command succeeded nor that the configuration was written.
            outcome = EventOutcome.UNKNOWN;
        }

        String eventTime = header.headerTimestamp();
        if (!isValidOptionalEventTime(eventTime)) {
            return SyslogEventParseResult.unparsable(header, "INVALID_DEVICE_EVENT_TIME");
        }

        // ASA messages carry no opaque device identifier and no vendor dedupe token: the message id
        // plus the event time to the second keeps two real events from sharing one key.
        String dedupeToken = timeOnlyDedupeToken(eventTime);
        if (dedupeToken != null) {
            dedupeToken = msgId + ";" + dedupeToken;
        }
        return SyslogEventParseResult.accepted(
                header, Vendor.CISCO_ASA, EventClass.CONFIG_COMMITTED, outcome,
                null, emitterKey, eventTime, dedupeToken);
    }

    private static SyslogEventParseResult extractFortinet(
            SyslogFrameHeader header, String sd, String body) {
        KvExtraction fields = extractKvFields(sd, body, FORTINET_KEYS, false);
        if (fields.conflict) {
            return SyslogEventParseResult.notEvaluable(header, "CONFLICTING_IDENTITY_FIELD");
        }

        String logId = fields.get("logid");
        if (logId == null) {
            return SyslogEventParseResult.notAllowlisted(header);
        }

        boolean isFgt = FGT_ALLOWLISTED_LOGIDS.contains(logId);
        boolean isFmg = FMG_ALLOWLISTED_LOGIDS.contains(logId);
        if (!isFgt && !isFmg) {
            return SyslogEventParseResult.notAllowlisted(header);
        }

        String emitterKey = fields.get("opaque_emitter_key");
        if (!isValidOptionalOpaqueToken(emitterKey)) {
            return SyslogEventParseResult.notEvaluable(header, "INVALID_OPAQUE_EMITTER_KEY");
        }

        Vendor vendor = isFgt ? Vendor.FORTIGATE : Vendor.FORTIMANAGER;
        EventClass eventClass = isFgt ? EventClass.CONFIG_COMMITTED : EventClass.MANAGER_INSTALLED;

        // Opaque target ID: exact string, never normalized or int-cast.
        // No cross-namespace fallback: a FortiManager devid is the manager's own identity, not the target's.
        String targetId = isFgt ? fields.get("devid") : fields.get("dev_oid");
        if (!isValidOptionalOpaqueToken(targetId)) {
            return SyslogEventParseResult.notEvaluable(header, "INVALID_OPAQUE_TARGET_ID");
        }

        String dedupeToken = isFgt ? fields.get("cfgtid") : fields.get("session_id");
        if (!isValidOptionalDedupeToken(dedupeToken)) {
            return SyslogEventParseResult.unparsable(header, "INVALID_VENDOR_DEDUPE_TOKEN");
        }

        String rawStatus = firstNonNull(fields.get("status"), fields.get("result"));
        EventOutcome outcome;
        if (isFmg && FMG_FAILED_LOGIDS.contains(logId)) {
            outcome = EventOutcome.FAILED;
        } else {
            // No outcome field: UNKNOWN, never a default success.
            outcome = mapGenericOutcome(rawStatus, EventOutcome.UNKNOWN);
        }

        String date = fields.get("date");
        String time = fields.get("time");
        String combinedTime = (date != null && time != null) ? (date + " " + time) : null;
        String eventTime = resolveEventTime(combinedTime, header.headerTimestamp());
        if (!isValidOptionalEventTime(eventTime)) {
            return SyslogEventParseResult.unparsable(header, "INVALID_DEVICE_EVENT_TIME");
        }

        // FortiGate without cfgtid / FortiManager without session_id: event time to the second.
        if (dedupeToken == null) {
            dedupeToken = timeOnlyDedupeToken(eventTime);
        }

        return SyslogEventParseResult.accepted(
                header, vendor, eventClass, outcome,
                targetId, emitterKey, eventTime, dedupeToken);
    }

    private static SyslogEventParseResult extractPaloAlto(
            SyslogFrameHeader header, String sd, String body) {
        // Check KV fields from SD (always) and body (if not CSV)
        if (looksLikePanCsv(body)) {
            return extractPaloAltoCsv(header, sd, body);
        }
        return extractPaloAltoKv(header, sd, body);
    }

    private static boolean looksLikePanCsv(String body) {
        int comma = body.indexOf(',');
        if (comma < 0 || !body.contains(",CONFIG,")) {
            return false;
        }
        int eq = body.indexOf('=');
        return eq < 0 || comma < eq;
    }

    private static SyslogEventParseResult extractPaloAltoCsv(
            SyslogFrameHeader header, String sd, String body) {
        KvExtraction sdFields = extractKvFields(sd, "", PAN_KEYS, false);
        if (sdFields.conflict) {
            return SyslogEventParseResult.notEvaluable(header, "CONFLICTING_IDENTITY_FIELD");
        }

        List<String> cols = splitBoundedCsv(body, MAX_PAN_CSV_COLUMNS);
        if (cols == null || cols.size() < 13) {
            return SyslogEventParseResult.unparsable(header, "MALFORMED_PAN_CSV");
        }
        if (!"CONFIG".equals(cols.get(3))) {
            return SyslogEventParseResult.notAllowlisted(header);
        }

        String cmd = cols.get(9);
        EventClass eventClass;
        if ("commit".equals(cmd)) {
            eventClass = EventClass.CONFIG_COMMITTED;
        } else if ("commit-all".equals(cmd)) {
            eventClass = EventClass.PANORAMA_PUSHED;
        } else {
            return SyslogEventParseResult.notAllowlisted(header);
        }

        EventOutcome outcome = mapPaloAltoOutcome(cols.get(12));

        String emitterKey = sdFields.get("opaque_emitter_key");
        if (!isValidOptionalOpaqueToken(emitterKey)) {
            return SyslogEventParseResult.notEvaluable(header, "INVALID_OPAQUE_EMITTER_KEY");
        }

        // Exact opaque serial (col 2) or dg_id (col 24 / SD); col 23 (device_name) is NEVER read.
        String csvSerial = emptyToNull(cols.get(2));
        String csvDgId = cols.size() > 24 ? emptyToNull(cols.get(24)) : null;
        String sdSerial = sdFields.get("serial");
        String sdDgId = sdFields.get("dg_id");
        if ((csvSerial != null && sdSerial != null && !csvSerial.equals(sdSerial))
                || (csvDgId != null && sdDgId != null && !csvDgId.equals(sdDgId))) {
            return SyslogEventParseResult.notEvaluable(header, "CONFLICTING_IDENTITY_FIELD");
        }
        String serial = firstNonNull(csvSerial, sdSerial);
        String dgId = firstNonNull(sdDgId, csvDgId);
        // No cross-namespace fallback: commit -> device serial only; commit-all -> device group only.
        String targetId = (eventClass == EventClass.PANORAMA_PUSHED) ? dgId : serial;
        if (!isValidOptionalOpaqueToken(targetId)) {
            return SyslogEventParseResult.notEvaluable(header, "INVALID_OPAQUE_TARGET_ID");
        }

        String seqno = panCsvSequenceNumber(cols);
        if (!isValidOptionalDedupeToken(seqno)) {
            return SyslogEventParseResult.unparsable(header, "INVALID_VENDOR_DEDUPE_TOKEN");
        }

        String csvTime = firstNonNull(emptyToNull(cols.get(6)), emptyToNull(cols.get(1)));
        String eventTime = resolveEventTime(csvTime, header.headerTimestamp());
        if (!isValidOptionalEventTime(eventTime)) {
            return SyslogEventParseResult.unparsable(header, "INVALID_DEVICE_EVENT_TIME");
        }

        return SyslogEventParseResult.accepted(
                header, Vendor.PALO_ALTO, eventClass, outcome,
                targetId, emitterKey, eventTime, seqno);
    }

    /**
     * The sequence number of a CSV Config log. The vendor's field list puts it at column 16, after the two change-detail
     * columns, and also says those two exist in custom formats only: without them it is column 14 and column 16 holds a
     * device-group level, which every commit of one firewall shares (it would merge different commits as duplicates).
     * The action-flags column ({@code 0x...}) that follows the sequence number decides which layout a line has.
     */
    private static String panCsvSequenceNumber(List<String> cols) {
        if (cols.size() > 15 && PAN_ACTION_FLAGS.matcher(cols.get(15)).matches()) {
            return emptyToNull(cols.get(14));
        }
        return cols.size() > 16 ? emptyToNull(cols.get(16)) : null;
    }

    private static SyslogEventParseResult extractPaloAltoKv(
            SyslogFrameHeader header, String sd, String body) {
        KvExtraction fields = extractKvFields(sd, body, PAN_KEYS, false);
        if (fields.conflict) {
            return SyslogEventParseResult.notEvaluable(header, "CONFLICTING_IDENTITY_FIELD");
        }

        String type = firstNonNull(fields.get("type"), fields.get("log_type"));
        if (!"CONFIG".equals(type)) {
            return SyslogEventParseResult.notAllowlisted(header);
        }

        String cmd = fields.get("cmd");
        EventClass eventClass;
        if ("commit".equals(cmd)) {
            eventClass = EventClass.CONFIG_COMMITTED;
        } else if ("commit-all".equals(cmd)) {
            eventClass = EventClass.PANORAMA_PUSHED;
        } else {
            return SyslogEventParseResult.notAllowlisted(header);
        }

        EventOutcome outcome = mapPaloAltoOutcome(fields.get("result"));

        String emitterKey = fields.get("opaque_emitter_key");
        if (!isValidOptionalOpaqueToken(emitterKey)) {
            return SyslogEventParseResult.notEvaluable(header, "INVALID_OPAQUE_EMITTER_KEY");
        }

        String serial = fields.get("serial");
        String dgId = fields.get("dg_id");
        // No cross-namespace fallback: commit -> device serial only; commit-all -> device group only.
        String targetId = (eventClass == EventClass.PANORAMA_PUSHED) ? dgId : serial;
        if (!isValidOptionalOpaqueToken(targetId)) {
            return SyslogEventParseResult.notEvaluable(header, "INVALID_OPAQUE_TARGET_ID");
        }

        String seqno = fields.get("seqno");
        if (!isValidOptionalDedupeToken(seqno)) {
            return SyslogEventParseResult.unparsable(header, "INVALID_VENDOR_DEDUPE_TOKEN");
        }

        String rawTime = firstNonNull(
                fields.get("generated_time"),
                fields.get("time_generated"),
                fields.get("receive_time"),
                fields.get("device_event_time"));
        String eventTime = resolveEventTime(rawTime, header.headerTimestamp());
        if (!isValidOptionalEventTime(eventTime)) {
            return SyslogEventParseResult.unparsable(header, "INVALID_DEVICE_EVENT_TIME");
        }

        return SyslogEventParseResult.accepted(
                header, Vendor.PALO_ALTO, eventClass, outcome,
                targetId, emitterKey, eventTime, seqno);
    }

    private static SyslogEventParseResult extractCheckPoint(
            SyslogFrameHeader header, String sd, String body) {
        KvExtraction fields = extractKvFields(sd, body, CP_KEYS, false);
        if (fields.conflict) {
            return SyslogEventParseResult.notEvaluable(header, "CONFLICTING_IDENTITY_FIELD");
        }

        String opNumUnderscore = fields.get("operation_number");
        String opNumSpace = fields.get("operation number");
        if (opNumUnderscore != null && opNumSpace != null && !opNumUnderscore.equals(opNumSpace)) {
            return SyslogEventParseResult.notEvaluable(header, "CONFLICTING_IDENTITY_FIELD");
        }
        String opNumber = firstNonNull(opNumUnderscore, opNumSpace);
        String opName = fields.get("operation");

        // A named operation that is no install operation may be a publish or a change of a session.
        if (opNumber == null && opName != null && !CP_ALLOWLISTED_OP_NAMES.contains(opName)) {
            return extractCheckPointSession(header, sd, body);
        }

        // Number and name must agree. An explicit number that is not allowlisted, a name that is not
        // allowlisted, a number/name pair that disagrees, or an operation without an event class
        // (Uninstall) is dropped; the number is never trusted over a contradicting name.
        if (opNumber != null) {
            String expectedName = CP_OP_NUMBER_TO_NAME.get(opNumber);
            if (expectedName == null || CP_NO_EVENT_CLASS_OP_NUMBERS.contains(opNumber)) {
                return SyslogEventParseResult.notAllowlisted(header);
            }
            if (opName != null && !expectedName.equals(opName)) {
                return SyslogEventParseResult.notAllowlisted(header);
            }
        } else if (opName == null
                || !CP_ALLOWLISTED_OP_NAMES.contains(opName)
                || CP_NO_EVENT_CLASS_OP_NAMES.contains(opName)) {
            return SyslogEventParseResult.notAllowlisted(header);
        }

        String emitterKey = fields.get("opaque_emitter_key");
        if (!isValidOptionalOpaqueToken(emitterKey)) {
            return SyslogEventParseResult.notEvaluable(header, "INVALID_OPAQUE_EMITTER_KEY");
        }

        // Check Point audit logs carry no hardware serial; Device Name is NEVER extracted.
        String targetId = fields.get("serial");
        if (!isValidOptionalOpaqueToken(targetId)) {
            return SyslogEventParseResult.notEvaluable(header, "INVALID_OPAQUE_TARGET_ID");
        }

        String logUid = fields.get("loguid");
        String sessionName = fields.get("session_name");
        if (!isValidOptionalDedupeToken(logUid) || !isValidOptionalDedupeToken(sessionName)) {
            return SyslogEventParseResult.unparsable(header, "INVALID_VENDOR_DEDUPE_TOKEN");
        }

        String rawStatus = firstNonNull(
                fields.get("operation_status"),
                fields.get("status"),
                fields.get("result"));
        // No outcome field: UNKNOWN, never a default success (sk144192 leaves the field UNKNOWN).
        EventOutcome outcome = mapGenericOutcome(rawStatus, EventOutcome.UNKNOWN);

        String rawTime = firstNonNull(fields.get("device_event_time"), fields.get("time"));
        String eventTime = resolveEventTime(rawTime, header.headerTimestamp());
        if (!isValidOptionalEventTime(eventTime)) {
            return SyslogEventParseResult.unparsable(header, "INVALID_DEVICE_EVENT_TIME");
        }

        // loguid is the per-log unique id. Without it the design fallback applies: operation number,
        // event time to the second and session_name (a session can hold several installs, so the
        // session_name alone is not unique). No parsable event time: null token, never deduped.
        String dedupeToken = logUid;
        if (dedupeToken == null) {
            String secondTime = eventTimeToSecond(eventTime);
            if (secondTime != null) {
                String opKey = opNumber != null ? opNumber : "name:" + opName;
                dedupeToken = opKey + ";" + secondTime + (sessionName != null ? ";" + sessionName : "");
                if (!isValidOptionalDedupeToken(dedupeToken)) {
                    return SyslogEventParseResult.unparsable(header, "INVALID_VENDOR_DEDUPE_TOKEN");
                }
            }
        }

        return SyslogEventParseResult.accepted(
                header, Vendor.CHECK_POINT, EventClass.POLICY_INSTALLED, outcome,
                targetId, emitterKey, eventTime, dedupeToken);
    }

    /**
     * A publish ({@code operation} "Publish" with {@code subject} "Revision Control") or one change of a session
     * ({@code subject} "Object Manipulation" with {@code session_uid} and {@code uid}). Neither carries a status: the outcome stays
     * {@code UNKNOWN}. Anything else is not allowlisted.
     */
    private static SyslogEventParseResult extractCheckPointSession(SyslogFrameHeader header, String sd, String body) {
        // Every session key decides something: two different values for one of them fail closed.
        KvExtraction fields = extractKvFields(sd, body, CP_SESSION_KEYS, false, CP_SESSION_KEYS, CP_SESSION_KEEP_EMPTY_KEYS);
        if (fields.conflict) {
            return SyslogEventParseResult.notEvaluable(header, "CONFLICTING_IDENTITY_FIELD");
        }
        String operation = fields.get("operation");
        String subject = fields.get("subject");
        boolean publish = CP_PUBLISH_OPERATION.equals(operation) && CP_PUBLISH_SUBJECT.equals(subject);
        boolean change = CP_CHANGE_SUBJECT.equals(subject);
        if (!publish && !change) {
            return SyslogEventParseResult.notAllowlisted(header);
        }
        String sessionUid = fields.get("session_uid");
        String objectUid = change ? fields.get("uid") : null;
        if (change && (sessionUid == null || objectUid == null)) {
            return SyslogEventParseResult.notAllowlisted(header);
        }
        if (sessionUid == null || !CP_UID_PATTERN.matcher(sessionUid).matches()) {
            return SyslogEventParseResult.notEvaluable(header, "INVALID_SESSION_UID");
        }
        if (change && !CP_UID_PATTERN.matcher(objectUid).matches()) {
            return SyslogEventParseResult.notEvaluable(header, "INVALID_OBJECT_UID");
        }
        String logUid = fields.get("loguid");
        if (!isValidOptionalDedupeToken(logUid)) {
            return SyslogEventParseResult.unparsable(header, "INVALID_VENDOR_DEDUPE_TOKEN");
        }
        String eventTime = resolveEventTime(
                firstNonNull(fields.get("device_event_time"), fields.get("time")), header.headerTimestamp());
        if (!isValidOptionalEventTime(eventTime)) {
            return SyslogEventParseResult.unparsable(header, "INVALID_DEVICE_EVENT_TIME");
        }
        SessionFields session = change
                ? new SessionFields(sessionUid, objectUid,
                        operation == null ? ChangeOperation.OTHER : CP_CHANGE_OPERATIONS.getOrDefault(operation, ChangeOperation.OTHER),
                        changeObjectType(fields.get("objecttype")))
                : new SessionFields(sessionUid, null, null, null);
        // No loguid: no dedupe token, so the frame is never treated as a duplicate.
        return SyslogEventParseResult.acceptedSessionFrame(
                header, change ? EventClass.POLICY_CHANGE : EventClass.POLICY_PUBLISHED, session, eventTime, logUid);
    }

    /**
     * The {@code operation}, {@code subject} and {@code objecttype} of a Check Point audit frame, for counting only. Each is the
     * frame's value when that is 1 to 40 letters, digits, spaces and hyphens; any other value, or two different ones, is
     * {@link #OTHER_SHAPE}, and a missing key {@link #NOT_PRESENT} (neither word can be a plain value).
     */
    public record AuditWords(String operation, String subject, String objectType) {
        public static final String OTHER_SHAPE = "OTHER_SHAPE";
        public static final String NOT_PRESENT = "NOT_PRESENT";
    }

    /** Reads no other key and decides nothing: what {@link #parse} accepts is not changed by it. */
    public AuditWords auditWords(byte[] rawFrame) {
        if (rawFrame == null || rawFrame.length > MAX_FRAME_BYTES) {
            return new AuditWords(AuditWords.OTHER_SHAPE, AuditWords.OTHER_SHAPE, AuditWords.OTHER_SHAPE);
        }
        KvExtraction fields = SyslogFrameHeader.parseFrame(decodeUtf8ReplacingErrors(rawFrame))
                .map(frame -> extractKvFields(frame.structuredData(), frame.body(), CP_AUDIT_WORD_KEYS, false,
                        CP_AUDIT_WORD_KEYS, Set.of()))
                .orElseGet(KvExtraction::new);
        return new AuditWords(auditWord(fields, "operation"), auditWord(fields, "subject"), auditWord(fields, "objecttype"));
    }

    private static String auditWord(KvExtraction fields, String key) {
        String value = fields.get(key);
        if (fields.conflict || value != null && !PLAIN_WORD_PATTERN.matcher(value).matches()) {
            return AuditWords.OTHER_SHAPE;
        }
        return value == null ? AuditWords.NOT_PRESENT : value;
    }

    private static ChangeObjectType changeObjectType(String word) {
        return word == null ? ChangeObjectType.OTHER : CP_CHANGE_OBJECT_TYPES.getOrDefault(word, ChangeObjectType.OTHER);
    }

    /**
     * The instant of an event time written as an epoch (seconds or milliseconds) or as an ISO time with its offset; {@code null}
     * for every other form (a time without a zone is not guessed).
     */
    public static Instant eventInstant(String eventTime) {
        if (eventTime == null) {
            return null;
        }
        if (EVENT_TIME_EPOCH_PATTERN.matcher(eventTime).matches()) {
            return Instant.ofEpochSecond(Long.parseLong(eventTime));
        }
        Matcher millis = EVENT_TIME_EPOCH_MILLIS_PATTERN.matcher(eventTime);
        if (millis.matches()) {
            return Instant.ofEpochSecond(Long.parseLong(millis.group(1)));
        }
        try {
            return OffsetDateTime.parse(eventTime).toInstant();
        } catch (DateTimeException notAnInstant) {
            return null;
        }
    }

    // -------------------------------------------------------------------------
    // Outcome mappers and strict field validators
    // -------------------------------------------------------------------------

    private static EventOutcome mapPaloAltoOutcome(String result) {
        if (result == null || result.isEmpty()) {
            return EventOutcome.UNKNOWN;
        }
        if ("Succeeded".equalsIgnoreCase(result)) {
            return EventOutcome.SUCCEEDED;
        }
        if ("Failed".equalsIgnoreCase(result) || "Unauthorized".equalsIgnoreCase(result)) {
            return EventOutcome.FAILED;
        }
        if ("Submitted".equalsIgnoreCase(result)) {
            return EventOutcome.SUBMITTED;
        }
        return EventOutcome.UNKNOWN;
    }

    private static EventOutcome mapGenericOutcome(String raw, EventOutcome defaultWhenAbsent) {
        if (raw == null) {
            return defaultWhenAbsent;
        }
        if (raw.isEmpty()) {
            // Explicitly empty outcome field is unknown, never a default success.
            return EventOutcome.UNKNOWN;
        }
        if ("Succeeded".equalsIgnoreCase(raw)
                || "Success".equalsIgnoreCase(raw)
                || "OK".equalsIgnoreCase(raw)) {
            return EventOutcome.SUCCEEDED;
        }
        if ("Failed".equalsIgnoreCase(raw)
                || "Failure".equalsIgnoreCase(raw)
                || "Error".equalsIgnoreCase(raw)
                || "Unauthorized".equalsIgnoreCase(raw)
                || "Denied".equalsIgnoreCase(raw)) {
            return EventOutcome.FAILED;
        }
        if ("Submitted".equalsIgnoreCase(raw)) {
            return EventOutcome.SUBMITTED;
        }
        return EventOutcome.UNKNOWN;
    }

    private static boolean isValidOptionalOpaqueToken(String value) {
        if (value == null) {
            return true;
        }
        return value.length() <= MAX_OPAQUE_TARGET_ID_LENGTH
                && OPAQUE_TOKEN_PATTERN.matcher(value).matches();
    }

    private static boolean isValidOptionalEventTime(String value) {
        if (value == null) {
            return true;
        }
        if (value.isEmpty() || value.length() > MAX_DEVICE_EVENT_TIME_LENGTH) {
            return false;
        }
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c < 0x20 || c > 0x7E) {
                return false;
            }
        }
        return true;
    }

    private static boolean isValidOptionalDedupeToken(String value) {
        if (value == null) {
            return true;
        }
        if (value.isEmpty() || value.length() > MAX_VENDOR_DEDUPE_TOKEN_LENGTH) {
            return false;
        }
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c < 0x20 || c == 0x7F || c == '\uFFFD') {
                return false;
            }
        }
        return true;
    }

    /**
     * Event time to the second as parsed from the frame, or {@code null} when the string carries no
     * clock time or epoch (the event is then not deduplicated). Fractions of a second are dropped, so
     * the same event re-sent with a different sub-second part keeps one key.
     */
    static String eventTimeToSecond(String eventTime) {
        if (eventTime == null) {
            return null;
        }
        Matcher clock = EVENT_TIME_CLOCK_PATTERN.matcher(eventTime);
        if (clock.find()) {
            return eventTime.substring(0, clock.start()) + clock.group(1)
                    + eventTime.substring(clock.end());
        }
        if (EVENT_TIME_EPOCH_PATTERN.matcher(eventTime).matches()) {
            return eventTime;
        }
        Matcher millis = EVENT_TIME_EPOCH_MILLIS_PATTERN.matcher(eventTime);
        if (millis.matches()) {
            return millis.group(1);
        }
        return null;
    }

    /** Token for vendors with no dedupe id: {@code t=<event time to the second>}, or {@code null}. */
    private static String timeOnlyDedupeToken(String eventTime) {
        String secondTime = eventTimeToSecond(eventTime);
        return secondTime == null ? null : "t=" + secondTime;
    }

    private static String resolveEventTime(String extracted, String headerTimestamp) {
        return extracted != null ? extracted : headerTimestamp;
    }

    private static String firstNonNull(String... values) {
        for (String v : values) {
            if (v != null) {
                return v;
            }
        }
        return null;
    }

    private static String emptyToNull(String value) {
        if (value == null || value.isEmpty()) {
            return null;
        }
        return value;
    }

    // -------------------------------------------------------------------------
    // Safe UTF-8 decoding (no exceptions, zeroed temporary buffer)
    // -------------------------------------------------------------------------

    private static String decodeUtf8ReplacingErrors(byte[] rawFrame) {
        CharsetDecoder decoder = StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPLACE)
                .onUnmappableCharacter(CodingErrorAction.REPLACE)
                .replaceWith("\uFFFD");
        char[] scratch = new char[rawFrame.length];
        try {
            CharBuffer out = CharBuffer.wrap(scratch);
            decoder.decode(ByteBuffer.wrap(rawFrame), out, true);
            decoder.flush(out);
            int len = out.position();
            // Trim at most one trailing LF (and preceding CR).
            if (len > 0 && scratch[len - 1] == '\n') {
                len--;
                if (len > 0 && scratch[len - 1] == '\r') {
                    len--;
                }
            }
            return new String(scratch, 0, len);
        } finally {
            Arrays.fill(scratch, '\0');
        }
    }

    // -------------------------------------------------------------------------
    // Linear-time bounded KV & CSV scanners (zero ReDoS, closed allowlist only)
    // -------------------------------------------------------------------------

    private static final class KvExtraction {
        final Map<String, String> values = new HashMap<>();
        Set<String> conflictKeys = CONFLICT_CHECKED_KEYS;
        Set<String> keepEmptyKeys = KEEP_EMPTY_KEYS;
        boolean conflict;
        boolean emitterAllowed = true;

        String get(String key) {
            return values.get(key);
        }

        void record(String key, String value, Set<String> allowlist) {
            if (!allowlist.contains(key)) {
                return;
            }
            if ("opaque_emitter_key".equals(key) && !emitterAllowed) {
                return;
            }
            if (value.isEmpty() && !keepEmptyKeys.contains(key)) {
                return;
            }
            if (conflictKeys.contains(key)) {
                String existing = values.get(key);
                if (existing != null && !existing.equals(value)) {
                    conflict = true;
                    return;
                }
                values.put(key, value);
                return;
            }
            values.putIfAbsent(key, value);
        }
    }

    /**
     * Extracts allowlisted keys from RFC 5424 SD and the message body. When
     * {@code bodyEmitterAllowed} is false, {@code opaque_emitter_key} is read only from SD: vendor
     * payload text is untrusted and must never supply the emitter identity.
     */
    private static KvExtraction extractKvFields(
            String sd, String body, Set<String> allowlist, boolean bodyEmitterAllowed) {
        return extractKvFields(sd, body, allowlist, bodyEmitterAllowed, CONFLICT_CHECKED_KEYS, KEEP_EMPTY_KEYS);
    }

    private static KvExtraction extractKvFields(String sd, String body, Set<String> allowlist, boolean bodyEmitterAllowed,
            Set<String> conflictKeys, Set<String> keepEmptyKeys) {
        KvExtraction out = new KvExtraction();
        out.conflictKeys = conflictKeys;
        out.keepEmptyKeys = keepEmptyKeys;
        if (sd != null && !sd.isEmpty()) {
            scanStructuredDataBlocks(sd, allowlist, out);
        }
        out.emitterAllowed = bodyEmitterAllowed;
        if (body != null && !body.isEmpty()) {
            scanKvText(body, allowlist, out);
        }
        return out;
    }

    private static void scanStructuredDataBlocks(String sd, Set<String> allowlist, KvExtraction out) {
        int len = sd.length();
        int i = 0;
        while (i < len) {
            if (sd.charAt(i) != '[') {
                i++;
                continue;
            }
            int blockStart = i + 1;
            int blockEnd = findBlockEnd(sd, blockStart);
            if (blockEnd < 0) {
                break;
            }
            String inner = sd.substring(blockStart, blockEnd);
            // If the first token before space has neither '=' nor ':', treat it as RFC 5424 SD-ID
            // (e.g. "overwatch@1" or "cp@2620") and scan the parameters following it.
            int scanFrom = 0;
            int firstSpace = inner.indexOf(' ');
            if (firstSpace > 0 && !startsWithTwoWordOperationKey(inner)) {
                String firstTok = inner.substring(0, firstSpace);
                if (firstTok.indexOf('=') < 0 && firstTok.indexOf(':') < 0) {
                    scanFrom = firstSpace + 1;
                }
            }
            scanKvText(inner.substring(scanFrom), allowlist, out);
            i = blockEnd + 1;
        }
    }

    private static boolean startsWithTwoWordOperationKey(String inner) {
        final String key = "operation number";
        if (!inner.startsWith(key)) {
            return false;
        }
        int p = key.length();
        while (p < inner.length() && inner.charAt(p) == ' ') {
            p++;
        }
        return p < inner.length() && (inner.charAt(p) == ':' || inner.charAt(p) == '=');
    }

    private static int findBlockEnd(String sd, int start) {
        boolean inQuotes = false;
        boolean escaped = false;
        for (int i = start; i < sd.length(); i++) {
            char c = sd.charAt(i);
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
                    return i;
                }
            }
        }
        return -1;
    }

    /**
     * Linear-time scanner handling both {@code key=value} / {@code key="quoted"} and
     * Check Point semicolon-delimited {@code key:"quoted"; key: value;} syntax. Non-allowlisted
     * keys and their values are skipped without retention.
     */
    private static void scanKvText(String text, Set<String> allowlist, KvExtraction out) {
        if (looksLikeSemicolonColonFormat(text)) {
            scanSemicolonColonKv(text, allowlist, out);
            return;
        }
        int len = text.length();
        int i = 0;
        while (i < len) {
            while (i < len && (text.charAt(i) == ' ' || text.charAt(i) == '\t' || text.charAt(i) == ';')) {
                i++;
            }
            if (i >= len) {
                break;
            }

            // Recognize Check Point two-word key "operation number" before '=' or ':'
            String key;
            int sepIdx;
            if (text.regionMatches(i, "operation number", 0, "operation number".length())) {
                int afterKey = i + "operation number".length();
                while (afterKey < len && text.charAt(afterKey) == ' ') {
                    afterKey++;
                }
                if (afterKey < len && (text.charAt(afterKey) == '=' || text.charAt(afterKey) == ':')) {
                    key = "operation number";
                    sepIdx = afterKey;
                } else {
                    sepIdx = -1;
                    key = null;
                }
            } else {
                int keyStart = i;
                while (i < len && isKvKeyChar(text.charAt(i))) {
                    i++;
                }
                if (i > keyStart && i < len && (text.charAt(i) == '=' || text.charAt(i) == ':')) {
                    key = text.substring(keyStart, i);
                    sepIdx = i;
                } else {
                    // Not a key=val token; advance past current token/quoted span.
                    i = skipUnmatchedToken(text, keyStart);
                    continue;
                }
            }

            if (sepIdx < 0) {
                i = skipUnmatchedToken(text, i);
                continue;
            }

            int valPos = sepIdx + 1;
            if (text.charAt(sepIdx) == ':') {
                while (valPos < len && text.charAt(valPos) == ' ') {
                    valPos++;
                }
            }
            boolean keep = allowlist.contains(key);
            if (valPos < len && text.charAt(valPos) == '"') {
                StringBuilder sb = keep ? new StringBuilder() : null;
                int next = readQuotedValue(text, valPos, sb);
                if (keep && sb != null) {
                    out.record(key, sb.toString(), allowlist);
                }
                i = next;
            } else {
                int valStart = valPos;
                while (valPos < len && text.charAt(valPos) != ' '
                        && text.charAt(valPos) != '\t'
                        && text.charAt(valPos) != ';') {
                    valPos++;
                }
                if (keep) {
                    out.record(key, text.substring(valStart, valPos), allowlist);
                }
                i = valPos;
            }
        }
    }

    private static boolean looksLikeSemicolonColonFormat(String text) {
        // Check Point Log Exporter format: key:"val"; key2:"val2" or key: val; key2: val2.
        // Decided by the FIRST key separator: ':' => semicolon format; '=' (or anything else) =>
        // key=value format. Quoted ';' and timestamp ':' inside values never switch the format.
        if (text.indexOf(';') < 0) {
            return false;
        }
        int len = text.length();
        int i = 0;
        while (i < len && (text.charAt(i) == ' ' || text.charAt(i) == '[')) {
            i++;
        }
        if (text.startsWith("operation number", i)) {
            i += "operation number".length();
            while (i < len && text.charAt(i) == ' ') {
                i++;
            }
        } else {
            while (i < len && isKvKeyChar(text.charAt(i))) {
                i++;
            }
        }
        return i < len && text.charAt(i) == ':';
    }

    private static void scanSemicolonColonKv(String text, Set<String> allowlist, KvExtraction out) {
        int len = text.length();
        int i = 0;
        while (i < len) {
            // Find next unquoted ';'
            int segStart = i;
            boolean inQuotes = false;
            boolean escaped = false;
            while (i < len) {
                char c = text.charAt(i);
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
                    } else if (c == ';') {
                        break;
                    }
                }
                i++;
            }
            int segEnd = i;
            if (i < len && text.charAt(i) == ';') {
                i++;
            }

            // Trim whitespace on segment bounds
            while (segStart < segEnd && text.charAt(segStart) == ' ') {
                segStart++;
            }
            while (segEnd > segStart && text.charAt(segEnd - 1) == ' ') {
                segEnd--;
            }
            // Check Point Log Exporter wraps the payload as "[key:\"v\"; ...]": drop the wrapper.
            if (segStart < segEnd && text.charAt(segStart) == '[' && isFirstSegment(text, segStart)) {
                segStart++;
            }
            if (segEnd > segStart && i >= len && text.charAt(segEnd - 1) == ']') {
                segEnd--;
                while (segEnd > segStart && text.charAt(segEnd - 1) == ' ') {
                    segEnd--;
                }
            }
            if (segStart >= segEnd) {
                continue;
            }

            // Find first ':' or '=' outside quotes
            int sep = -1;
            for (int p = segStart; p < segEnd; p++) {
                char c = text.charAt(p);
                if (c == '"') {
                    break;
                }
                if (c == ':' || c == '=') {
                    sep = p;
                    break;
                }
            }
            if (sep <= segStart) {
                continue;
            }
            String key = text.substring(segStart, sep).trim();
            if (!allowlist.contains(key)) {
                continue;
            }
            int valStart = sep + 1;
            while (valStart < segEnd && text.charAt(valStart) == ' ') {
                valStart++;
            }
            if (valStart < segEnd && text.charAt(valStart) == '"') {
                StringBuilder sb = new StringBuilder();
                readQuotedValue(text, valStart, sb);
                out.record(key, sb.toString(), allowlist);
            } else {
                out.record(key, text.substring(valStart, segEnd), allowlist);
            }
        }
    }

    private static boolean isFirstSegment(String text, int idx) {
        for (int p = 0; p < idx; p++) {
            if (text.charAt(p) != ' ') {
                return false;
            }
        }
        return true;
    }

    private static int readQuotedValue(String text, int openQuoteIdx, StringBuilder out) {
        int len = text.length();
        int i = openQuoteIdx + 1;
        boolean escaped = false;
        while (i < len) {
            char c = text.charAt(i);
            if (escaped) {
                if (out != null) {
                    out.append(c);
                }
                escaped = false;
            } else if (c == '\\') {
                escaped = true;
            } else if (c == '"') {
                return i + 1;
            } else {
                if (out != null) {
                    out.append(c);
                }
            }
            i++;
        }
        return len;
    }

    private static int skipUnmatchedToken(String text, int start) {
        int len = text.length();
        int i = start;
        if (i < len && text.charAt(i) == '"') {
            return readQuotedValue(text, i, null);
        }
        while (i < len && text.charAt(i) != ' ' && text.charAt(i) != '\t' && text.charAt(i) != ';') {
            if (text.charAt(i) == '"') {
                return readQuotedValue(text, i, null);
            }
            i++;
        }
        return i == start ? start + 1 : i;
    }

    private static boolean isKvKeyChar(char c) {
        return (c >= 'A' && c <= 'Z')
                || (c >= 'a' && c <= 'z')
                || (c >= '0' && c <= '9')
                || c == '_' || c == '-' || c == '.';
    }

    /**
     * Splits a CSV line respecting RFC 4180 double-quoted fields, capping extracted columns at
     * {@code maxColumns}. Returns {@code null} if a quoted field is unclosed.
     */
    private static List<String> splitBoundedCsv(String line, int maxColumns) {
        List<String> cols = new ArrayList<>(Math.min(maxColumns, 26));
        int len = line.length();
        int i = 0;
        while (i <= len && cols.size() < maxColumns) {
            if (i == len) {
                cols.add("");
                break;
            }
            if (line.charAt(i) == '"') {
                i++;
                StringBuilder sb = new StringBuilder();
                boolean closed = false;
                while (i < len) {
                    char c = line.charAt(i);
                    if (c == '"') {
                        if (i + 1 < len && line.charAt(i + 1) == '"') {
                            sb.append('"');
                            i += 2;
                        } else {
                            closed = true;
                            i++;
                            break;
                        }
                    } else {
                        sb.append(c);
                        i++;
                    }
                }
                if (!closed) {
                    return null;
                }
                cols.add(sb.toString());
                if (i < len) {
                    if (line.charAt(i) != ',') {
                        return null;
                    }
                    i++;
                } else {
                    break;
                }
            } else {
                int start = i;
                while (i < len && line.charAt(i) != ',') {
                    i++;
                }
                cols.add(line.substring(start, i));
                if (i < len) {
                    i++;
                } else {
                    break;
                }
            }
        }
        return cols;
    }
}
