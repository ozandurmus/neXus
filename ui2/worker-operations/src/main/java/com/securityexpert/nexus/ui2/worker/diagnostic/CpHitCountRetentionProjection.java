package com.securityexpert.nexus.ui2.worker.diagnostic;

import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

/**
 * The sanitized projection of the one Check Point hit-count retention measurement (gate proposal
 * docs/design/CP_HITCOUNT_RETENTION_READ_COMMAND_GATE_PROPOSAL_2026_12_16.md section 3). The answer of
 * {@code show-global-properties} is parsed in memory, ONLY {@code hit-count.enable-hit-count} and
 * {@code hit-count.keep-hit-count-data-up-to} are read as values, and everything else is dropped: for the rest of the object only
 * a count of top-level keys and one boolean (does any key NAME outside {@code hit-count} look secret-bearing) survive. Nothing
 * here keeps, logs or returns a value other than the two enum tokens; an unrecognised retention string is reported as its length
 * and character-class shape only. A parse failure never carries the parser's message (it quotes the input).
 */
public final class CpHitCountRetentionProjection {
    private CpHitCountRetentionProjection() {}

    private static final ObjectMapper JSON = new ObjectMapper();

    /** Section 3 outcome vocabulary. */
    public enum Outcome {
        OK, MISSING_HIT_COUNT_SECTION, UNRECOGNISED_RETENTION_ENUM, UNSUPPORTED_COMMAND, REFUSED, VENDOR_ERROR, TIMEOUT,
        TRANSPORT_ERROR
    }

    /** The vendor's closed {@code keep-hit-count-data-up-to} enum; anything else is UNKNOWN (never cast or guessed). */
    public enum Retention {
        THREE_MONTHS("3 months"), SIX_MONTHS("6 months"), ONE_YEAR("1 year"), TWO_YEARS("2 years"), UNKNOWN(null);

        private final String literal;

        Retention(String literal) { this.literal = literal; }

        /** Case-insensitive exact match on the four documented literals; null, blank or anything else is UNKNOWN. */
        public static Retention of(String value) {
            if (value == null) return UNKNOWN;
            for (Retention retention : values()) {
                if (retention.literal != null && retention.literal.equalsIgnoreCase(value)) return retention;
            }
            return UNKNOWN;
        }
    }

    private static final Pattern SENSITIVE_KEY = Pattern.compile("(?i)(pass|secret|key|token|auth|cred|community|hash|cert|private)");
    private static final Pattern SAFE_FIELD_NAME = Pattern.compile("[a-z][a-z0-9-]{0,47}");
    private static final int MAX_FIELD_NAMES = 32;

    /** Section 3 size buckets of the answer in bytes. */
    static String sizeBucket(long bytes) {
        return bytes < 4L * 1024 ? "<4KiB" : bytes < 64L * 1024 ? "<64KiB" : bytes < 256L * 1024 ? "<256KiB" : ">=256KiB";
    }

    /** The projection of an answer the transport delivered ({@code exitStatus} of the command). */
    public static Map<String, Object> project(String answer, int exitStatus, long elapsedMs) {
        long bytes = answer == null ? 0 : answer.getBytes(StandardCharsets.UTF_8).length;
        JsonNode root = parse(answer);
        if (root == null || !root.isObject() || exitStatus != 0 || errorShaped(root)) {
            return head(classifyFailure(root, answer), elapsedMs, bytes);
        }
        Map<String, Object> projection = head(Outcome.OK, elapsedMs, bytes);
        projection.put("topLevelKeyCount", root.size());
        JsonNode hitCount = root.get("hit-count");
        boolean sensitiveOutside = sensitiveOutside(root);
        projection.put("sensitiveKeyNamePresentOutsideHitCount", sensitiveOutside);
        if (hitCount == null || !hitCount.isObject()) {
            projection.put("hasHitCountObject", false);
            projection.put("hitCountFieldNames", List.of());
            projection.put("enableHitCount", "MISSING");
            projection.put("retentionBucket", "MISSING");
            projection.put("outcome", Outcome.MISSING_HIT_COUNT_SECTION.name());
            projection.put("status", "MEASURED");
            return projection;
        }
        projection.put("hasHitCountObject", true);
        List<String> names = new ArrayList<>();
        int omitted = 0;
        boolean sensitiveInside = false;
        for (Iterator<String> it = hitCount.fieldNames(); it.hasNext();) {
            String name = it.next();
            if (SENSITIVE_KEY.matcher(name).find()) sensitiveInside = true;
            if (SAFE_FIELD_NAME.matcher(name).matches() && !SENSITIVE_KEY.matcher(name).find() && names.size() < MAX_FIELD_NAMES) {
                names.add(name);
            } else {
                omitted++;
            }
        }
        Collections.sort(names);
        projection.put("hitCountFieldNames", names);
        projection.put("hitCountFieldNamesOmitted", omitted);
        projection.put("sensitiveKeyNamePresentInHitCount", sensitiveInside);
        JsonNode enable = hitCount.get("enable-hit-count");
        String enableToken = enable == null || enable.isNull() ? "MISSING" : enable.isBoolean() ? (enable.booleanValue() ? "TRUE" : "FALSE")
                : "NON_BOOLEAN";
        projection.put("enableHitCount", enableToken);
        JsonNode retention = hitCount.get("keep-hit-count-data-up-to");
        String retentionToken;
        if (retention == null || retention.isNull()) {
            retentionToken = "MISSING";
        } else if (retention.isTextual() && Retention.of(retention.textValue()) != Retention.UNKNOWN) {
            retentionToken = Retention.of(retention.textValue()).name();
        } else {
            retentionToken = "UNRECOGNISED";
            projection.put("retentionLength", retention.isTextual() ? retention.textValue().length() : -1);
            projection.put("retentionShape", retention.isTextual() ? shape(retention.textValue()) : "NON_STRING");
        }
        projection.put("retentionBucket", retentionToken);
        // Hit count switched off: the retention value is moot, the measurement is complete.
        boolean retentionKnown = !"UNRECOGNISED".equals(retentionToken) && !"MISSING".equals(retentionToken);
        Outcome outcome = "FALSE".equals(enableToken) || retentionKnown ? Outcome.OK : Outcome.UNRECOGNISED_RETENTION_ENUM;
        projection.put("outcome", outcome.name());
        projection.put("status", "MEASURED");
        return projection;
    }

    /** A projection for an exec that never produced an answer: a timeout or a channel failure. */
    public static Map<String, Object> failed(Outcome outcome, long elapsedMs, long bytes) {
        return head(outcome, elapsedMs, bytes);
    }

    private static Map<String, Object> head(Outcome outcome, long elapsedMs, long bytes) {
        Map<String, Object> projection = new LinkedHashMap<>();
        projection.put("status", outcome == Outcome.OK ? "MEASURED" : "UNKNOWN");
        projection.put("outcome", outcome.name());
        projection.put("elapsedMs", elapsedMs);
        projection.put("sizeBucket", sizeBucket(bytes));
        return projection;
    }

    private static JsonNode parse(String answer) {
        if (answer == null || answer.isBlank()) return null;
        try {
            return JSON.readTree(answer);
        } catch (Exception unreadable) {
            return null; // the parser message quotes the input; it is never kept
        }
    }

    /** The API error reply shape: an object with a {@code code} and a {@code message}, and no hit-count section. */
    private static boolean errorShaped(JsonNode root) {
        return root.has("code") && root.has("message") && !root.has("hit-count");
    }

    private static Outcome classifyFailure(JsonNode root, String answer) {
        String code = root != null && root.path("code").isTextual() ? root.path("code").textValue().toLowerCase(Locale.ROOT) : "";
        String text = (code + " " + (answer == null ? "" : answer.toLowerCase(Locale.ROOT)));
        if (text.contains("unknown command") || text.contains("command not found") || text.contains("not recognized")
                || text.contains("unrecognized") || text.contains("invalid command") || text.contains("err_unknown")
                || text.contains("not_found")) {
            return Outcome.UNSUPPORTED_COMMAND;
        }
        if (text.contains("denied") || text.contains("not authorized") || text.contains("unauthorized")
                || text.contains("permission") || text.contains("authorization") || text.contains("login_failed")
                || text.contains("login failed")) {
            return Outcome.REFUSED;
        }
        return Outcome.VENDOR_ERROR;
    }

    /** True when any object key anywhere outside the {@code hit-count} member of the root looks secret-bearing. */
    private static boolean sensitiveOutside(JsonNode root) {
        ArrayDeque<JsonNode> pending = new ArrayDeque<>();
        for (Iterator<Map.Entry<String, JsonNode>> it = root.fields(); it.hasNext();) {
            Map.Entry<String, JsonNode> member = it.next();
            if ("hit-count".equals(member.getKey())) continue;
            if (SENSITIVE_KEY.matcher(member.getKey()).find()) return true;
            pending.add(member.getValue());
        }
        while (!pending.isEmpty()) {
            JsonNode node = pending.poll();
            if (node.isObject()) {
                for (Iterator<Map.Entry<String, JsonNode>> it = node.fields(); it.hasNext();) {
                    Map.Entry<String, JsonNode> member = it.next();
                    if (SENSITIVE_KEY.matcher(member.getKey()).find()) return true;
                    pending.add(member.getValue());
                }
            } else if (node.isArray()) {
                node.forEach(pending::add);
            }
        }
        return false;
    }

    /** Character-class shape only: runs of {@code L} letters, {@code D} digits, {@code S} spaces, {@code O} other. */
    private static String shape(String value) {
        StringBuilder shape = new StringBuilder();
        char last = 0;
        for (int i = 0; i < value.length() && shape.length() < 32; i++) {
            char c = value.charAt(i);
            char cls = Character.isLetter(c) ? 'L' : Character.isDigit(c) ? 'D' : c == ' ' ? 'S' : 'O';
            if (cls != last) shape.append(cls);
            last = cls;
        }
        return shape.toString();
    }
}
