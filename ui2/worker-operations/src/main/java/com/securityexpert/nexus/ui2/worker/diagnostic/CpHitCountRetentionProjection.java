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
 *
 * <p>PO 2026-12-18 (decision-record addendum of PO_DECISION_RECORD_2026_12_16_PAN_CONFIG_LOG_BACKFILL_AND_CP_RETENTION_MEASUREMENT.md):
 * every non-OK outcome also carries a masked {@code failureShape} so the parser can be written to the real reply. It holds the
 * form of the answer (JSON or not), the exit-status class, a line-count bucket, the sorted safe top-level key names, the vendor
 * error {@code code} only when it matches {@code [a-z0-9_]{1,64}} (else {@code OTHER}), and for {@code message} (and any non-JSON
 * text) only a closed class ({@link MessageClass}) and a length bucket -- never the text. A reply with a {@code hit-count} object
 * also carries {@code hitCountTree}: the key-name paths and value types of that member, never a value.</p>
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
    /** The vendor error code is kept only in this form; anything else is the token {@code OTHER}. */
    private static final Pattern SAFE_CODE = Pattern.compile("[a-z0-9_]{1,64}");
    /** The documented Management API error-list members whose entries are classified like {@code message}. */
    private static final List<String> ERROR_LISTS = List.of("blocking-errors", "errors", "warnings");
    private static final int MAX_LIST_ENTRIES = 4;
    private static final int MAX_TREE_ENTRIES = 64;
    private static final int MAX_TREE_DEPTH = 4;

    /** The closed class of a vendor {@code message} (or of non-JSON answer text); the text itself is never kept. */
    public enum MessageClass {
        DOMAIN, LOGIN, PERMISSION, SYNTAX, LOCKED, NOT_FOUND, TIMEOUT, OTHER;

        private static final Pattern TIMEOUT_WORDS = Pattern.compile("time ?out|timed out");
        private static final Pattern LOCKED_WORDS = Pattern.compile("\\block(ed|s)?\\b");
        private static final Pattern DOMAIN_WORDS = Pattern.compile("\\bdomains?\\b");
        private static final Pattern LOGIN_WORDS = Pattern.compile("log ?in|logon|authenticat|credential|password|\\bsid\\b");
        private static final Pattern PERMISSION_WORDS = Pattern.compile(
                "permission|not authori[sz]ed|unauthori[sz]ed|denied|privilege|forbidden|not allowed");
        private static final Pattern NOT_FOUND_WORDS = Pattern.compile("not found|does not exist|doesn't exist|not exist|no such|unknown");
        private static final Pattern SYNTAX_WORDS = Pattern.compile(
                "syntax|invalid|unrecogni[sz]ed|illegal|malformed|usage|parameter|argument|missing");

        /**
         * First match wins, in this order: TIMEOUT, LOCKED, DOMAIN, LOGIN, PERMISSION, NOT_FOUND, SYNTAX; otherwise OTHER. DOMAIN
         * comes before LOGIN and NOT_FOUND because a refusal that names the domain is the question the second attempt answers.
         */
        public static MessageClass of(String text) {
            String lower = text == null ? "" : text.toLowerCase(Locale.ROOT);
            if (TIMEOUT_WORDS.matcher(lower).find()) return TIMEOUT;
            if (LOCKED_WORDS.matcher(lower).find()) return LOCKED;
            if (DOMAIN_WORDS.matcher(lower).find()) return DOMAIN;
            if (LOGIN_WORDS.matcher(lower).find()) return LOGIN;
            if (PERMISSION_WORDS.matcher(lower).find()) return PERMISSION;
            if (NOT_FOUND_WORDS.matcher(lower).find()) return NOT_FOUND;
            if (SYNTAX_WORDS.matcher(lower).find()) return SYNTAX;
            return OTHER;
        }
    }

    /** Section 3 size buckets of the answer in bytes. */
    static String sizeBucket(long bytes) {
        return bytes < 4L * 1024 ? "<4KiB" : bytes < 64L * 1024 ? "<64KiB" : bytes < 256L * 1024 ? "<256KiB" : ">=256KiB";
    }

    /** The projection of an answer the transport delivered ({@code exitStatus} of the command). */
    public static Map<String, Object> project(String answer, int exitStatus, long elapsedMs) {
        long bytes = answer == null ? 0 : answer.getBytes(StandardCharsets.UTF_8).length;
        JsonNode root = parse(answer);
        if (root == null || !root.isObject() || exitStatus != 0 || errorShaped(root)) {
            Map<String, Object> failure = head(classifyFailure(root, answer), elapsedMs, bytes);
            if (root != null && root.isObject() && root.get("hit-count") != null && root.get("hit-count").isObject()) {
                failure.put("hitCountTree", tree(root.get("hit-count")));
            }
            failure.put("failureShape", failureShape(answer, root, exitStatus));
            return failure;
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
            projection.put("failureShape", failureShape(answer, root, exitStatus));
            return projection;
        }
        projection.put("hasHitCountObject", true);
        projection.put("hitCountTree", tree(hitCount));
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
        if (outcome != Outcome.OK) projection.put("failureShape", failureShape(answer, root, exitStatus));
        return projection;
    }

    /** A projection for an exec that never produced an answer: a timeout or a channel failure. */
    public static Map<String, Object> failed(Outcome outcome, long elapsedMs, long bytes) {
        Map<String, Object> projection = head(outcome, elapsedMs, bytes);
        Map<String, Object> shape = new LinkedHashMap<>();
        shape.put("answerForm", "NOT_READ");
        shape.put("exitStatusClass", "NO_EXIT_STATUS");
        projection.put("failureShape", shape);
        return projection;
    }

    /**
     * The masked failure shape (PO 2026-12-18). Only closed tokens, counts, buckets, safe key names and the vendor error code
     * token survive; no message text, no value and no parser message.
     */
    static Map<String, Object> failureShape(String answer, JsonNode root, int exitStatus) {
        Map<String, Object> shape = new LinkedHashMap<>();
        JsonNode object = root != null && root.isObject() ? root : null;
        String form;
        String extraText = null;
        if (answer == null || answer.isBlank()) {
            form = "EMPTY";
        } else if (root != null) {
            form = root.isObject() ? "JSON_OBJECT" : root.isArray() ? "JSON_ARRAY" : "JSON_SCALAR";
            String trailing = trailingText(answer);
            if (root.isObject() && !trailing.isBlank()) {
                form = "JSON_OBJECT_THEN_TEXT";
                extraText = trailing;
            }
        } else {
            int open = answer.indexOf('{');
            int close = answer.lastIndexOf('}');
            JsonNode embedded = open >= 0 && close > open ? parse(answer.substring(open, close + 1)) : null;
            if (embedded != null && embedded.isObject()) {
                form = open == 0 ? "JSON_OBJECT_THEN_TEXT" : "TEXT_THEN_JSON_OBJECT";
                object = embedded;
                extraText = open == 0 ? answer.substring(close + 1) : answer.substring(0, open);
            } else {
                form = "NOT_JSON";
                extraText = answer;
            }
        }
        shape.put("answerForm", form);
        shape.put("exitStatusClass", exitStatusClass(exitStatus));
        shape.put("lineCountBucket", lineCountBucket(answer));
        if (extraText != null && !extraText.isBlank()) {
            shape.put("textClass", MessageClass.of(extraText).name());
            shape.put("textLengthBucket", lengthBucket(extraText.strip().length()));
        }
        if (object == null) return shape;
        List<String> keys = new ArrayList<>();
        int omitted = 0;
        for (Iterator<String> it = object.fieldNames(); it.hasNext();) {
            String name = it.next();
            if (safeName(name) && keys.size() < MAX_FIELD_NAMES) keys.add(name);
            else omitted++;
        }
        Collections.sort(keys);
        shape.put("topLevelKeys", keys);
        shape.put("topLevelKeysOmitted", omitted);
        shape.putAll(codeAndMessage(object));
        Map<String, Object> lists = new LinkedHashMap<>();
        for (String list : ERROR_LISTS) {
            JsonNode entries = object.get(list);
            if (entries == null || !entries.isArray()) continue;
            Map<String, Object> summary = new LinkedHashMap<>();
            summary.put("count", entries.size());
            List<Map<String, Object>> first = new ArrayList<>();
            for (int i = 0; i < entries.size() && i < MAX_LIST_ENTRIES; i++) {
                JsonNode entry = entries.get(i);
                first.add(entry.isObject() ? codeAndMessage(entry) : Map.of("entryType", type(entry)));
            }
            summary.put("entries", first);
            lists.put(list, summary);
        }
        if (!lists.isEmpty()) shape.put("errorLists", lists);
        return shape;
    }

    /** The text after the first JSON value of the answer (the lenient parse ignores it); empty when none or unreadable. */
    private static String trailingText(String answer) {
        try (com.fasterxml.jackson.core.JsonParser parser = JSON.createParser(answer)) {
            parser.readValueAsTree();
            long offset = parser.currentLocation().getCharOffset();
            return offset >= 0 && offset < answer.length() ? answer.substring((int) offset) : "";
        } catch (Exception unreadable) {
            return ""; // the parser message quotes the input; it is never kept
        }
    }

    /** The code token and the message class/length bucket of one error object. */
    private static Map<String, Object> codeAndMessage(JsonNode object) {
        Map<String, Object> out = new LinkedHashMap<>();
        JsonNode code = object.get("code");
        out.put("code", code == null || code.isNull() ? "MISSING"
                : code.isTextual() && SAFE_CODE.matcher(code.textValue()).matches() ? code.textValue() : "OTHER");
        JsonNode message = object.get("message");
        out.put("messagePresent", message != null && !message.isNull());
        if (message != null && message.isTextual()) {
            out.put("messageClass", MessageClass.of(message.textValue()).name());
            out.put("messageLengthBucket", lengthBucket(message.textValue().length()));
        } else if (message != null && !message.isNull()) {
            out.put("messageClass", MessageClass.OTHER.name());
            out.put("messageType", type(message));
        }
        return out;
    }

    /** {@code ZERO}, {@code ONE}, {@code OTHER_NONZERO} (2-127), {@code SIGNAL} (128-255), {@code OUT_OF_RANGE} (negative or above 255). */
    static String exitStatusClass(int exitStatus) {
        if (exitStatus == 0) return "ZERO";
        if (exitStatus == 1) return "ONE";
        if (exitStatus > 1 && exitStatus < 128) return "OTHER_NONZERO";
        if (exitStatus >= 128 && exitStatus <= 255) return "SIGNAL";
        return "OUT_OF_RANGE";
    }

    /** Character-count bucket of a text that is never kept. */
    static String lengthBucket(int length) {
        return length == 0 ? "0" : length < 64 ? "<64" : length < 256 ? "<256" : length < 1024 ? "<1024" : ">=1024";
    }

    static String lineCountBucket(String answer) {
        if (answer == null || answer.isBlank()) return "0";
        long lines = answer.strip().lines().count();
        return lines == 1 ? "1" : lines <= 5 ? "2-5" : lines <= 20 ? "6-20" : ">20";
    }

    private static boolean safeName(String name) {
        return SAFE_FIELD_NAME.matcher(name).matches() && !SENSITIVE_KEY.matcher(name).find();
    }

    private static String type(JsonNode node) {
        if (node == null || node.isNull()) return "NULL";
        if (node.isBoolean()) return "BOOLEAN";
        if (node.isNumber()) return "NUMBER";
        if (node.isTextual()) return "STRING";
        if (node.isArray()) return "ARRAY";
        if (node.isObject()) return "OBJECT";
        return "OTHER";
    }

    /**
     * The key-name tree of the {@code hit-count} member: sorted {@code path:TYPE} entries (path segments joined by '.', which a
     * safe name never contains), at most {@value #MAX_TREE_DEPTH} levels and {@value #MAX_TREE_ENTRIES} entries. A segment with an
     * unsafe or secret-shaped name is counted in {@code omitted}, never written. Arrays are typed, not entered. No value is kept.
     */
    static Map<String, Object> tree(JsonNode hitCount) {
        List<String> paths = new ArrayList<>();
        int[] omitted = {0};
        walk(hitCount, "", 1, paths, omitted);
        Collections.sort(paths);
        Map<String, Object> tree = new LinkedHashMap<>();
        tree.put("paths", paths);
        tree.put("omitted", omitted[0]);
        return tree;
    }

    private static void walk(JsonNode node, String prefix, int depth, List<String> paths, int[] omitted) {
        for (Iterator<Map.Entry<String, JsonNode>> it = node.fields(); it.hasNext();) {
            Map.Entry<String, JsonNode> member = it.next();
            if (!safeName(member.getKey()) || paths.size() >= MAX_TREE_ENTRIES) {
                omitted[0]++;
                continue;
            }
            String path = prefix + member.getKey();
            paths.add(path + ":" + type(member.getValue()));
            if (member.getValue().isObject() && depth < MAX_TREE_DEPTH) walk(member.getValue(), path + ".", depth + 1, paths, omitted);
        }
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
