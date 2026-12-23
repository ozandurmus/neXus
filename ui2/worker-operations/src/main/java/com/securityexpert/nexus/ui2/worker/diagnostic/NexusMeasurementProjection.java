package com.securityexpert.nexus.ui2.worker.diagnostic;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.regex.Pattern;

import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.core.io.JsonEOFException;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.jobs.diagnostic.NexusCommandMeasurement.Row;
import com.securityexpert.nexus.ui2.jobs.transport.StreamedInteractiveResult;

/**
 * The sanitized measurement projection of one Nexus row (docs/design/NEXUS_COMMAND_GATE_PROPOSAL_2026_12_16.md section 3), and
 * nothing else. It is computed from the answer held in memory; the answer is discarded by the caller right after. The
 * projection holds:
 *
 * <ul>
 *   <li>the outcome class {@code OK} / {@code NOT_JSON} / {@code EMPTY} (a JSON row answered with nothing; what that
 *       means is not proven) / {@code ERROR_TEXT} / {@code REFUSED} / {@code TIMEOUT} /
 *       {@code CHANNEL_FAILED};</li>
 *   <li>elapsed milliseconds, a size bucket ({@code LT_4_KIB}, {@code LT_64_KIB}, {@code LT_1_MIB}, {@code GE_1_MIB}), the line
 *       count and the pager prompts answered;</li>
 *   <li>for a JSON row whose command completed without an error text, how the answer was read, in fixed words and counts only:
 *       {@code jsonForm} = {@code SINGLE_LINE} (one JSON object, read as it came) / {@code REJOINED} (one JSON object once the
 *       line breaks were removed) / {@code EMPTY} / {@code MULTIPLE_VALUES} / {@code NOT_JSON_TEXT} / {@code CUT_OFF} (ends
 *       before the value closes); {@code joinedLines}, the lines joined for the second strict read (0 when none were); and
 *       {@code fullWidthLines}, true when there is more than one line and all but the last have the terminal width;</li>
 *   <li>for JSON: the set of key names of identifier shape (a key of any other shape is counted, never named), and the row
 *       count of every {@code TABLE_*} -- never a value;</li>
 *   <li>presence booleans: any key or line containing {@code auth}, {@code key}, {@code pass} or {@code secret} (case
 *       insensitive). A {@code true} marks the row {@code WITHDRAWN};</li>
 *   <li>identity rows only (N1 {@code proc_board_id}, N2 chassis serial): {@code MATCH} / {@code MISMATCH} / {@code MISSING} /
 *       {@code NOT_EVALUABLE} against the SHA-256 digest the PO supplied locally (trimmed value, identity law: no other
 *       normalization), never the value.</li>
 * </ul>
 *
 * Field names for N2 are {@code UNVERIFIED} until measured (gate proposal, source S-14): a chassis entry is the object whose
 * {@code name} is {@code Chassis}; its serial is {@code serialnum}. A different shape reports {@code MISSING}, never a guess.
 */
public final class NexusMeasurementProjection {
    private NexusMeasurementProjection() {}

    public enum Outcome { OK, NOT_JSON, EMPTY, ERROR_TEXT, REFUSED, TIMEOUT, CHANNEL_FAILED }

    public enum JsonForm { SINGLE_LINE, REJOINED, EMPTY, MULTIPLE_VALUES, NOT_JSON_TEXT, CUT_OFF }

    /** The columns the interactive shell opens its terminal with ({@code setPtySize(4096, ...)}). */
    static final int TERMINAL_COLUMNS = 4096;

    /** How one answer was read: the object (or {@code null}), the form, and the joined text when a second read was tried. */
    private record JsonRead(JsonNode tree, JsonForm form, String joined, int joinedLines, boolean fullWidthLines) {}

    /** Identifier shape: the only key names that are listed. Anything else (an address, an interface, a space) is counted. */
    static final Pattern KEY_NAME = Pattern.compile("[A-Za-z_][A-Za-z0-9_-]{0,63}");
    static final int MAX_KEY_NAMES = 512;
    static final List<String> SECRET_TERMS = List.of("auth", "key", "pass", "secret");
    private static final Pattern ERROR_LINE = Pattern.compile("(?i)^(%|error\\b|invalid\\b|syntax error|cmd exec error|"
            + "permission denied|not authorized)");
    private static final ObjectMapper JSON = new ObjectMapper().enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS);

    /** A row that was never sent (the connection failed, the session was lost, or the gate was withdrawn mid-job). */
    public static Map<String, Object> notSent(Row row, String reason) {
        Map<String, Object> projection = head("UNKNOWN", row);
        projection.put("rowState", "NOT_SENT");
        projection.put("outcome", Outcome.CHANNEL_FAILED.name());
        projection.put("reason", reason);
        projection.put("commandSent", false);
        return projection;
    }

    /**
     * The projection of one sent row.
     *
     * @param text            the answer held in memory (lines joined by {@code \n}); {@code null} when nothing was held
     * @param expectedDigest  the PO's locally supplied SHA-256 digest for an identity row, if configured
     */
    public static Map<String, Object> project(Row row, StreamedInteractiveResult result, String text, long elapsedMs,
            Optional<String> expectedDigest) {
        Outcome outcome;
        JsonRead read = null;
        switch (result.kind()) {
            case TIMED_OUT -> outcome = Outcome.TIMEOUT;
            case CLI_ERROR -> outcome = Outcome.REFUSED;
            case COMPLETED -> {
                String body = text == null ? "" : text.strip();
                if (errorShaped(body)) {
                    outcome = Outcome.ERROR_TEXT;
                } else if (!row.json()) {
                    outcome = body.isEmpty() ? Outcome.ERROR_TEXT : Outcome.OK;
                } else {
                    read = read(body);
                    outcome = read.tree() != null ? Outcome.OK
                            : read.form() == JsonForm.EMPTY ? Outcome.EMPTY : Outcome.NOT_JSON;
                }
            }
            default -> outcome = Outcome.CHANNEL_FAILED;
        }
        JsonNode tree = read == null ? null : read.tree();
        Map<String, Object> projection = head("MEASURED", row);
        projection.put("outcome", outcome.name());
        projection.put("commandSent", true);
        projection.put("elapsedMs", Math.max(0L, elapsedMs));
        projection.put("sizeBucket", sizeBucket(result.bytes()));
        projection.put("lineCount", result.lines());
        projection.put("pagerPrompts", result.pagesAnswered());
        if (read != null) {
            projection.put("jsonForm", read.form().name());
            projection.put("joinedLines", read.joinedLines());
            projection.put("fullWidthLines", read.fullWidthLines());
        }

        Map<String, Boolean> presence = new LinkedHashMap<>();
        for (String term : SECRET_TERMS) presence.put(term, false);
        if (text != null) for (String line : text.split("\n", -1)) mark(presence, line);
        // A word broken across two lines is only visible in the joined text.
        if (read != null && read.joined() != null) mark(presence, read.joined());
        if (tree != null) {
            TreeSet<String> names = new TreeSet<>();
            int[] notListed = {0};
            Map<String, Long> tables = new TreeMap<>();
            walk(tree, names, notListed, tables, presence);
            Map<String, Object> json = new LinkedHashMap<>();
            json.put("keyNames", List.copyOf(names));
            json.put("keyNamesNotListed", notListed[0]);
            json.put("tableRowCounts", tables);
            projection.put("json", json);
        }
        projection.put("secretPresence", presence);
        boolean withdrawn = presence.containsValue(Boolean.TRUE);
        projection.put("rowState", withdrawn ? "WITHDRAWN" : "MEASURED");
        if (row.identity()) projection.put("identity", identity(row, tree, outcome, expectedDigest));
        return projection;
    }

    private static Map<String, Object> head(String status, Row row) {
        Map<String, Object> projection = new LinkedHashMap<>();
        projection.put("status", status);
        projection.put("row", row.name());
        projection.put("gateId", row.gateId());
        projection.put("literal", row.literal());
        return projection;
    }

    static String sizeBucket(long bytes) {
        if (bytes < 4L * 1024) return "LT_4_KIB";
        if (bytes < 64L * 1024) return "LT_64_KIB";
        if (bytes < 1024L * 1024) return "LT_1_MIB";
        return "GE_1_MIB";
    }

    private static boolean errorShaped(String body) {
        if (body.isEmpty()) return false;
        int nl = body.indexOf('\n');
        String first = (nl < 0 ? body : body.substring(0, nl)).strip();
        return ERROR_LINE.matcher(first).lookingAt();
    }

    /**
     * Strict first, as received. If that fails and there is more than one line (the terminal breaks a long line at its
     * width), the line breaks are removed and the text is read strictly again: a raw line break is not legal inside a JSON
     * string and has no meaning outside one, so this cannot change a valid value. No bracket, quote or comma is repaired.
     */
    private static JsonRead read(String body) {
        if (body.isEmpty()) return new JsonRead(null, JsonForm.EMPTY, null, 0, false);
        String[] lines = body.split("\n", -1);
        boolean fullWidth = fullWidth(lines);
        JsonNode tree = parse(body);
        if (tree != null) return new JsonRead(tree, JsonForm.SINGLE_LINE, null, 0, fullWidth);
        if (lines.length == 1) return new JsonRead(null, failure(body), null, 0, false);
        String joined = body.replace("\r", "").replace("\n", "");
        tree = parse(joined);
        return new JsonRead(tree, tree != null ? JsonForm.REJOINED : failure(joined), joined, lines.length, fullWidth);
    }

    private static boolean fullWidth(String[] lines) {
        for (int i = 0; i < lines.length - 1; i++) {
            String line = lines[i].endsWith("\r") ? lines[i].substring(0, lines[i].length() - 1) : lines[i];
            if (line.codePointCount(0, line.length()) != TERMINAL_COLUMNS) return false;
        }
        return lines.length > 1;
    }

    /** Strict: one JSON object, nothing after it. A parse failure carries no message out of this method. */
    private static JsonNode parse(String body) {
        if (body.isEmpty() || body.charAt(0) != '{') return null;
        try {
            JsonNode tree = JSON.readTree(body);
            return tree != null && tree.isObject() ? tree : null;
        } catch (Exception notJson) {
            return null;
        }
    }

    /** Why a text is not one JSON object, as one fixed word; the parser's own message is never passed on. */
    private static JsonForm failure(String text) {
        if (text.charAt(0) != '{') return JsonForm.NOT_JSON_TEXT;
        boolean closed = false;
        try (JsonParser parser = JSON.createParser(text)) {
            parser.nextToken();
            parser.skipChildren();
            closed = true;
            return parser.nextToken() == null ? JsonForm.NOT_JSON_TEXT : JsonForm.MULTIPLE_VALUES;
        } catch (JsonEOFException endsEarly) {
            return closed ? JsonForm.NOT_JSON_TEXT : JsonForm.CUT_OFF;
        } catch (Exception notJson) {
            return JsonForm.NOT_JSON_TEXT;
        }
    }

    private static void mark(Map<String, Boolean> presence, String text) {
        String lower = text.toLowerCase(Locale.ROOT);
        for (String term : SECRET_TERMS) if (lower.contains(term)) presence.put(term, true);
    }

    private static void walk(JsonNode node, TreeSet<String> names, int[] notListed, Map<String, Long> tables,
            Map<String, Boolean> presence) {
        if (node.isObject()) {
            for (Map.Entry<String, JsonNode> field : node.properties()) {
                String name = field.getKey();
                mark(presence, name);
                if (KEY_NAME.matcher(name).matches() && (names.contains(name) || names.size() < MAX_KEY_NAMES)) names.add(name);
                else notListed[0]++;
                if (name.startsWith("TABLE_") && KEY_NAME.matcher(name).matches()) tables.merge(name, rows(field.getValue()), Long::sum);
                walk(field.getValue(), names, notListed, tables, presence);
            }
        } else if (node.isArray()) {
            for (JsonNode element : node) walk(element, names, notListed, tables, presence);
        }
    }

    /** NX-OS tables hold their rows under one {@code ROW_*} key: an array of rows, or one object for a single row. */
    private static long rows(JsonNode table) {
        long count = 0;
        List<JsonNode> tablesInArray = new ArrayList<>();
        if (table.isArray()) table.forEach(tablesInArray::add); else tablesInArray.add(table);
        for (JsonNode one : tablesInArray) {
            if (!one.isObject()) continue;
            for (Map.Entry<String, JsonNode> field : one.properties()) {
                if (!field.getKey().startsWith("ROW_")) continue;
                JsonNode value = field.getValue();
                count += value.isArray() ? value.size() : value.isObject() ? 1 : 0;
            }
        }
        return count;
    }

    private static String identity(Row row, JsonNode tree, Outcome outcome, Optional<String> expectedDigest) {
        if (outcome != Outcome.OK || tree == null) return "NOT_EVALUABLE";
        Optional<String> observed = row == Row.N1 ? text(tree.get("proc_board_id")) : chassisSerial(tree);
        if (observed.isEmpty()) return "MISSING";
        if (expectedDigest == null || expectedDigest.isEmpty()) return "NOT_EVALUABLE";
        return sha256(observed.get()).equals(expectedDigest.get()) ? "MATCH" : "MISMATCH";
    }

    private static Optional<String> chassisSerial(JsonNode node) {
        if (node == null) return Optional.empty();
        if (node.isObject()) {
            Optional<String> name = text(node.get("name"));
            if (name.isPresent() && name.get().equalsIgnoreCase("chassis")) {
                Optional<String> serial = text(node.get("serialnum"));
                if (serial.isPresent()) return serial;
            }
            for (JsonNode child : node) {
                Optional<String> found = chassisSerial(child);
                if (found.isPresent()) return found;
            }
        } else if (node.isArray()) {
            for (JsonNode child : node) {
                Optional<String> found = chassisSerial(child);
                if (found.isPresent()) return found;
            }
        }
        return Optional.empty();
    }

    /** A present, non-blank text value, whitespace-trimmed (the only representation change, applied to both sides). */
    private static Optional<String> text(JsonNode node) {
        if (node == null || !node.isTextual()) return Optional.empty();
        String value = node.asText().strip();
        return value.isEmpty() ? Optional.empty() : Optional.of(value);
    }

    static String sha256(String value) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException impossible) {
            throw new IllegalStateException("SHA-256 unavailable", impossible);
        }
    }
}
