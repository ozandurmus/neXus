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
 *   <li>the outcome class {@code OK} / {@code NOT_JSON} / {@code ERROR_TEXT} / {@code REFUSED} / {@code TIMEOUT} /
 *       {@code CHANNEL_FAILED};</li>
 *   <li>elapsed milliseconds, a size bucket ({@code LT_4_KIB}, {@code LT_64_KIB}, {@code LT_1_MIB}, {@code GE_1_MIB}), the line
 *       count and the pager prompts answered;</li>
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

    public enum Outcome { OK, NOT_JSON, ERROR_TEXT, REFUSED, TIMEOUT, CHANNEL_FAILED }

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
        JsonNode tree = null;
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
                    tree = parse(body);
                    outcome = tree != null && tree.isObject() ? Outcome.OK : Outcome.NOT_JSON;
                    if (outcome != Outcome.OK) tree = null;
                }
            }
            default -> outcome = Outcome.CHANNEL_FAILED;
        }
        Map<String, Object> projection = head("MEASURED", row);
        projection.put("outcome", outcome.name());
        projection.put("commandSent", true);
        projection.put("elapsedMs", Math.max(0L, elapsedMs));
        projection.put("sizeBucket", sizeBucket(result.bytes()));
        projection.put("lineCount", result.lines());
        projection.put("pagerPrompts", result.pagesAnswered());

        Map<String, Boolean> presence = new LinkedHashMap<>();
        for (String term : SECRET_TERMS) presence.put(term, false);
        if (text != null) for (String line : text.split("\n", -1)) mark(presence, line);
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

    /** Strict: one JSON value, nothing after it. A parse failure carries no message out of this method. */
    private static JsonNode parse(String body) {
        if (body.isEmpty() || body.charAt(0) != '{') return null;
        try {
            return JSON.readTree(body);
        } catch (Exception notJson) {
            return null;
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
