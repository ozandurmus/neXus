package com.securityexpert.nexus.ui2.worker.inventory.nxos;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

import com.fasterxml.jackson.core.JsonFactory;
import com.fasterxml.jackson.core.StreamReadConstraints;
import com.fasterxml.jackson.core.StreamReadFeature;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import com.securityexpert.nexus.ui2.worker.inventory.nxos.NxosRead.NotRead;
import com.securityexpert.nexus.ui2.worker.inventory.nxos.NxosValue.Unknown;

/**
 * The strict reader of one `| json` answer and the field access of the parsers. Nothing here keeps, logs or throws the
 * answer text: a parse failure leaves this class as a closed reason only.
 */
final class NxosJsonAnswer {
    private NxosJsonAnswer() {}

    static final int MAX_DEPTH = 32;
    static final int MAX_TOKEN_CHARS = 128;

    private static final ObjectMapper JSON = new ObjectMapper(JsonFactory.builder()
            .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
            .streamReadConstraints(StreamReadConstraints.builder().maxNestingDepth(MAX_DEPTH).build())
            .build())
            .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS);
    private static final Pattern DIGITS = Pattern.compile("[0-9]{1,10}");

    /** As received first, then once with the line breaks removed; one JSON object with nothing after it. */
    static NxosRead<JsonNode> read(String text) {
        if (text == null) return NxosRead.notRead(NotRead.EMPTY);
        if (text.length() > NxosAnswerText.MAX_CHARS) return NxosRead.notRead(NotRead.OVER_LIMIT);
        String body = text.strip();
        if (body.isEmpty()) return NxosRead.notRead(NotRead.EMPTY);
        if (NxosAnswerText.errorShaped(body)) return NxosRead.notRead(NotRead.COMMAND_REFUSED);
        JsonNode tree = parse(body);
        if (tree == null && body.indexOf('\n') >= 0) tree = parse(NxosAnswerText.joinLines(body));
        if (tree == null) return NxosRead.notRead(NotRead.NOT_ONE_OBJECT);
        NotRead refused = inspect(tree);
        return refused == null ? NxosRead.of(tree) : NxosRead.notRead(refused);
    }

    private static JsonNode parse(String body) {
        if (body.charAt(0) != '{') return null;
        try {
            JsonNode tree = JSON.readTree(body);
            return tree != null && tree.isObject() ? tree : null;
        } catch (Exception notJson) {
            return null;
        }
    }

    /** Secret-shaped field names and malformed `TABLE_x` / `ROW_x` pairs, anywhere in the answer. */
    private static NotRead inspect(JsonNode node) {
        if (node.isObject()) {
            for (Map.Entry<String, JsonNode> field : node.properties()) {
                String name = field.getKey();
                if (NxosAnswerText.secretShaped(name)) return NotRead.SECRET_SHAPED;
                if (name.startsWith("TABLE_") && !wellFormed(field.getValue(), "ROW_" + name.substring(6))) {
                    return NotRead.TABLE_SHAPE;
                }
                NotRead nested = inspect(field.getValue());
                if (nested != null) return nested;
            }
        } else if (node.isArray()) {
            for (JsonNode element : node) {
                NotRead nested = inspect(element);
                if (nested != null) return nested;
            }
        }
        return null;
    }

    private static boolean wellFormed(JsonNode table, String rowName) {
        JsonNode rows = table.get(rowName);
        if (!table.isObject() || rows == null) return false;
        if (rows.isObject()) return true;
        if (!rows.isArray()) return false;
        for (JsonNode row : rows) if (!row.isObject()) return false;
        return true;
    }

    /** The rows of `TABLE_name` under {@code parent} (one row is an object), or {@code null} when there is no table. */
    static List<JsonNode> rows(JsonNode parent, String name) {
        JsonNode table = parent.get("TABLE_" + name);
        if (table == null) return null;
        JsonNode rows = table.get("ROW_" + name);
        List<JsonNode> list = new ArrayList<>();
        if (rows.isArray()) rows.forEach(list::add); else list.add(rows);
        return list;
    }

    /** A present, non-blank text value, whitespace-trimmed; the only representation change. */
    static NxosValue<String> text(JsonNode row, String field) {
        JsonNode node = row.get(field);
        if (node == null || node.isNull()) return NxosValue.unknown(Unknown.MISSING);
        if (!node.isTextual()) return NxosValue.unknown(Unknown.WRONG_TYPE);
        return token(node.asText());
    }

    /** An identifier the vendor writes as text or as a whole number; kept as written, never reformatted. */
    static NxosValue<String> identifier(JsonNode row, String field) {
        JsonNode node = row.get(field);
        if (node != null && node.isIntegralNumber()) return token(node.asText());
        return text(row, field);
    }

    static NxosValue<String> token(String raw) {
        String value = raw.strip();
        if (value.isEmpty()) return NxosValue.unknown(Unknown.MISSING);
        if (value.length() > MAX_TOKEN_CHARS || value.chars().anyMatch(Character::isISOControl)) {
            return NxosValue.unknown(Unknown.BAD_VALUE);
        }
        return NxosValue.of(value);
    }

    /** A count or metric: a whole number, or its decimal text. */
    static NxosValue<Long> number(JsonNode row, String field, long max) {
        JsonNode node = row.get(field);
        if (node == null || node.isNull()) return NxosValue.unknown(Unknown.MISSING);
        long value;
        if (node.isIntegralNumber() && node.canConvertToLong()) value = node.asLong();
        else if (node.isTextual() && DIGITS.matcher(node.asText()).matches()) value = Long.parseLong(node.asText());
        else return NxosValue.unknown(node.isTextual() || node.isNumber() ? Unknown.BAD_VALUE : Unknown.WRONG_TYPE);
        return value < 0 || value > max ? NxosValue.unknown(Unknown.BAD_VALUE) : NxosValue.of(value);
    }

    /** A documented word, mapped by exact match only. */
    static <E> NxosValue<E> word(JsonNode row, String field, Map<String, E> vocabulary) {
        NxosValue<String> text = text(row, field);
        if (!text.known()) return NxosValue.unknown(text.unknown());
        E value = vocabulary.get(text.value());
        return value == null ? NxosValue.unknown(Unknown.UNKNOWN_WORD) : NxosValue.of(value);
    }
}
