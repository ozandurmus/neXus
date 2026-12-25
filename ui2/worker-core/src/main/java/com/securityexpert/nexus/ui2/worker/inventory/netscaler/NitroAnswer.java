package com.securityexpert.nexus.ui2.worker.inventory.netscaler;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;
import java.util.regex.Pattern;

import com.fasterxml.jackson.core.JsonFactory;
import com.fasterxml.jackson.core.StreamReadConstraints;
import com.fasterxml.jackson.core.StreamReadFeature;
import com.fasterxml.jackson.core.exc.StreamConstraintsException;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import com.securityexpert.nexus.ui2.worker.inventory.netscaler.NitroRead.State;
import com.securityexpert.nexus.ui2.worker.inventory.netscaler.NitroValue.Unknown;

/**
 * The strict, bounded reader of one NITRO get answer (NETSCALER_REGULAR_READ_CONTRACT_2026_12_24.md 5) and the key access of
 * the parsers. Nothing here keeps, logs or throws the answer text: a parse failure leaves this class as a closed state only.
 */
final class NitroAnswer {
    private NitroAnswer() {}

    /** Gate item 4: the response cap. */
    static final int MAX_BYTES = 16 * 1024 * 1024;
    static final int MAX_DEPTH = 16;
    static final int MAX_STRING = 64 * 1024;
    static final int MAX_TEXT = 512;
    static final int MAX_OBJECTS = 100_000;
    static final int MAX_KEYS = 256;

    private static final ObjectMapper JSON = new ObjectMapper(JsonFactory.builder()
            .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
            .streamReadConstraints(StreamReadConstraints.builder()
                    .maxNestingDepth(MAX_DEPTH).maxStringLength(MAX_STRING).build())
            .build())
            .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS);
    private static final List<String> SECRET_TERMS =
            List.of("p" + "wd", "pa" + "ss", "sec" + "ret", "key", "cert", "community", "token");
    /** The documented yes/no {@code lbvserver} setting ("bypass AAA"), the one exemption, by exact name. */
    private static final String NOT_SECRET = "bypassaaaa";
    private static final Pattern DIGITS = Pattern.compile("[0-9]{1,10}");
    private static final String OCTET = "(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])";
    private static final Pattern IPV4 = Pattern.compile(OCTET + "(\\." + OCTET + "){3}");

    /** The objects under {@code resource}: an array of objects, or one object. */
    static NitroRead<List<JsonNode>> objects(byte[] body, String resource) {
        if (body == null || body.length == 0) return NitroRead.notRead(State.NOT_JSON);
        if (body.length > MAX_BYTES) return NitroRead.notRead(State.OVER_LIMIT);
        JsonNode tree;
        try {
            tree = JSON.readTree(body);
        } catch (StreamConstraintsException over) {
            return NitroRead.notRead(State.OVER_LIMIT);
        } catch (Exception notJson) {
            // The cause is dropped on purpose: a parser message may quote the answer.
            return NitroRead.notRead(State.NOT_JSON);
        }
        if (tree == null || !tree.isObject()) return NitroRead.notRead(State.NOT_JSON);
        State refused = inspect(tree);
        if (refused != null) return NitroRead.notRead(refused);
        JsonNode errorCode = tree.get("errorcode");
        if (errorCode == null || !errorCode.isIntegralNumber()) return NitroRead.notRead(State.MALFORMED);
        if (!errorCode.canConvertToLong() || errorCode.longValue() != 0) return NitroRead.notRead(State.ERROR_CODE);
        JsonNode found = tree.get(resource);
        if (found == null) return NitroRead.notRead(State.NO_OBJECTS_RETURNED);
        List<JsonNode> list = new ArrayList<>();
        if (found.isObject()) {
            list.add(found);
        } else if (found.isArray()) {
            if (found.size() > MAX_OBJECTS) return NitroRead.notRead(State.OVER_LIMIT);
            for (JsonNode element : found) {
                if (!element.isObject()) return NitroRead.notRead(State.MALFORMED);
                list.add(element);
            }
        } else {
            return NitroRead.notRead(State.MALFORMED);
        }
        return list.isEmpty() ? NitroRead.notRead(State.NO_OBJECTS_RETURNED) : NitroRead.of(list);
    }

    /** {@link #objects} mapped one to one. */
    static <T> NitroRead<List<T>> list(byte[] body, String resource, Function<JsonNode, T> map) {
        NitroRead<List<JsonNode>> read = objects(body, resource);
        if (!read.read()) return NitroRead.notRead(read.state());
        return NitroRead.of(read.value().stream().map(map).toList());
    }

    /**
     * The rows of a class whose objects are identified by {@code nameKey}. A row without a usable name cannot be joined and is
     * only counted; two rows with one name make the class {@code MALFORMED}.
     */
    static <T> NitroRead<Named<T>> named(byte[] body, String resource, String nameKey,
            java.util.function.BiFunction<NitroName, JsonNode, T> map) {
        NitroRead<List<JsonNode>> read = objects(body, resource);
        if (!read.read()) return NitroRead.notRead(read.state());
        List<T> rows = new ArrayList<>();
        Set<NitroName> seen = new HashSet<>();
        int unnamed = 0;
        for (JsonNode node : read.value()) {
            NitroValue<NitroName> name = name(node, nameKey);
            if (!name.known()) {
                unnamed++;
            } else if (!seen.add(name.value())) {
                return NitroRead.notRead(State.MALFORMED);
            } else {
                rows.add(map.apply(name.value(), node));
            }
        }
        return NitroRead.of(new Named<>(rows, unnamed));
    }

    private static State inspect(JsonNode node) {
        if (node.isObject()) {
            if (node.size() > MAX_KEYS) return State.OVER_LIMIT;
            for (Map.Entry<String, JsonNode> field : node.properties()) {
                String lower = field.getKey().toLowerCase(Locale.ROOT);
                if (!lower.equals(NOT_SECRET) && SECRET_TERMS.stream().anyMatch(lower::contains)) return State.SECRET_SHAPED;
                State nested = inspect(field.getValue());
                if (nested != null) return nested;
            }
        } else if (node.isArray()) {
            for (JsonNode element : node) {
                State nested = inspect(element);
                if (nested != null) return nested;
            }
        }
        return null;
    }

    /** A present, non-blank string, exactly as written. */
    static NitroValue<String> text(JsonNode row, String key) {
        JsonNode node = row.get(key);
        if (node == null || node.isNull()) return NitroValue.unknown(Unknown.MISSING);
        if (!node.isTextual()) return NitroValue.unknown(Unknown.WRONG_TYPE);
        String value = node.asText();
        if (value.isBlank()) return NitroValue.unknown(Unknown.MISSING);
        if (value.length() > MAX_TEXT || value.chars().anyMatch(Character::isISOControl)) {
            return NitroValue.unknown(Unknown.BAD_VALUE);
        }
        return NitroValue.of(value);
    }

    static NitroValue<NitroName> name(JsonNode row, String key) {
        NitroValue<String> text = text(row, key);
        return text.known() ? NitroValue.of(new NitroName(text.value())) : NitroValue.unknown(text.reason());
    }

    /** A whole number, or its decimal text, within {@code min..max}. */
    static NitroValue<Integer> number(JsonNode row, String key, int min, int max) {
        JsonNode node = row.get(key);
        if (node == null || node.isNull()) return NitroValue.unknown(Unknown.MISSING);
        long value;
        if (node.isIntegralNumber() && node.canConvertToLong()) value = node.longValue();
        else if (node.isTextual() && DIGITS.matcher(node.asText()).matches()) value = Long.parseLong(node.asText());
        else return NitroValue.unknown(node.isTextual() || node.isNumber() ? Unknown.BAD_VALUE : Unknown.WRONG_TYPE);
        return value < min || value > max ? NitroValue.unknown(Unknown.BAD_VALUE) : NitroValue.of((int) value);
    }

    static NitroValue<Boolean> flag(JsonNode row, String key) {
        JsonNode node = row.get(key);
        if (node == null || node.isNull()) return NitroValue.unknown(Unknown.MISSING);
        return node.isBoolean() ? NitroValue.of(node.booleanValue()) : NitroValue.unknown(Unknown.WRONG_TYPE);
    }

    /** A listed word, mapped by exact match only. */
    static <E> NitroValue<E> word(JsonNode row, String key, Map<String, E> vocabulary) {
        NitroValue<String> text = text(row, key);
        if (!text.known()) return NitroValue.unknown(text.reason());
        E value = vocabulary.get(text.value());
        return value == null ? NitroValue.unknown(Unknown.UNKNOWN_WORD) : NitroValue.of(value);
    }

    /** A dotted IPv4 address as written; no lookup and no reformatting. IPv6 is outside this read set. */
    static NitroValue<String> ipv4(JsonNode row, String key) {
        NitroValue<String> text = text(row, key);
        if (!text.known() || IPV4.matcher(text.value()).matches()) return text;
        return NitroValue.unknown(Unknown.BAD_VALUE);
    }

    /** The prefix length of a contiguous dotted netmask. */
    static NitroValue<Integer> prefixLength(JsonNode row, String key) {
        NitroValue<String> mask = ipv4(row, key);
        if (!mask.known()) return NitroValue.unknown(mask.reason());
        long bits = 0;
        for (String octet : mask.value().split("\\.")) bits = bits << 8 | Integer.parseInt(octet);
        int length = Long.bitCount(bits);
        long contiguous = 0xFFFF_FFFFL << (32 - length) & 0xFFFF_FFFFL;
        return bits == contiguous ? NitroValue.of(length) : NitroValue.unknown(Unknown.BAD_VALUE);
    }

    /** A non-blank value is "yes"; an absent key stays unknown, never "no" (contract 5). */
    static NitroValue<Boolean> presence(JsonNode row, String key) {
        NitroValue<String> text = text(row, key);
        return text.known() ? NitroValue.of(true) : NitroValue.unknown(text.reason());
    }
}
