package com.securityexpert.nexus.ui2.persistence.policy;

import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.core.JsonToken;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.io.IOException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.stream.StreamSupport;

/**
 * One SHA-256 over the content of a stored Check Point policy snapshot, so that "did this policy change" can be answered later
 * without keeping a second copy of it (publish trial, PO 2026-12-28).
 *
 * <p>Only the sections' rules and the objects count. Left out, because an unchanged policy must not look changed: the metadata
 * (collection time, targets, inventory provenance), the collection failures, every hit count, the {@code last-modified} and
 * {@code last-modifier} extras, section ids and how a section was split over read pages, and the order in which the read
 * interleaved rulebases. Rule order inside one layer counts; the order of the members of a cell or group does not.</p>
 *
 * <p>The document is walked token by token, one rule or object at a time.</p>
 */
public final class CpPolicyContentDigest {
    /** {@code foundRuleUids}: which of the asked rule uids are the uid of a stored rule of this policy. */
    public record Result(String sha256, Set<String> foundRuleUids) {}

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final List<String> CELLS = List.of("source", "destination", "service", "application");
    private static final List<String> VOLATILE_EXTRAS = List.of("last-modified", "last-modifier");

    private CpPolicyContentDigest() {}

    /** Empty when the document is not a readable snapshot. */
    public static Optional<Result> of(String document, Set<String> askedRuleUids) {
        // Layer (rulebase source and parent rule) -> its section names and rule digests in document order.
        Map<String, List<String>> layers = new TreeMap<>();
        Map<String, String> objects = new TreeMap<>();
        Set<String> found = new HashSet<>();
        boolean sections = false, objectMap = false;
        try (JsonParser parser = JSON.getFactory().createParser(document)) {
            expect(parser.nextToken(), JsonToken.START_OBJECT);
            while (parser.nextToken() == JsonToken.FIELD_NAME) {
                String field = parser.currentName();
                JsonToken value = parser.nextToken();
                if (field.equals("sections")) {
                    expect(value, JsonToken.START_ARRAY);
                    while (parser.nextToken() == JsonToken.START_OBJECT) section(parser, layers, askedRuleUids, found);
                    expect(parser.currentToken(), JsonToken.END_ARRAY);
                    sections = true;
                } else if (field.equals("objects")) {
                    expect(value, JsonToken.START_OBJECT);
                    while (parser.nextToken() == JsonToken.FIELD_NAME) {
                        String id = parser.currentName();
                        expect(parser.nextToken(), JsonToken.START_OBJECT);
                        ObjectNode object = parser.readValueAsTree();
                        sortTexts(object, "members");
                        sortTexts(object, "values");
                        objects.put(id, hash(JSON.writeValueAsString(object)));
                    }
                    expect(parser.currentToken(), JsonToken.END_OBJECT);
                    objectMap = true;
                } else {
                    parser.skipChildren();
                }
            }
            expect(parser.currentToken(), JsonToken.END_OBJECT);
        } catch (IOException | RuntimeException unreadable) {
            return Optional.empty();
        }
        if (!sections || !objectMap) return Optional.empty();
        MessageDigest digest = sha256();
        layers.forEach((layer, entries) -> {
            put(digest, layer);
            entries.forEach(entry -> put(digest, entry));
        });
        put(digest, "objects");
        objects.forEach((id, value) -> {
            put(digest, id);
            put(digest, value);
        });
        return Optional.of(new Result(HexFormat.of().formatHex(digest.digest()), Set.copyOf(found)));
    }

    private static void section(JsonParser parser, Map<String, List<String>> layers, Set<String> asked, Set<String> found)
            throws IOException {
        String name = "", source = "", parent = "";
        List<String> rules = new ArrayList<>();
        while (parser.nextToken() == JsonToken.FIELD_NAME) {
            String field = parser.currentName();
            JsonToken value = parser.nextToken();
            switch (field) {
                case "name" -> name = parser.getValueAsString("");
                case "source" -> source = parser.getValueAsString("");
                case "parentRuleId" -> parent = parser.getValueAsString("");
                case "rules" -> {
                    expect(value, JsonToken.START_ARRAY);
                    while (parser.nextToken() == JsonToken.START_OBJECT) {
                        ObjectNode rule = parser.readValueAsTree();
                        String uid = rule.path("uuid").asText();
                        if (asked.contains(uid)) found.add(uid);
                        rules.add(hash(JSON.writeValueAsString(content(rule))));
                    }
                    expect(parser.currentToken(), JsonToken.END_ARRAY);
                }
                default -> parser.skipChildren();
            }
        }
        expect(parser.currentToken(), JsonToken.END_OBJECT);
        List<String> layer = layers.computeIfAbsent(source + '\u0000' + parent, key -> new ArrayList<>());
        // A section without rules still counts; each rule carries its section name, so a page split changes nothing.
        if (rules.isEmpty()) layer.add(hash(name));
        String section = name;
        rules.forEach(rule -> layer.add(hash(section) + rule));
    }

    private static ObjectNode content(ObjectNode rule) {
        rule.remove("hitCounts");
        if (rule.get("extras") instanceof ObjectNode extras) extras.remove(VOLATILE_EXTRAS);
        for (String cell : CELLS) if (rule.get(cell) instanceof ObjectNode node) sortTexts(node, "refs");
        return rule;
    }

    private static void sortTexts(ObjectNode node, String field) {
        if (!(node.get(field) instanceof ArrayNode array)) return;
        List<JsonNode> sorted = StreamSupport.stream(array.spliterator(), false)
                .sorted(Comparator.comparing(JsonNode::asText)).toList();
        array.removeAll();
        array.addAll(sorted);
    }

    private static String hash(String text) {
        return HexFormat.of().formatHex(sha256().digest(text.getBytes(java.nio.charset.StandardCharsets.UTF_8)));
    }

    private static void put(MessageDigest digest, String text) {
        digest.update(text.getBytes(java.nio.charset.StandardCharsets.UTF_8));
        digest.update((byte) 0);
    }

    private static MessageDigest sha256() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException missing) {
            throw new IllegalStateException(missing);
        }
    }

    private static void expect(JsonToken actual, JsonToken wanted) {
        if (actual != wanted) throw new IllegalArgumentException("CP_POLICY_DIGEST_DOCUMENT");
    }
}
