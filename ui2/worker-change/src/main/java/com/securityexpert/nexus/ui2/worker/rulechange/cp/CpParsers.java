package com.securityexpert.nexus.ui2.worker.rulechange.cp;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;

/** The answers of C1 and C2. Each parser returns empty when the answer is not the documented shape: nothing is guessed. */
final class CpParsers {

    static final ObjectMapper JSON = new ObjectMapper();

    /**
     * Not part of the digest: identity, what the manager counts or shows, and the two fields a disable writes. Every other
     * field, also one not known here, is part of it, so an unexpected change skips the rule. {@code available-actions} says
     * what the asking session may do with the rule: a read-only session gets another answer for the same rule.
     */
    private static final Set<String> NOT_CONTENT = Set.of("uid", "type", "domain", "layer", "meta-info", "rule-number",
            "available-actions", "enabled", "comments");

    /** References whose order says nothing. */
    private static final Set<String> SETS = Set.of("source", "destination", "service", "install-on", "time", "vpn",
            "content");

    private CpParsers() {
    }

    /** The fields of a tcp or udp service that say nothing about which traffic it matches, and the port itself. */
    private static final Set<String> SERVICE_FIELDS = Set.of("uid", "type", "name", "domain", "meta-info", "comments",
            "color", "icon", "tags", "groups", "read-only", "available-actions", "port", "match-for-any",
            "session-timeout", "use-default-session-timeout", "override-default-settings",
            "sync-connections-on-cluster", "aggressive-aging", "keep-connections-open-after-policy-installation",
            "accept-replies", "delayed-sync-value", "use-delayed-sync", "enable-tcp-resource");

    /**
     * The first field, by name, that keeps a service from being a plain port: a protocol, a source port or a protocol
     * signature in any shape but an empty one, or a field this program does not know. Empty: a plain port. Only a field
     * name of the usual form comes out, never a value.
     */
    static Optional<String> notPlain(JsonNode service) {
        return notPlain(service, SERVICE_FIELDS);
    }

    /** As {@link #notPlain}, of a service the plan chose with its protocol handler: the handler itself is no such field. */
    static Optional<String> notPlainBesideHandler(JsonNode service) {
        Set<String> known = new HashSet<>(SERVICE_FIELDS);
        known.add("protocol");
        return notPlain(service, known);
    }

    /** Whether a service holds for some source ports only. */
    static boolean hasSourcePort(JsonNode service) {
        return service.has("source-port") && !unset("source-port", service.get("source-port"));
    }

    private static Optional<String> notPlain(JsonNode service, Set<String> known) {
        List<String> names = new ArrayList<>();
        service.fieldNames().forEachRemaining(names::add);
        return names.stream().sorted().filter(name -> !known.contains(name) && !unset(name, service.get(name)))
                .findFirst().map(name -> name.matches("[a-z][a-z0-9-]{0,49}") ? name : "a field with an unusual name");
    }

    /** A matching field this program knows, holding nothing: no value, an empty word, or a signature that is off. */
    private static boolean unset(String name, JsonNode value) {
        boolean signature = "match-by-protocol-signature".equals(name) || "protocol-signature".equals(name);
        if (!signature && !"protocol".equals(name) && !"source-port".equals(name)) {
            return false;
        }
        return value.isNull() || value.isTextual() && value.asText().isEmpty()
                || signature && value.isBoolean() && !value.asBoolean();
    }

    /** The UID of a reference written as a string or as an object with {@code uid}; {@code null} otherwise. */
    static String reference(JsonNode node) {
        if (node == null) {
            return null;
        }
        if (node.isTextual()) {
            return node.asText();
        }
        return node.path("uid").isTextual() ? node.path("uid").asText() : null;
    }

    private static String text(JsonNode node, String field) {
        JsonNode value = node.path(field);
        return value.isTextual() && !value.asText().isEmpty() ? value.asText() : null;
    }

    private static Integer count(JsonNode node, String field) {
        JsonNode value = node.path(field);
        return value.canConvertToInt() && value.isIntegralNumber() && value.asInt() >= 0 ? value.asInt() : null;
    }

    static Optional<CpRule> rule(JsonNode answer) {
        if (!(answer instanceof ObjectNode rule)) {
            return Optional.empty();
        }
        String uid = text(rule, "uid");
        String layer = reference(rule.get("layer"));
        JsonNode enabled = rule.path("enabled");
        JsonNode comments = rule.path("comments");
        if (uid == null || layer == null || !enabled.isBoolean() || !comments.isTextual()) {
            return Optional.empty();
        }
        String inline = null;
        if (rule.hasNonNull("inline-layer")) {
            inline = reference(rule.get("inline-layer"));
            if (inline == null) {
                return Optional.empty();
            }
        }
        return Optional.of(new CpRule(uid, text(rule, "name"), enabled.asBoolean(), comments.asText(), layer,
                CpLockState.of(text(rule.path("meta-info"), "lock")), inline, contentDigest(rule), CpStoredRule.of(rule)));
    }

    /** The names of the content fields two answers of one rule do not agree on, sorted; never their values. */
    static List<String> differingContent(ObjectNode one, ObjectNode other) {
        Set<String> names = new java.util.TreeSet<>();
        one.fieldNames().forEachRemaining(names::add);
        other.fieldNames().forEachRemaining(names::add);
        return names.stream().filter(name -> !NOT_CONTENT.contains(name))
                .filter(name -> !canonical(one.path(name), SETS.contains(name))
                        .equals(canonical(other.path(name), SETS.contains(name))))
                .toList();
    }

    /** Which of these fields two answers do not agree on, compared as the digest compares them; never their values. */
    static List<String> differing(JsonNode one, JsonNode other, List<String> names) {
        return names.stream().filter(name -> !canonical(one.path(name), SETS.contains(name))
                .equals(canonical(other.path(name), SETS.contains(name)))).toList();
    }

    static String contentDigest(ObjectNode rule) {
        ObjectNode content = JSON.createObjectNode();
        Map<String, JsonNode> sorted = new TreeMap<>();
        rule.properties().forEach(field -> {
            if (!NOT_CONTENT.contains(field.getKey())) {
                sorted.put(field.getKey(), field.getValue());
            }
        });
        sorted.forEach((name, value) -> content.set(name, canonical(value, SETS.contains(name))));
        try {
            return HexFormat.of().formatHex(
                    MessageDigest.getInstance("SHA-256").digest(content.toString().getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    /** Objects with a UID become the UID; other objects get sorted keys; a set of references gets one order. */
    private static JsonNode canonical(JsonNode value, boolean unordered) {
        if (value.isObject()) {
            if (value.path("uid").isTextual()) {
                return value.get("uid");
            }
            Map<String, JsonNode> sorted = new TreeMap<>();
            value.properties().forEach(field -> sorted.put(field.getKey(), canonical(field.getValue(), false)));
            ObjectNode object = JSON.createObjectNode();
            sorted.forEach(object::set);
            return object;
        }
        if (value.isArray()) {
            List<JsonNode> items = new ArrayList<>();
            value.forEach(item -> items.add(canonical(item, false)));
            if (unordered) {
                items.sort(java.util.Comparator.comparing(JsonNode::toString));
            }
            ArrayNode array = JSON.createArrayNode();
            items.forEach(array::add);
            return array;
        }
        return value;
    }

    static Optional<CpRulebasePage> page(JsonNode answer, String layerUid, int offset) {
        Integer total = count(answer, "total");
        if (total == null || !layerUid.equals(text(answer, "uid")) || !answer.path("rulebase").isArray()) {
            return Optional.empty();
        }
        List<CpRulebasePage.Row> rows = new ArrayList<>();
        for (JsonNode entry : answer.path("rulebase")) {
            if ("access-section".equals(text(entry, "type"))) {
                String section = text(entry, "uid");
                if (section == null || !entry.path("rulebase").isArray()) {
                    return Optional.empty();
                }
                for (JsonNode inner : entry.path("rulebase")) {
                    if (!row(inner, section, text(entry, "name"), rows)) {
                        return Optional.empty();
                    }
                }
            } else if (!row(entry, null, null, rows)) {
                return Optional.empty();
            }
        }
        if (rows.isEmpty()) {
            return offset >= total ? Optional.of(new CpRulebasePage(layerUid, offset, total, total, rows))
                    : Optional.empty();
        }
        Integer from = count(answer, "from");
        Integer to = count(answer, "to");
        if (from == null || to == null || from != offset + 1 || to != offset + rows.size() || to > total) {
            return Optional.empty();
        }
        return Optional.of(new CpRulebasePage(layerUid, offset, to, total, rows));
    }

    private static boolean row(JsonNode entry, String sectionUid, String sectionName, List<CpRulebasePage.Row> rows) {
        String uid = text(entry, "uid");
        Integer number = count(entry, "rule-number");
        JsonNode enabled = entry.path("enabled");
        if (!"access-rule".equals(text(entry, "type")) || uid == null || number == null || !enabled.isBoolean()) {
            return false;
        }
        rows.add(new CpRulebasePage.Row(number, uid, enabled.asBoolean(), reference(entry.get("inline-layer")),
                sectionUid, sectionName));
        return true;
    }

    static Optional<CpPackage> policyPackage(JsonNode answer, String name) {
        String uid = text(answer, "uid");
        if (uid == null || !name.equals(text(answer, "name")) || !answer.path("access-layers").isArray()) {
            return Optional.empty();
        }
        List<CpPackage.Layer> layers = new ArrayList<>();
        for (JsonNode layer : answer.path("access-layers")) {
            String layerUid = reference(layer);
            if (layerUid == null) {
                return Optional.empty();
            }
            layers.add(new CpPackage.Layer(layerUid, text(layer, "name")));
        }
        return Optional.of(new CpPackage(uid, name, layers));
    }

    static Optional<CpTask> task(JsonNode answer, String taskId) {
        JsonNode tasks = answer.path("tasks");
        if (!tasks.isArray() || tasks.size() != 1 || !taskId.equals(text(tasks.get(0), "task-id"))) {
            return Optional.empty();
        }
        String status = text(tasks.get(0), "status");
        return status == null ? Optional.empty() : Optional.of(new CpTask(taskId, CpTask.State.of(status)));
    }
}
