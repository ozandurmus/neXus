package com.securityexpert.nexus.ui2.worker.rulechange.cp;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;

/**
 * The full copy of one rule, as the manager returned it, and the only source of {@code add-access-rule}. The request is built
 * field by field from a closed list. A field of the copy that is neither in the list nor one the manager makes itself is
 * named in {@link #unknownFields()} and the rule is not created: a dropped field could make the new rule wider.
 *
 * <p>{@code inline-layer} is not in the list: a rule that opens an inline layer is never deleted, so never created again.</p>
 */
public final class CpStoredRule {

    /** Set by the manager itself: not sent, and not a loss. {@code available-actions} is about the asking session. */
    private static final Set<String> MANAGER_MADE = Set.of("uid", "type", "domain", "layer", "meta-info", "rule-number",
            "available-actions");

    /** Shown on every rule of the real manager; not sent. Only a filled one is something this program cannot create again. */
    private static final Set<String> NOTHING_WHEN_EMPTY = Set.of("tags", "service-resource");

    /** Lists of object references: each object is sent as its UID. */
    private static final Set<String> REFERENCE_LISTS = Set.of("source", "destination", "service", "install-on", "time",
            "vpn", "content");

    private static final Set<String> PLAIN = Set.of("name", "enabled", "comments", "source-negate", "destination-negate",
            "service-negate", "content-negate", "content-direction");

    /** Nested objects with their own closed lists; a nested object in them has its list under {@code parent.child}. */
    private static final Map<String, Set<String>> NESTED = Map.of(
            "track", Set.of("type", "per-session", "per-connection", "accounting", "enable-firewall-session", "alert"),
            "custom-fields", Set.of("field-1", "field-2", "field-3"),
            "action-settings", Set.of("enable-identity-captive-portal", "limit"),
            "user-check", Set.of("interaction", "confirm", "frequency", "custom-frequency"),
            "user-check.custom-frequency", Set.of("every", "unit"));

    /** Without these the manager's defaults (Any, Drop) would make another rule. */
    private static final Set<String> REQUIRED = Set.of("source", "destination", "service", "action", "enabled");

    private final String json;
    private final ObjectNode rule;

    private CpStoredRule(String json, ObjectNode rule) {
        this.json = json;
        this.rule = rule;
    }

    /** A copy read back from the encrypted store; empty when it is not a rule. */
    public static Optional<CpStoredRule> parse(String json) {
        Objects.requireNonNull(json, "json");
        try {
            return CpParsers.JSON.readTree(json) instanceof ObjectNode rule && rule.path("uid").isTextual()
                    ? Optional.of(new CpStoredRule(json, rule)) : Optional.empty();
        } catch (JsonProcessingException notJson) {
            return Optional.empty();
        }
    }

    static CpStoredRule of(ObjectNode rule) {
        return new CpStoredRule(rule.toString(), rule);
    }

    /** What is encrypted and kept. */
    public String json() {
        return json;
    }

    public String uid() {
        return rule.path("uid").asText();
    }

    /** The layer the copy was taken from, or {@code null} when the copy does not say. */
    public String layerUid() {
        return CpParsers.reference(rule.get("layer"));
    }

    /** Fields this program cannot create again, {@code parent.child} for a nested one; sorted. */
    public List<String> unknownFields() {
        List<String> unknown = new ArrayList<>();
        rule.fieldNames().forEachRemaining(name -> {
            if (MANAGER_MADE.contains(name) || PLAIN.contains(name) || REFERENCE_LISTS.contains(name)
                    || "action".equals(name) || saysNothing(name, rule.get(name))) {
                return;
            }
            if (NESTED.containsKey(name) && rule.get(name).isObject()) {
                unknownNested(name, rule.get(name), unknown);
                return;
            }
            unknown.add(name);
        });
        unknown.sort(null);
        return List.copyOf(unknown);
    }

    private static boolean saysNothing(String name, JsonNode value) {
        return NOTHING_WHEN_EMPTY.contains(name)
                && (value.isArray() && value.isEmpty() || value.isTextual() && value.asText().isEmpty());
    }

    /** The names of the content fields this copy and another do not agree on; never their values. */
    List<String> differingContent(CpStoredRule other) {
        return CpParsers.differingContent(rule, other.rule);
    }

    private static void unknownNested(String path, JsonNode node, List<String> unknown) {
        node.fieldNames().forEachRemaining(name -> {
            String child = path + "." + name;
            if (!NESTED.get(path).contains(name)) {
                unknown.add(child);
            } else if (NESTED.containsKey(child) && node.get(name).isObject()) {
                unknownNested(child, node.get(name), unknown);
            }
        });
    }

    /** Fields the copy lacks and without which no rule is created; sorted. */
    public List<String> missingFields() {
        return REQUIRED.stream().filter(name -> !rule.hasNonNull(name)).sorted().toList();
    }

    /**
     * The stored fields of the request, references written as UIDs; empty when a reference has no UID. Call only when
     * {@link #unknownFields()} and {@link #missingFields()} are empty.
     */
    Optional<ObjectNode> addFields() {
        ObjectNode fields = CpParsers.JSON.createObjectNode();
        for (Map.Entry<String, JsonNode> field : rule.properties()) {
            String name = field.getKey();
            JsonNode value = field.getValue();
            if (MANAGER_MADE.contains(name) || value.isNull() || saysNothing(name, value)) {
                continue;
            }
            if (REFERENCE_LISTS.contains(name) && value.isArray()) {
                ArrayNode uids = fields.putArray(name);
                for (JsonNode one : value) {
                    String uid = CpParsers.reference(one);
                    if (uid == null) {
                        return Optional.empty();
                    }
                    uids.add(uid);
                }
            } else if (REFERENCE_LISTS.contains(name) || "action".equals(name)) {
                String uid = CpParsers.reference(value);
                if (uid == null) {
                    return Optional.empty();
                }
                fields.put(name, uid);
            } else if ("track".equals(name)) {
                ObjectNode track = value.deepCopy();
                if (track.has("type")) {
                    String uid = CpParsers.reference(track.get("type"));
                    if (uid == null) {
                        return Optional.empty();
                    }
                    track.put("type", uid);
                }
                fields.set(name, track);
            } else if ("user-check".equals(name) && value.has("interaction")) {
                ObjectNode userCheck = value.deepCopy();
                String uid = CpParsers.reference(userCheck.get("interaction"));
                if (uid == null) {
                    return Optional.empty();
                }
                userCheck.put("interaction", uid);
                fields.set(name, userCheck);
            } else if ("action-settings".equals(name) && value.has("limit")) {
                ObjectNode settings = value.deepCopy();
                String uid = CpParsers.reference(settings.get("limit"));
                if (uid == null) {
                    return Optional.empty();
                }
                settings.put("limit", uid);
                fields.set(name, settings);
            } else {
                fields.set(name, value.deepCopy());
            }
        }
        return Optional.of(fields);
    }

    @Override
    public String toString() {
        return "CpStoredRule";
    }
}
