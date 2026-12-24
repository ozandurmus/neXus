package com.securityexpert.nexus.ui2.worker.accesspath;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.accesspath.PathAnswer;

/**
 * Reads one SecureTrack {@code topology/path} JSON answer into a {@link PathAnswer}. Only the fields the evaluation needs are
 * read; the answer itself is never kept. An answer that is cut or not of this shape is refused whole.
 */
final class TufinPathResponseParser {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private TufinPathResponseParser() {
    }

    static PathAnswer parse(byte[] body) throws IOException {
        JsonNode root;
        try (var parser = MAPPER.createParser(body)) {
            root = parser.readValueAsTree();
            if (parser.nextToken() != null) throw new IOException("TUFIN_ANSWER_INVALID");
        }
        JsonNode results = root == null ? null : root.get("path_calc_results");
        if (results == null || !results.isObject()) throw new IOException("TUFIN_ANSWER_INVALID");
        List<PathAnswer.Device> devices = new ArrayList<>();
        for (JsonNode device : list(results, "device_info")) {
            String name = text(device, "name");
            if (name == null || name.isBlank()) throw new IOException("TUFIN_ANSWER_INVALID");
            List<PathAnswer.NextHop> next = new ArrayList<>();
            for (JsonNode hop : list(device, "nextDevices")) {
                String to = text(hop, "name");
                if (to == null || to.isBlank()) continue;
                next.add(new PathAnswer.NextHop(to, texts(list(hop, "routes"), "outgoingInterfaceName")));
            }
            List<PathAnswer.RuleList> ruleLists = new ArrayList<>();
            for (JsonNode binding : list(device, "bindings")) {
                List<PathAnswer.Rule> rules = new ArrayList<>();
                for (JsonNode rule : list(binding, "rules")) {
                    rules.add(new PathAnswer.Rule(text(rule, "ruleIdentifier"), text(rule, "ruleUid"), text(rule, "name"),
                            strings(rule, "sources"), flag(rule, "sourceNegated"), strings(rule, "destinations"),
                            flag(rule, "destNegated"), strings(rule, "services"), flag(rule, "serviceNegated"),
                            strings(rule, "applications"), strings(rule, "users"), strings(rule, "urlCategories"),
                            text(rule, "action")));
                }
                ruleLists.add(new PathAnswer.RuleList(text(binding, "name") == null ? "" : text(binding, "name"), rules));
            }
            devices.add(new PathAnswer.Device(name, orEmpty(text(device, "type")), orEmpty(text(device, "vendor")),
                    texts(list(device, "incomingInterfaces"), "name"), next, ruleLists, text(device, "id")));
        }
        return new PathAnswer(devices);
    }

    /** A list, also when the server writes a single element without brackets. */
    private static List<JsonNode> list(JsonNode parent, String field) {
        JsonNode node = parent.get(field);
        if (node == null || node.isNull()) return List.of();
        if (!node.isArray()) return List.of(node);
        List<JsonNode> out = new ArrayList<>();
        node.forEach(out::add);
        return out;
    }

    private static String text(JsonNode parent, String field) {
        JsonNode node = parent.get(field);
        return node == null || node.isNull() || node.isContainerNode() ? null : node.asText();
    }

    private static String orEmpty(String value) {
        return value == null ? "" : value;
    }

    private static List<String> texts(List<JsonNode> nodes, String field) {
        return nodes.stream().map(n -> text(n, field)).filter(t -> t != null && !t.isBlank()).distinct().toList();
    }

    private static List<String> strings(JsonNode parent, String field) throws IOException {
        List<String> out = new ArrayList<>();
        for (JsonNode node : list(parent, field)) {
            if (node.isContainerNode()) throw new IOException("TUFIN_ANSWER_INVALID");
            if (!node.isNull()) out.add(node.asText());
        }
        return out;
    }

    private static boolean flag(JsonNode parent, String field) {
        return "true".equalsIgnoreCase(text(parent, field));
    }
}
