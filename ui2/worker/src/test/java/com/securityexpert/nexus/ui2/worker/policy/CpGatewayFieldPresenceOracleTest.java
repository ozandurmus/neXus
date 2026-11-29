package com.securityexpert.nexus.ui2.worker.policy;

import static org.junit.jupiter.api.Assertions.*;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.util.*;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;

/**
 * Seeded oracle for {@link CpGatewayFieldPresence}, written from PO decision 2026-11-06 stage 1 (field-presence counters:
 * key NAMES and counts only), the class javadoc and the AGENTS.md "Raw-evidence" and "UNKNOWN / fail-closed" laws, not
 * from the code. The model: one line per object type, sorted, {@code type=<T> objects=<n> keys=<path>:<count>,...} with
 * the paths sorted; the type is the object's {@code type} text when it is a closed token ({@code [A-Za-z][A-Za-z0-9_-]{0,39}}),
 * otherwise {@code OTHER}; a key outside {@code [a-z0-9][a-z0-9-]{0,39}} reads {@code ?} and is counted but never
 * descended; the walk goes at most {@code MAX_DEPTH} (3) key levels, nested objects join with {@code .} and the object
 * elements of an array with {@code []}.; null, scalar and array nodes in the list are ignored, an array nested in an array
 * is not walked, a key counts once per occurrence however many hostile spellings read {@code ?}. No value, hostile key or
 * hostile type spelling may reach a line, and the order of the node list does not matter. Seeds are fixed, data synthetic;
 * automated validation only, no gateway listing was read.
 * <p>No gap found. Behaviour the texts are silent on is pinned by the {@code OBSERVED_} tests, which are questions for the PO.
 */
class CpGatewayFieldPresenceOracleTest {
    static final ObjectMapper JSON = new ObjectMapper();
    static final JsonNodeFactory F = JsonNodeFactory.instance;
    static final long[] SEEDS = {20261129L, 7L};
    static final int LISTS_PER_SEED = 1500;
    static final int MAX_DEPTH = 3;

    static final String LONG_KEY = "k" + "x".repeat(39);
    static final List<String> CLOSED_KEYS = List.of("uid", "name", "vsid", "interfaces", "ipv4-address", "ipv4-mask-length",
        "cluster-members", "type", "a", "a1", "0x", "9-lives", "version", LONG_KEY);
    static final List<String> HOSTILE_KEYS = List.of("Upper-HK1", "has space HK2", "HK3-ünï", "-lead-hk4", "hk5_under", "hk6.dot",
        "hk7[]", "HK8\n", "hk9" + "x".repeat(38), "", "PLANTED-KEY hostile", "١hk10", "hk11:colon", "hk12,comma", "hk13=eq");
    static final List<String> CLOSED_TYPES = List.of("simple-gateway", "CpmiVsClusterNetobj", "simple-cluster", "CpmiGatewayCluster",
        "vsx-cluster-member", "A", "a-b_c", "T" + "x".repeat(39), "OTHER", "Zz9");
    static final List<String> HOSTILE_TYPES = List.of("TYPE HK1 space", "1type-hk2", "-type-hk3", "_type-hk4", "tyé-hk5", " lead hk6",
        "trail hk7 ", "a.b-hk8", "a/b-hk9", "hk10\n", "T" + "x".repeat(40), "", "PLANTED-TYPE with space", "١٢", "a b");

    // ------------------------------------------------------------------ the model

    static boolean closedKey(String s) {
        if (s.isEmpty() || s.length() > 40) return false;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            boolean ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || (i > 0 && c == '-');
            if (!ok) return false;
        }
        return true;
    }
    static boolean closedType(String s) {
        if (s.isEmpty() || s.length() > 40) return false;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            boolean letter = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
            boolean ok = i == 0 ? letter : letter || (c >= '0' && c <= '9') || c == '_' || c == '-';
            if (!ok) return false;
        }
        return true;
    }
    static String typeOf(JsonNode object) {
        JsonNode t = object.get("type");
        return t != null && t.isTextual() && closedType(t.textValue()) ? t.textValue() : "OTHER";
    }
    record Frame(JsonNode object, String prefix, int level) {}
    static List<String> model(List<JsonNode> nodes) {
        TreeMap<String, Integer> objects = new TreeMap<>();
        TreeMap<String, TreeMap<String, Integer>> keys = new TreeMap<>();
        for (JsonNode node : nodes) {
            if (node == null || !node.isObject()) continue;
            String type = typeOf(node);
            objects.merge(type, 1, Integer::sum);
            TreeMap<String, Integer> counts = keys.computeIfAbsent(type, t -> new TreeMap<>());
            Deque<Frame> todo = new ArrayDeque<>();
            todo.push(new Frame(node, "", 1));
            while (!todo.isEmpty()) {
                Frame f = todo.pop();
                for (Map.Entry<String, JsonNode> field : (Iterable<Map.Entry<String, JsonNode>>) f.object()::fields) {
                    boolean closed = closedKey(field.getKey());
                    String path = f.prefix() + (closed ? field.getKey() : "?");
                    counts.merge(path, 1, Integer::sum);
                    if (!closed || f.level() >= MAX_DEPTH) continue;
                    JsonNode value = field.getValue();
                    if (value.isObject()) todo.push(new Frame(value, path + ".", f.level() + 1));
                    else if (value.isArray()) for (JsonNode element : value) if (element.isObject()) todo.push(new Frame(element, path + "[].", f.level() + 1));
                }
            }
        }
        List<String> lines = new ArrayList<>();
        for (var e : objects.entrySet()) {
            StringBuilder b = new StringBuilder("type=").append(e.getKey()).append(" objects=").append(e.getValue()).append(" keys=");
            boolean first = true;
            for (var k : keys.get(e.getKey()).entrySet()) { if (!first) b.append(','); first = false; b.append(k.getKey()).append(':').append(k.getValue()); }
            lines.add(b.toString());
        }
        return lines;
    }

    // ------------------------------------------------------------------ generators

    static int planted;
    static final Set<String> SPELLINGS = new HashSet<>();   // hostile or planted texts that must never be seen in an output line
    static String pick(Random r, List<String> pool) { return pool.get(r.nextInt(pool.size())); }
    static JsonNode scalar(Random r) {
        return switch (r.nextInt(6)) {
            case 0, 1 -> { String v = "PLANTED-VALUE-" + (planted++) + " 192.0.2." + r.nextInt(255); SPELLINGS.add(v); yield F.textNode(v); }
            case 2 -> F.numberNode(r.nextInt(1000));
            case 3 -> F.booleanNode(r.nextBoolean());
            case 4 -> F.nullNode();
            default -> F.textNode(pick(r, CLOSED_KEYS));   // a value that spells a closed key is still only a value
        };
    }
    /** An object whose keys are at key level {@code level}; levels of 4 and more are never counted, their keys are planted tokens. */
    static ObjectNode object(Random r, int level, boolean top) {
        ObjectNode o = F.objectNode();
        int fields = r.nextInt(level >= 4 ? 4 : 6);
        for (int i = 0; i < fields; i++) {
            String key;
            if (level >= 4) key = "deepkey-" + (planted++);
            else if (r.nextInt(100) < 25) { key = pick(r, HOSTILE_KEYS); if (!key.isEmpty()) SPELLINGS.add(key); }
            else key = pick(r, CLOSED_KEYS);
            if (top && key.equals("type")) continue;
            o.set(key, value(r, level));
        }
        if (level >= 4 && r.nextBoolean()) { String hostile = pick(r, HOSTILE_KEYS); if (!hostile.isEmpty()) SPELLINGS.add(hostile); o.set(hostile, scalar(r)); }
        return o;
    }
    static JsonNode value(Random r, int level) {
        int kind = r.nextInt(10);
        if (level >= 6 || kind < 4) return scalar(r);
        if (kind < 7) return object(r, level + 1, false);
        ArrayNode a = F.arrayNode();
        for (int n = r.nextInt(4); n > 0; n--) {
            int e = r.nextInt(10);
            if (e < 6 && level < 6) a.add(object(r, level + 1, false));
            else if (e < 7) a.add(F.arrayNode().add(object(r, level + 2, false)));   // an array in an array is not walked
            else a.add(scalar(r));
        }
        return a;
    }
    static JsonNode typeValue(Random r) {
        int k = r.nextInt(10);
        if (k < 6) return F.textNode(pick(r, CLOSED_TYPES));
        if (k < 9) { String t = pick(r, HOSTILE_TYPES); if (!t.isEmpty() && !t.equals("١٢") && !t.equals("a b")) SPELLINGS.add(t); return F.textNode(t); }
        return switch (r.nextInt(4)) { case 0 -> F.numberNode(5); case 1 -> F.nullNode(); case 2 -> F.objectNode().put("x", 1); default -> F.arrayNode().add("simple-gateway"); };
    }
    static JsonNode topObject(Random r) {
        ObjectNode o = object(r, 1, true);
        if (r.nextInt(10) < 9) o.set("type", typeValue(r));
        return o;
    }
    static List<JsonNode> nodeList(Random r) {
        List<JsonNode> nodes = new ArrayList<>();
        int n = r.nextInt(14);
        for (int i = 0; i < n; i++) {
            int k = r.nextInt(20);
            if (k == 0) nodes.add(null);
            else if (k == 1) nodes.add(F.nullNode());
            else if (k == 2) nodes.add(scalar(r));
            else if (k == 3) nodes.add(F.arrayNode().add(topObject(r)));
            else nodes.add(topObject(r));
        }
        return nodes;
    }

    // ------------------------------------------------------------------ the generated oracle

    static final Pattern LINE = Pattern.compile("type=[A-Za-z][A-Za-z0-9_-]{0,39} objects=[1-9][0-9]* keys=(?:[a-z0-9?\\[\\].:,-]*)");

    @Test void everyGeneratedListEqualsTheModelAndLeaksNothing() {
        for (long seed : SEEDS) {
            Random r = new Random(seed);
            int otherLines = 0, questionKeys = 0, depthThree = 0, nonEmpty = 0, arrayPaths = 0, longKeys = 0, closedTypeLines = 0, objectsTotal = 0;
            Set<String> typesSeen = new TreeSet<>();
            for (int n = 0; n < LISTS_PER_SEED; n++) {
                SPELLINGS.clear();
                List<JsonNode> nodes = nodeList(r);
                List<String> before = nodes.stream().map(x -> x == null ? "JAVA-NULL" : x.toString()).toList();
                String context = "seed " + seed + " list " + n;
                List<String> got = CpGatewayFieldPresence.summarize(nodes);
                assertEquals(model(nodes), got, context + " " + nodes);
                assertEquals(before, nodes.stream().map(x -> x == null ? "JAVA-NULL" : x.toString()).toList(), context + " input mutated");
                assertEquals(got, CpGatewayFieldPresence.summarize(nodes), context);
                // Shape of every line, sorted types, the object counts add up.
                int objects = 0;
                String previous = null;
                for (String line : got) {
                    assertTrue(LINE.matcher(line).matches(), context + " " + line);
                    String type = line.substring(5, line.indexOf(' '));
                    assertTrue(previous == null || previous.compareTo(type) < 0, context + " order " + got);
                    previous = type;
                    objects += Integer.parseInt(line.substring(line.indexOf("objects=") + 8, line.indexOf(" keys=")));
                    String keyPart = line.substring(line.indexOf(" keys=") + 6);
                    List<String> paths = keyPart.isEmpty() ? List.of() : Arrays.stream(keyPart.split(",")).map(p -> p.substring(0, p.lastIndexOf(':'))).toList();
                    assertEquals(paths.stream().sorted().toList(), paths, context + " key order " + line);
                    assertEquals(paths.size(), new HashSet<>(paths).size(), context + " " + line);
                    for (String path : paths) {
                        assertTrue(path.split("\\.").length <= MAX_DEPTH, context + " too deep " + path);
                        assertFalse(path.contains("deepkey"), context + " " + path);
                        if (path.split("\\.").length == MAX_DEPTH) depthThree++;
                        if (path.contains("[]")) arrayPaths++;
                        if (path.equals("?") || path.endsWith(".?")) questionKeys++;
                        if (path.endsWith(LONG_KEY)) longKeys++;
                    }
                    typesSeen.add(type);
                    if (type.equals("OTHER")) otherLines++; else closedTypeLines++;
                }
                assertEquals(nodes.stream().filter(x -> x != null && x.isObject()).count(), objects, context);
                if (!got.isEmpty()) nonEmpty++;
                objectsTotal += objects;
                // Nothing hostile or planted reaches a line.
                String all = String.join("\n", got);
                for (String spelling : SPELLINGS) if (!spelling.isEmpty()) assertFalse(all.contains(spelling), context + " leaked " + spelling);
                assertFalse(all.contains("PLANTED") || all.contains("192.0.2") || all.contains("deepkey"), context + " " + all);
                // The order of the node list does not matter.
                for (int s = 0; s < 3; s++) {
                    List<JsonNode> shuffled = new ArrayList<>(nodes);
                    Collections.shuffle(shuffled, r);
                    assertEquals(got, CpGatewayFieldPresence.summarize(shuffled), context + " shuffle");
                }
            }
            // The generator is not vacuous.
            assertTrue(otherLines >= 300 && closedTypeLines >= 1500 && typesSeen.size() >= 10, seed + " lines " + otherLines + "/" + closedTypeLines + " " + typesSeen);
            assertTrue(questionKeys >= 300 && depthThree >= 300 && arrayPaths >= 300 && longKeys >= 20 && nonEmpty >= 1200 && objectsTotal >= 5000,
                seed + " ? " + questionKeys + " depth3 " + depthThree + " arrays " + arrayPaths + " long " + longKeys + " nonEmpty " + nonEmpty + " objects " + objectsTotal);
        }
    }

    // ------------------------------------------------------------------ the rules one by one

    static List<String> summarize(String... jsons) throws Exception {
        List<JsonNode> nodes = new ArrayList<>();
        for (String j : jsons) nodes.add(JSON.readTree(j));
        List<String> got = CpGatewayFieldPresence.summarize(nodes);
        assertEquals(model(nodes), got);
        return got;
    }

    @Test void theBoundariesOfTheClosedTokens() throws Exception {
        String key40 = "a".repeat(40), key41 = "a".repeat(41), type40 = "T".repeat(40), type41 = "T".repeat(41);
        var got = summarize("{\"type\":\"" + type40 + "\",\"" + key40 + "\":1,\"" + key41 + "\":2}", "{\"type\":\"" + type41 + "\"}");
        assertEquals(List.of("type=OTHER objects=1 keys=type:1", "type=" + type40 + " objects=1 keys=?:1," + key40 + ":1,type:1"), got);
    }

    @Test void depthStopsAtMaxDepthAndArraysCountPerObjectElement() throws Exception {
        var got = summarize("{\"type\":\"simple-gateway\",\"a\":{\"b\":{\"c\":{\"d\":1}}},\"l\":[{\"m\":[{\"n\":[{\"o\":1}]}]},{\"m\":2},3,null,[{\"hidden\":1}]]}");
        assertEquals(List.of("type=simple-gateway objects=1 keys=a:1,a.b:1,a.b.c:1,l:1,l[].m:2,l[].m[].n:1,type:1"), got);
    }

    @Test void aHostileKeyIsCountedAsQuestionMarkAndNeverDescended() throws Exception {
        var got = summarize("{\"type\":\"simple-gateway\",\"Bad Key\":{\"uid\":1},\"Other\":[{\"uid\":2}],\"ok\":{\"Bad\":{\"uid\":3},\"fine\":1}}");
        assertEquals(List.of("type=simple-gateway objects=1 keys=?:2,ok:1,ok.?:1,ok.fine:1,type:1"), got);
    }

    @Test void nonObjectNodesAreIgnored() throws Exception {
        assertEquals(List.of(), CpGatewayFieldPresence.summarize(List.of()));
        var nodes = new ArrayList<JsonNode>();
        nodes.add(null);
        nodes.add(F.nullNode());
        nodes.add(F.textNode("simple-gateway"));
        nodes.add(F.arrayNode().add(JSON.readTree("{\"type\":\"simple-gateway\"}")));
        nodes.add(F.numberNode(1));
        assertEquals(List.of(), CpGatewayFieldPresence.summarize(nodes));
        assertEquals(List.of("type=OTHER objects=1 keys="), summarize("{}"));
    }

    // ------------------------------------------------------------------ OBSERVED_: the texts are silent, today's behaviour is pinned

    /** Question for the PO: a boolean type value is echoed as the closed token true / false (a JSON string "true" would read the same); only text, number, null, object and array types are checked by the model above. */
    @Test void OBSERVED_aBooleanTypeValueReadsAsItsTokenNotOther() throws Exception {
        assertEquals(List.of("type=false objects=1 keys=type:1", "type=true objects=1 keys=type:1"),
            CpGatewayFieldPresence.summarize(List.of(JSON.readTree("{\"type\":true}"), JSON.readTree("{\"type\":false}"))));
    }
    /** Question for the PO: a number, null, object or array as type reads OTHER, and so does a missing type. */
    @Test void OBSERVED_aNonTextTypeReadsOther() throws Exception {
        assertEquals(List.of("type=OTHER objects=5 keys=type:4,type.a:1"), summarize("{\"type\":5}", "{\"type\":null}", "{\"type\":{\"a\":1}}", "{\"type\":[1]}", "{}"));
    }
    /** Question for the PO: a key repeated in the source text counts once, because the reader keeps the last value before the counters see it. */
    @Test void OBSERVED_aRepeatedKeyInTheSourceCountsOnce() throws Exception {
        assertEquals(List.of("type=simple-gateway objects=1 keys=a:1,type:1"), summarize("{\"type\":\"simple-gateway\",\"a\":1,\"a\":2}"));
    }
    /** Question for the PO: the limit is on key levels counted from the object, so a path of three keys is the deepest line. */
    @Test void OBSERVED_theDeepestLineHasThreeKeys() throws Exception {
        var got = summarize("{\"type\":\"simple-gateway\",\"a\":{\"b\":{\"c\":1}}}");
        assertEquals(List.of("type=simple-gateway objects=1 keys=a:1,a.b:1,a.b.c:1,type:1"), got);
    }
}
