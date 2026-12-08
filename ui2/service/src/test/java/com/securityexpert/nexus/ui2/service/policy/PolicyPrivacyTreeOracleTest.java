package com.securityexpert.nexus.ui2.service.policy;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collection;
import java.util.EnumMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.TreeMap;
import java.util.function.Predicate;
import java.util.regex.Pattern;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.sanitizer.core.EstateIdentity;
import com.securityexpert.nexus.ui2.service.privacy.EstateDictionarySource;
import com.securityexpert.nexus.ui2.service.privacy.FreeTextEstate;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;

/**
 * Seeded planted-value tree oracle for {@link PolicyPrivacy#mask} (backlog {@code aiview_masking_leak_audit}; AGENTS.md
 * "Mandatory AIView inspection and post-parsing masking law"). {@code PolicyPrivacy.mask(value, key, names, ips)} is the
 * per-key, per-value-shape projection every aiview policy payload goes through (the response advice, the lookup
 * controller, the zone matrix rule names). {@code PolicyPrivacyTest} holds eight examples; this class attacks the soft
 * spots systematically, the way {@code PrivacyMaskingResponseBodyAdviceTreeOracleTest} does for the layer above.
 *
 * <p>Method: three fixed seeds each generate {@value #TREES_PER_SEED} JSON-like trees (depth up to 5; maps, lists,
 * strings, numbers, booleans, nulls) and plant synthetic raw values: registered device names (registered the way a
 * response registers them), registered policy / rule / object names, IPv4 192.0.2.x / 198.51.100.x, IPv6 2001:db8::,
 * serial-like tokens (built at run time, never literals) and free text that contains a registered name. Keys come from
 * three pools: every key spelled in {@code PolicyPrivacy} (copied by hand, the source is never read at test time),
 * unknown keys, and near-miss spellings (case variants, trailing space, snake case) of the first pool; the tree also
 * carries the shaped nodes the map branch recognises ({@code name} beside {@code deviceId} / {@code sourceId} /
 * {@code number} / {@code type}, object-usage rows, blocker-split rows, {@code changes}, {@code extras},
 * {@code merges}, {@code order}). Each tree is masked, serialised with Jackson, and the whole text is searched for every
 * planted value; a failure names seed, tree number, planted kind, shape and key path, never the value.</p>
 *
 * <p>Properties: (a) the same input and keys give the same output twice and the input is never mutated; (b) every output
 * string under a closed-vocabulary key is a member of the vocabulary or its documented fallback word (see
 * {@link #closedVocabularyKeysAnswerOnlyTheirVocabularyOrTheFallback}); (c) a planted value under an unknown key, at any
 * depth, never survives (fail closed; see {@link #aPlantedValueUnderAnUnknownKeyNeverSurvives}).</p>
 *
 * <p>Documented pass-through (by design, not a leak; the oracle does not count a plant that sits there): a string under
 * an opaque-id key ({@code id}, {@code deviceId}, {@code ruleIds}, ...), under {@code refs}, {@code members} or
 * {@code collectedAt} keeps its value (these carry the vendor's own opaque references, never a name); text that passes a
 * regex gate is returned unchanged ({@code nextCursor} {@code [A-Za-z0-9_-]{1,1024}}, {@code querySource} /
 * {@code queryDestination} {@code [0-9./-]{7,35}}, {@code revision} digits, the {@code native-type: token} form of
 * {@code values}); the {@code extras} fields that carry references ({@code time}, {@code install-on}, ...) are masked like
 * {@code refs}. A list of bare strings under such a key, and the other places where the gate cannot tell a name from a
 * token, are pinned by the {@code OBSERVED_} tests: they are open questions for the Product Owner, not decisions.</p>
 */
class PolicyPrivacyTreeOracleTest {

    private static final byte[] KEY = "policy-oracle-key-0123456789abcd".getBytes(StandardCharsets.UTF_8);
    private static final long POOL_SEED = 1107L;
    private static final long[] SEEDS = {20261129L, 20261130L, 20261201L};
    private static final int TREES_PER_SEED = 400;
    private static final int MAX_DEPTH = 5;
    private static final int FLOOR_TREES = 300;
    private static final int FLOOR_SHAPE = 10;
    private static final int FLOOR_KIND = 30;
    private static final ObjectMapper JSON = new ObjectMapper();

    // ---------------------------------------------------------------------------------------------------------------
    // Pool 1: every key spelled in PolicyPrivacy, grouped by what the branch does with a string.
    // ---------------------------------------------------------------------------------------------------------------

    /** The OPAQUE set of PolicyPrivacy plus the three other verbatim keys: a string keeps its value (documented). */
    private static final List<String> OPAQUE_KEYS = List.of("id", "sourceId", "containerId", "deviceId", "artefactRef",
            "parentRuleId", "layerRef", "jobId", "ruleId", "policyId", "uid", "duplicateId", "sectionId", "coveringRuleId",
            "blockingRuleId", "pairRef", "insightId", "ruleIds", "objectIds", "refs", "members", "collectedAt",
            // Palo Alto inventory scopes (PANINV-10): an opaque reference and two instants.
            "scopeRef", "attemptedAt", "oldestCollectedAt");

    /** Keys whose string output is a closed vocabulary or a closed shape (output checked by the vocabulary test). */
    private static final List<String> CLOSED_KEYS = List.of("usageReasons", "unusedReasons", "usageGaps", "resolution",
            "memberStatus", "dimension", "observedService", "periodStart", "periodEnd", "firstTime", "lastTime",
            "statReason", "zeroTraffic", "caution", "comparisonNote", "attributionNote", "suggestionNote", "verdict",
            "lookupReason", "limitations", "caveat", "packageVerdict", "label", "emptyReason", "result", "refusal",
            "notTriedNote", "queryService", "actorState", "changedFields", "shadowStatus", "shadowReason", "insightType",
            "evidenceGrade", "insightNeeds", "coverAction", "unionReason", "partialReason", "mergeReason", "mergeResult",
            "differingCell", "reorderReason", "reorderResult", "equivalence", "crossedReason", "insightCaveats",
            "insightScope", "insightRole", "reasonClass", "findingClass", "severity", "hitSource", "counterWindow",
            "evidence", "status", "mode", "state", "outcome", "haOutcome", "haReason", "part", "reasonCode", "natUidProbe",
            "reason", "firstHit", "lastHit", "createdAt", "modifiedAt", "startedAt", "lastActivityAt", "publishTime",
            "hitsCollectedAt", "rangeStart", "rangeEnd", "changedOn", "start", "end", "timezone", "kind", "timeStatus", "timeStatusReason",
            "changeType", "ruleType", "level", "type", "vendor", "action", "syncStatus", "policyKind", "log",
            "unitFailureCodes", "scopeKind", "attemptStatus", "inventoryStatus", "inventoryReason", "inventoryNote");

    /** Keys whose string is replaced by a keyed pseudonym or token (or text-masked); never the value. */
    private static final List<String> WHOLESALE_KEYS = List.of("memberId", "serial", "ruleName", "changedBy", "policyName",
            "comment", "sourceName", "containerName", "haContext", "source", "from", "to", "source-user", "category",
            "values", "observedSource", "observedDestination", "scopeName");

    /** Keys whose string passes only when it has a documented shape (gate keys); anything else is masked or blanked. */
    private static final List<String> GATE_KEYS = List.of("nextCursor", "querySource", "queryDestination", "revision");

    /** Keys with a structured branch; a non-matching value shape falls through to a safe empty / constant answer. */
    private static final List<String> SPECIAL_KEYS = List.of("merges", "mergesRefused", "mergesAccepted",
            "mergesBudgetStopped", "mergesEmptyReason", "mergesNote", "changes", "extras", "permissiveness", "refused",
            "order");

    /** Field names the map branch reads (they are keys inside maps, never string-value keys of their own). */
    private static final List<String> FIELD_KEYS = List.of("name", "number", "type", "objectId", "parentId", "rules",
            "crossedRules", "blockedRules", "partialPrior", "class", "cell", "nativeType", "blockers", "field", "before",
            "after", "surviving", "merged", "ruleNumber", "accepted", "score", "reasons", "offset", "totalRules",
            "moreRules", "more", "values");

    // Pool 2: keys that fall to the default branch (masked as text under their own name).
    private static final List<String> UNKNOWN_KEYS = List.of("items", "rows", "children", "payload", "labels", "owner",
            "remark", "tags", "attributes", "peer", "target", "info", "extra", "value", "description", "entries", "notes",
            "origin", "text", "title");

    private static final Set<String> POOL1 = pool1();
    /** Pool 3: near-miss spellings of pool 1, derived (never equal to a pool 1 or pool 2 key). */
    private static final List<String> NEAR_MISS_KEYS = nearMiss();

    private static Set<String> pool1() {
        Set<String> all = new LinkedHashSet<>();
        for (List<String> pool : List.of(OPAQUE_KEYS, CLOSED_KEYS, WHOLESALE_KEYS, GATE_KEYS, SPECIAL_KEYS, FIELD_KEYS)) {
            all.addAll(pool);
        }
        return all;
    }

    private static List<String> nearMiss() {
        Set<String> out = new LinkedHashSet<>();
        for (String k : POOL1) {
            out.add(Character.toUpperCase(k.charAt(0)) + k.substring(1));
            out.add(k.toUpperCase());
            out.add(k + " ");
            out.add(k.replaceAll("([a-z])([A-Z])", "$1_$2").toLowerCase());
        }
        out.removeAll(POOL1);
        out.removeAll(UNKNOWN_KEYS);
        return List.copyOf(out);
    }

    private static final List<String> FILLERS = List.of("link down", "peer", "ok", "step 3", "retry", "see", "via", "failed",
            "reason", "2026");
    private static final List<String> SEPARATORS = List.of(" ", ", ", " | ", "; ", " -> ");
    private static final List<String> FIXED_SECTIONS = List.of("Pre rules", "Post rules", "global", "ASA NAT section 1",
            "FGT VIP");
    private static final List<String> PATTERN_VENDOR_FIELDS = List.of("time", "schedule", "install-on", "vpn", "content",
            "inline-layer", "translated-source", "translated-destination", "translated-service",
            "translated-source-fallback", "translated-destination-dynamic");
    private static final List<String> EXTRAS_MASKED_FIELDS = List.of("last-modified", "target-selectors", "from", "to",
            "source-user", "category", "tag", "last-modifier", "layer-name", "log-setting", "profile-setting/group",
            "profile-setting/profiles/virus", "rule-type");
    private static final List<String> EXTRAS_FIELDS = List.of("time", "schedule", "install-on", "vpn", "content", "inline-layer",
            "translated-source", "translated-destination", "translated-service", "translated-source-fallback",
            "translated-destination-dynamic", "last-modified", "target-selectors", "from", "to", "source-user", "category",
            "tag", "last-modifier", "layer-name", "log-setting", "profile-setting/group", "profile-setting/profiles/virus",
            "rule-type", "custom-field", "owner-notes");
    private static final List<String> CHANGE_FIELDS = List.of("name", "number", "enabled", "source", "destination", "service",
            "application", "action", "log", "comment", "extras", "container", "section", "parentRuleId");

    // ---------------------------------------------------------------------------------------------------------------
    // Planted values
    // ---------------------------------------------------------------------------------------------------------------

    enum PlantKind { HOST, POLICY_NAME, SERIAL, IPV4, IPV6, FREE_TEXT }

    private record Plant(PlantKind kind, String raw, String path, String shape, boolean allowed) {
    }

    private TopologyNamePseudonymizer names;
    private SubnetPreservingIpMasker ips;
    private Map<PlantKind, List<String>> pools;
    private Map<String, Pattern> boundary;

    @BeforeEach
    void setUp() {
        names = new TopologyNamePseudonymizer(KEY);
        ips = new SubnetPreservingIpMasker(KEY);
        pools = new EnumMap<>(PlantKind.class);
        Random pool = new Random(POOL_SEED);
        List<String> hosts = new ArrayList<>();
        String[] prefixes = {"edge-", "fw-tango-", "FW-LAB", "lab-core-"};
        String[] suffixes = {".example.invalid", "", "-A", ".lab.invalid"};
        for (int i = 0; i < 100; i++) hosts.add(prefixes[i % 4] + String.format("%03d", i) + suffixes[i % 4]);
        for (int i = 0; i < hosts.size(); i++) {
            String raw = hosts.get(i);
            switch (i % 5) {
                case 0 -> names.maskDeviceName(raw, null);
                case 1 -> names.maskClusterName(raw);
                case 2 -> names.maskVirtualSystem(raw, null);
                case 3 -> names.maskDomainName(raw);
                default -> names.maskManagedDeviceName(raw);
            }
        }
        List<String> policyNames = new ArrayList<>();
        String[] policyShapes = {"Allow_DMZ_%03d", "Block Guest %03d", "Rule Synthetic %03d", "Corp-Servers-%03d"};
        String[] spaces = {"policy", "rule", "address", "group", "service", "application", "tag", "zone"};
        for (int i = 0; i < 100; i++) {
            String raw = String.format(policyShapes[i % 4], i);
            policyNames.add(raw);
            names.maskPolicyName(spaces[i % spaces.length], raw);
        }
        List<String> serials = new ArrayList<>();
        String letters = "ABCDEFGHJKLMNPQRSTUVWXYZ";
        Set<String> seen = new HashSet<>();
        while (serials.size() < 100) {
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < 4; i++) sb.append(letters.charAt(pool.nextInt(letters.length())));
            for (int i = 0; i < 8; i++) sb.append(pool.nextInt(10));
            if (seen.add(sb.toString())) serials.add(sb.toString());
        }
        List<String> v4 = new ArrayList<>();
        for (int i = 10; i < 100; i++) {
            v4.add("192.0.2." + i);
            v4.add("198.51.100." + i);
        }
        List<String> v6 = new ArrayList<>();
        for (int i = 1; i <= 100; i++) v6.add(String.format("2001:db8:%04x::%04x", i * 7, i));
        pools.put(PlantKind.HOST, hosts);
        pools.put(PlantKind.POLICY_NAME, policyNames);
        pools.put(PlantKind.SERIAL, serials);
        pools.put(PlantKind.IPV4, v4);
        pools.put(PlantKind.IPV6, v6);
        pools.put(PlantKind.FREE_TEXT, hosts);

        List<EstateIdentity> estate = new ArrayList<>();
        for (String serial : serials) estate.add(new EstateIdentity(EstateIdentity.Kind.SERIAL, serial, null));
        names.useFreeTextEstate(new FreeTextEstate(new EstateDictionarySource(KEY, () -> estate, Duration.ofDays(1))));

        boundary = new LinkedHashMap<>();
        for (String raw : hosts) boundary.put(raw, Pattern.compile("(?<![A-Za-z0-9])" + Pattern.quote(raw) + "(?![A-Za-z0-9])"));
        for (String raw : policyNames) boundary.put(raw, Pattern.compile("(?<![A-Za-z0-9])" + Pattern.quote(raw) + "(?![A-Za-z0-9])"));
        for (String raw : serials) boundary.put(raw, Pattern.compile("(?<![A-Za-z0-9])" + Pattern.quote(raw) + "(?![A-Za-z0-9])"));
        for (String raw : v4) boundary.put(raw, Pattern.compile("(?<![0-9])" + Pattern.quote(raw) + "(?![0-9])"));
        for (String raw : v6) boundary.put(raw, Pattern.compile("(?<![0-9A-Fa-f:])" + Pattern.quote(raw) + "(?![0-9A-Fa-f:])"));
    }

    // ---------------------------------------------------------------------------------------------------------------
    // The by-design pass-through, independently restated (a plant that sits in text this accepts is not counted).
    // ---------------------------------------------------------------------------------------------------------------

    private static final Set<String> OPAQUE = Set.copyOf(OPAQUE_KEYS);
    private static final Pattern CURSOR = Pattern.compile("[A-Za-z0-9_-]{1,1024}");
    private static final Pattern QUERY_ADDRESS = Pattern.compile("[0-9./-]{7,35}");
    private static final Pattern NATIVE_TYPE = Pattern.compile("native-type: [A-Za-z][A-Za-z0-9_-]{0,63}");
    private static final Pattern SPLIT_CELL = Pattern.compile("extra:[a-z0-9/_-]{1,60}");

    private static boolean passesByDesign(String key, String text) {
        if (key == null) return false;
        if (OPAQUE.contains(key)) return true;
        return switch (key) {
            case "nextCursor" -> CURSOR.matcher(text).matches();
            case "querySource", "queryDestination" -> QUERY_ADDRESS.matcher(text).matches();
            case "values" -> NATIVE_TYPE.matcher(text).matches();
            default -> false;
        };
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Tree generator
    // ---------------------------------------------------------------------------------------------------------------

    private final class TreeBuilder {
        final Random r;
        final boolean unknownOnly;
        final List<Plant> planted = new ArrayList<>();
        final Set<String> used = new HashSet<>();
        final Map<String, Integer> shapes = new TreeMap<>();
        final Map<PlantKind, Integer> kinds = new EnumMap<>(PlantKind.class);
        int idSeq;

        TreeBuilder(Random r, boolean unknownOnly) {
            this.r = r;
            this.unknownOnly = unknownOnly;
        }

        <T> T pick(List<T> list) {
            return list.get(r.nextInt(list.size()));
        }

        PlantKind anyKind() {
            int roll = r.nextInt(100);
            return roll < 20 ? PlantKind.HOST : roll < 36 ? PlantKind.POLICY_NAME : roll < 56 ? PlantKind.IPV4
                    : roll < 68 ? PlantKind.IPV6 : roll < 82 ? PlantKind.SERIAL : PlantKind.FREE_TEXT;
        }

        /** Registers one planted value and returns the text to put in the tree (the raw value, or a sentence holding it). */
        String plant(PlantKind kind, String path, String shape, boolean allowed) {
            List<String> pool = pools.get(kind);
            for (int attempt = 0; attempt < 40; attempt++) {
                String raw = pool.get(r.nextInt(pool.size()));
                if (used.add(raw)) {
                    planted.add(new Plant(kind, raw, path, shape, allowed));
                    shapes.merge(shape, 1, Integer::sum);
                    kinds.merge(kind, 1, Integer::sum);
                    return kind == PlantKind.FREE_TEXT ? pick(FILLERS) + " " + raw + " " + pick(FILLERS) : raw;
                }
            }
            return "n/a";
        }

        /**
         * A string leaf under {@code key}: a planted value alone, with filler, or two together; sometimes gate-shaped
         * (a cursor, a query address, a native type token) so the regex gates are attacked with the values they must
         * not return. Whether a plant may survive is decided by the independent restatement of the pass-through.
         */
        String leaf(String key, String path, String shape) {
            int m = r.nextInt(100);
            PlantKind kind = anyKind();
            if (key != null && key.equals("values") && m < 25) {
                return passGate(key, "native-type: " + rawOf(kind), kind, path, shape);
            }
            if (key != null && (key.equals("querySource") || key.equals("queryDestination")) && m < 40) {
                return passGate(key, rawOf(kind) + (r.nextBoolean() ? "" : "/24"), kind, path, shape);
            }
            if (key != null && key.equals("nextCursor") && m < 40) {
                return passGate(key, rawOf(kind), kind, path, shape);
            }
            if (m < 55) return one(key, path, shape, kind, "", "");
            if (m < 75) return one(key, path, shape, kind, pick(FILLERS) + pick(SEPARATORS), "");
            if (m < 90) return one(key, path, shape, kind, "", pick(SEPARATORS) + pick(FILLERS));
            String a = one(key, path, shape, kind, "", pick(SEPARATORS));
            return a + one(key, path, shape, anyKind(), "", "");
        }

        String rawOf(PlantKind kind) {
            List<String> pool = pools.get(kind);
            return pool.get(r.nextInt(pool.size()));
        }

        String passGate(String key, String text, PlantKind kind, String path, String shape) {
            // The raw value inside the text was drawn without registering it; register every pool value the text holds.
            boolean any = false;
            for (PlantKind k : PlantKind.values()) {
                for (String raw : pools.get(k)) {
                    if (text.contains(raw) && used.add(raw)) {
                        planted.add(new Plant(k == PlantKind.FREE_TEXT ? PlantKind.HOST : k, raw, path, shape + ":gate",
                                passesByDesign(key, text)));
                        shapes.merge(shape + ":gate", 1, Integer::sum);
                        kinds.merge(k, 1, Integer::sum);
                        any = true;
                    }
                }
            }
            return any ? text : "n/a";
        }

        String one(String key, String path, String shape, PlantKind kind, String before, String after) {
            String text = before + plantText(kind) + after;
            String raw = lastRaw;
            if (raw != null && !planted.isEmpty()) {
                Plant p = planted.get(planted.size() - 1);
                if (p.raw().equals(raw) && passesByDesign(key, text)) {
                    planted.set(planted.size() - 1, new Plant(p.kind(), p.raw(), p.path(), p.shape(), true));
                }
            }
            return text;
        }

        String lastRaw;

        String plantText(PlantKind kind) {
            String text = plant(kind, curPath, curShape, false);
            lastRaw = planted.isEmpty() ? null : planted.get(planted.size() - 1).raw();
            return text;
        }

        String curPath = "$";
        String curShape = "plain";

        String leafAt(String key, String path, String shape) {
            curPath = path;
            curShape = shape;
            return leaf(key, path, shape);
        }

        /** A scalar of a non-string type (never a leak, kept to cover the number / boolean / null pass-through). */
        Object scalar() {
            return switch (r.nextInt(5)) {
                case 0 -> null;
                case 1 -> r.nextInt(1000);
                case 2 -> r.nextBoolean();
                case 3 -> r.nextLong() % 100000L;
                default -> r.nextInt(1000) / 7.0;
            };
        }

        String pickKey() {
            if (unknownOnly) return r.nextInt(100) < 70 ? pick(UNKNOWN_KEYS) : pick(NEAR_MISS_KEYS);
            int m = r.nextInt(100);
            if (m < 14) return pick(OPAQUE_KEYS);
            if (m < 24) return pick(CLOSED_KEYS);
            if (m < 36) return pick(WHOLESALE_KEYS);
            if (m < 43) return pick(GATE_KEYS);
            if (m < 57) return pick(SPECIAL_KEYS);
            if (m < 61) return pick(FIELD_KEYS);
            if (m < 81) return pick(UNKNOWN_KEYS);
            return pick(NEAR_MISS_KEYS);
        }

        Map<String, Object> map(int depth, String path) {
            Map<String, Object> out = new LinkedHashMap<>();
            if (!unknownOnly && r.nextInt(100) < 30) shaped(out, depth, path);
            int n = unknownOnly ? 1 + r.nextInt(4) : r.nextInt(4);
            for (int i = 0; i < n; i++) {
                String key = pickKey();
                if (out.containsKey(key)) continue;
                out.put(key, value(key, depth + 1, path + "." + key));
            }
            if (out.isEmpty()) out.put("items", 1);
            return out;
        }

        String idValue(String path, String shape) {
            if (r.nextInt(3) == 0) {
                curPath = path;
                curShape = shape;
                return plantAllowed(path, shape);
            }
            return "id-" + (idSeq++);
        }

        /** A planted value placed where the by-design pass-through keeps it (an opaque id). */
        String plantAllowed(String path, String shape) {
            return plant(pick(List.of(PlantKind.HOST, PlantKind.SERIAL, PlantKind.POLICY_NAME)), path, shape, true);
        }

        /** The map shapes the map branch of {@code PolicyPrivacy.mask} recognises. */
        void shaped(Map<String, Object> out, int depth, String path) {
            int t = r.nextInt(10);
            String p = path;
            switch (t) {
                case 0 -> { // device record: name beside deviceId
                    out.put("name", leafAt("name", p + ".name", "shape:name+deviceId"));
                    out.put("deviceId", idValue(p + ".deviceId", "opaque-scalar"));
                }
                case 1 -> { // policy record: name beside sourceId, with the source's own hostname
                    out.put("name", leafAt("name", p + ".name", "shape:name+sourceId"));
                    out.put("sourceId", idValue(p + ".sourceId", "opaque-scalar"));
                    if (r.nextBoolean()) out.put("sourceName", leafAt("sourceName", p + ".sourceName", "shape:sourceName"));
                }
                case 2 -> { // rule record
                    out.put("name", leafAt("name", p + ".name", "shape:name+number"));
                    out.put("number", r.nextInt(500));
                }
                case 3 -> { // object record: the type picks the name namespace; a planted type is a namespace only
                    out.put("name", leafAt("name", p + ".name", "shape:name+type"));
                    out.put("type", r.nextInt(4) == 0 ? leafAt("type", p + ".type", "shape:type")
                            : pick(List.of("host", "network", "group", "service-tcp", "address", "any", "zone")));
                }
                case 4 -> { // section: a fixed section name, or a name
                    out.put("name", r.nextBoolean() ? pick(FIXED_SECTIONS) : leafAt("name", p + ".name", "shape:name+rules"));
                    out.put("rules", List.of(Map.of("id", "id-" + (idSeq++), "number", 1)));
                }
                case 5 -> { // object usage row
                    out.put("objectId", leafAt("objectId", p + ".objectId", "shape:usage"));
                    out.put("dimension", r.nextBoolean() ? "source" : leafAt("dimension", p + ".dimension", "shape:usage"));
                    out.put("reason", r.nextBoolean() ? "rule cannot be evaluated: " + leafAt("reason", p + ".reason", "shape:usage")
                            : leafAt("reason", p + ".reason", "shape:usage"));
                    if (r.nextBoolean()) out.put("parentId", leafAt("parentId", p + ".parentId", "shape:usage"));
                }
                case 6 -> { // crossed-rules row
                    out.put("crossedRules", r.nextInt(5));
                    out.put("reason", r.nextBoolean() ? "analysis budget" : leafAt("reason", p + ".reason", "shape:crossed"));
                }
                case 7 -> { // blocker-split row: every token is attacked with a planted value
                    out.put("blockedRules", r.nextInt(9));
                    out.put("partialPrior", r.nextBoolean() ? (Object) r.nextBoolean() : leafAt("partialPrior", p + ".partialPrior", "shape:blocker"));
                    for (String f : List.of("class", "cell", "status", "type", "nativeType")) {
                        if (r.nextInt(3) > 0) out.put(f, f.equals("cell") && r.nextBoolean()
                                ? blockerCell(p + ".cell") : leafAt(f, p + "." + f, "shape:blocker"));
                    }
                }
                case 8 -> { // "any" typed name
                    out.put("type", "any");
                    out.put("name", leafAt("name", p + ".name", "shape:any"));
                }
                default -> { // unknown-name marker with a rule id
                    out.put("name", r.nextBoolean() ? "UNKNOWN" : leafAt("name", p + ".name", "shape:ruleId"));
                    out.put("ruleId", idValue(p + ".ruleId", "opaque-scalar"));
                }
            }
        }

        /** A blocker-split {@code cell}: an {@code extra:} token the gate returns unchanged when lower-case (OBSERVED_). */
        String blockerCell(String path) {
            PlantKind kind = anyKind();
            String raw = rawOf(kind);
            String text = "extra:" + raw;
            if (!used.add(raw)) return "extra:UNKNOWN";
            planted.add(new Plant(kind == PlantKind.FREE_TEXT ? PlantKind.HOST : kind, raw, path, "shape:blocker:gate",
                    SPLIT_CELL.matcher(text).matches()));
            shapes.merge("shape:blocker:gate", 1, Integer::sum);
            kinds.merge(kind, 1, Integer::sum);
            return text;
        }

        Object value(String key, int depth, String path) {
            if (unknownOnly || !SPECIAL_KEYS.contains(key) || r.nextInt(100) < 25) return generic(key, depth, path);
            return special(key, depth, path);
        }

        Object generic(String key, int depth, String path) {
            int m = r.nextInt(100);
            boolean opaque = OPAQUE.contains(key);
            String scalarShape = opaque ? "opaque-scalar" : unknownOnly ? "unknown-scalar" : "key-scalar";
            if (depth >= MAX_DEPTH) return m < 70 ? leafAt(key, path, scalarShape) : scalar();
            if (m < 45) return leafAt(key, path, scalarShape);
            if (m < 52) return scalar();
            if (m < 64) {
                List<Object> list = new ArrayList<>();
                int n = 1 + r.nextInt(3);
                for (int i = 0; i < n; i++) list.add(leafAt(key, path + "[" + i + "]", opaque ? "opaque-list" : "list-element"));
                return list;
            }
            if (m < 70) {
                List<Object> outer = new ArrayList<>();
                int n = 1 + r.nextInt(2);
                for (int i = 0; i < n; i++) {
                    List<Object> inner = new ArrayList<>();
                    for (int j = 0; j < 1 + r.nextInt(2); j++) inner.add(leafAt(key, path + "[" + i + "][" + j + "]", "list-of-lists"));
                    outer.add(inner);
                }
                return outer;
            }
            if (m < 88) return map(depth, path);
            List<Object> list = new ArrayList<>();
            int n = 1 + r.nextInt(2);
            for (int i = 0; i < n; i++) list.add(map(depth + 1, path + "[" + i + "]"));
            return list;
        }

        /** A value shaped for a structured branch, with planted values in the places the branch reads. */
        Object special(String key, int depth, String path) {
            switch (key) {
                case "changes": {
                    List<Object> rows = new ArrayList<>();
                    int n = 1 + r.nextInt(3);
                    for (int i = 0; i < n; i++) {
                        Map<String, Object> row = new LinkedHashMap<>();
                        String field = r.nextInt(5) == 0 ? leafAt("field", path + "[" + i + "].field", "special:changes-field") : pick(CHANGE_FIELDS);
                        row.put("field", field);
                        boolean opaqueField = field.equals("parentRuleId");
                        String shape = opaqueField ? "opaque-scalar" : "special:changes";
                        for (String side : List.of("before", "after")) {
                            String sidePath = path + "[" + i + "]." + side;
                            if (field.equals("extras") && r.nextBoolean()) row.put(side, extrasMap(sidePath));
                            else row.put(side, opaqueField ? (Object) plantAllowed(sidePath, shape) : leafAt(field.equals("name") ? "rule" : field, sidePath, shape));
                        }
                        if (r.nextInt(3) == 0) row.put("comment", leafAt("comment", path + "[" + i + "].comment", "special:changes-extra"));
                        rows.add(row);
                    }
                    return rows;
                }
                case "extras":
                    return extrasMap(path);
                case "merges": {
                    List<Object> steps = new ArrayList<>();
                    int n = 1 + r.nextInt(3);
                    for (int i = 0; i < n; i++) {
                        Map<String, Object> step = new LinkedHashMap<>();
                        for (String side : List.of("surviving", "merged")) {
                            Map<String, Object> ref = new LinkedHashMap<>();
                            ref.put("ruleId", idValue(path + "[" + i + "]." + side + ".ruleId", "opaque-scalar"));
                            ref.put("ruleName", leafAt("ruleName", path + "[" + i + "]." + side + ".ruleName", "special:merges"));
                            ref.put("ruleNumber", r.nextInt(100));
                            ref.put("comment", leafAt("comment", path + "[" + i + "]." + side + ".comment", "special:merges-extra"));
                            step.put(side, ref);
                        }
                        step.put("differingCell", leafAt("differingCell", path + "[" + i + "].differingCell", "special:merges"));
                        step.put("result", leafAt("result", path + "[" + i + "].result", "special:merges"));
                        step.put("reason", leafAt("reason", path + "[" + i + "].reason", "special:merges"));
                        step.put("equivalence", leafAt("equivalence", path + "[" + i + "].equivalence", "special:merges"));
                        step.put("accepted", r.nextBoolean());
                        step.put("note", leafAt("note", path + "[" + i + "].note", "special:merges-extra"));
                        steps.add(step);
                    }
                    return steps;
                }
                case "mergesRefused":
                case "refused": {
                    Map<String, Object> m = new LinkedHashMap<>();
                    m.put("NOT_PROVEN", r.nextInt(5));
                    m.put("other", leafAt("other", path + ".other", "special:refused"));
                    return m;
                }
                case "order": {
                    List<Object> sections = new ArrayList<>();
                    int n = 1 + r.nextInt(2);
                    for (int i = 0; i < n; i++) {
                        Map<String, Object> s = new LinkedHashMap<>();
                        s.put("sectionId", idValue(path + "[" + i + "].sectionId", "opaque-scalar"));
                        s.put("name", leafAt("name", path + "[" + i + "].name", "special:order-extra"));
                        s.put("totalRules", r.nextInt(50));
                        // the ids of before / after are the mapper's opaque references: strings pass (documented)
                        s.put("before", List.of(idValue(path + "[" + i + "].before", "opaque-list")));
                        s.put("after", List.of("id-" + (idSeq++)));
                        s.put("more", r.nextBoolean() ? "+3 more" : leafAt("more", path + "[" + i + "].more", "special:order"));
                        sections.add(s);
                    }
                    return sections;
                }
                case "permissiveness": {
                    Map<String, Object> m = new LinkedHashMap<>();
                    m.put("level", r.nextBoolean() ? "High" : leafAt("level", path + ".level", "special:permissiveness"));
                    m.put("reasons", List.of("Any source", leafAt("reasons", path + ".reasons", "special:permissiveness")));
                    m.put("score", r.nextInt(9));
                    return m;
                }
                case "mergesNote":
                case "mergesEmptyReason":
                    return leafAt(key, path, "special:" + key);
                default:
                    return scalar();
            }
        }

        Map<String, Object> extrasMap(String path) {
            Map<String, Object> m = new LinkedHashMap<>();
            int n = 1 + r.nextInt(4);
            for (int i = 0; i < n; i++) {
                String field = pick(EXTRAS_FIELDS);
                if (m.containsKey(field)) continue;
                String fieldPath = path + "." + field;
                boolean refsField = PATTERN_VENDOR_FIELDS.contains(field);
                Object v;
                if (refsField) {
                    // masked like "refs": a reference passes (documented); allowed by design
                    v = r.nextBoolean() ? (Object) plantAllowed(fieldPath, "special:extras-refs")
                            : List.of(plantAllowed(fieldPath + "[0]", "special:extras-refs"));
                } else {
                    v = r.nextBoolean() ? leafAt(fieldKey(field), fieldPath, "special:extras")
                            : List.of(leafAt(fieldKey(field), fieldPath + "[0]", "special:extras"));
                }
                m.put(field, v);
            }
            return m;
        }

        /** The key PolicyPrivacy masks the extras field under, for the pass-through restatement. */
        String fieldKey(String field) {
            if (field.equals("last-modified")) return "changedOn";
            if (field.equals("target-selectors")) return "serial";
            if (field.equals("rule-type")) return "ruleType";
            return EXTRAS_MASKED_FIELDS.contains(field) ? field : "extras-withheld";
        }

        Map<String, Object> tree() {
            return map(0, "$");
        }
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Verification
    // ---------------------------------------------------------------------------------------------------------------

    private static String json(Object o) {
        try {
            return JSON.writeValueAsString(o);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("tree is not serialisable: " + e.getClass().getSimpleName(), e);
        }
    }

    private void checkLeaks(String text, TreeBuilder b, long seed, int tree, List<String> leaks) {
        for (Plant p : b.planted) {
            if (p.allowed()) continue;
            if (boundary.get(p.raw()).matcher(text).find()) {
                leaks.add("seed=" + seed + " tree=" + tree + " kind=" + p.kind() + " shape=" + p.shape() + " path=" + p.path());
            }
        }
    }

    private static String summarize(List<String> findings) {
        Map<String, Integer> byShape = new TreeMap<>();
        for (String f : findings) {
            int at = f.indexOf("shape=");
            String shape = at < 0 ? "structure" : f.substring(at + 6, f.indexOf(' ', at));
            byShape.merge(shape, 1, Integer::sum);
        }
        return findings.size() + " findings by shape " + byShape + "; first: " + findings.subList(0, Math.min(10, findings.size()));
    }

    private void runSeed(long seed, boolean unknownOnly) {
        Random random = new Random(seed + (unknownOnly ? 7919L : 0L));
        List<String> leaks = new ArrayList<>();
        List<String> structure = new ArrayList<>();
        Map<String, Integer> shapeTotals = new TreeMap<>();
        Map<PlantKind, Integer> kindTotals = new EnumMap<>(PlantKind.class);
        for (int i = 0; i < TREES_PER_SEED; i++) {
            TreeBuilder b = new TreeBuilder(random, unknownOnly);
            Map<String, Object> tree = b.tree();
            b.shapes.forEach((k, v) -> shapeTotals.merge(k, v, Integer::sum));
            b.kinds.forEach((k, v) -> kindTotals.merge(k, v, Integer::sum));
            String before = json(tree);
            Object first;
            Object second;
            try {
                first = PolicyPrivacy.mask(tree, "", names, ips);
                second = PolicyPrivacy.mask(tree, "", names, ips);
            } catch (RuntimeException e) {
                structure.add("seed=" + seed + " tree=" + i + " shape=crash: " + e.getClass().getSimpleName() + " at "
                        + e.getStackTrace()[0].getMethodName() + ":" + e.getStackTrace()[0].getLineNumber());
                continue;
            }
            // property (a): the input is never mutated and the output is deterministic
            if (!before.equals(json(tree))) structure.add("seed=" + seed + " tree=" + i + " shape=mutation: input mutated");
            String out = json(first);
            if (!out.equals(json(second))) structure.add("seed=" + seed + " tree=" + i + " shape=determinism: output differs");
            checkLeaks(out, b, seed, i, leaks);
        }
        assertThat(leaks).as(leaks.isEmpty() ? "" : "leaks: " + summarize(leaks)).isEmpty();
        assertThat(structure).as(structure.isEmpty() ? "" : "structure: " + summarize(structure)).isEmpty();
        // Non-vacuity floors.
        assertThat(shapeTotals.values().stream().mapToInt(Integer::intValue).sum()).as("plants for seed " + seed)
                .isGreaterThanOrEqualTo(FLOOR_TREES);
        for (String shape : unknownOnly ? List.of("unknown-scalar", "list-element", "list-of-lists")
                : List.of("key-scalar", "list-element", "list-of-lists", "opaque-scalar", "opaque-list", "shape:name+deviceId",
                        "shape:name+sourceId", "shape:name+number", "shape:name+type", "shape:usage", "shape:blocker",
                        "shape:blocker:gate", "special:changes", "special:extras", "special:merges", "special:order-extra",
                        "nextCursor-gate-or-values-gate")) {
            if (shape.equals("nextCursor-gate-or-values-gate")) {
                int gates = shapeTotals.entrySet().stream().filter(e -> e.getKey().endsWith(":gate")).mapToInt(Map.Entry::getValue).sum();
                assertThat(gates).as("gate-shaped plants for seed " + seed).isGreaterThanOrEqualTo(FLOOR_SHAPE);
                continue;
            }
            assertThat(shapeTotals.getOrDefault(shape, 0)).as("shape " + shape + " for seed " + seed)
                    .isGreaterThanOrEqualTo(shape.equals("shape:blocker:gate") ? 5 : shape.startsWith("special:") ? 5 : FLOOR_SHAPE);
        }
        for (PlantKind kind : PlantKind.values()) {
            assertThat(kindTotals.getOrDefault(kind, 0)).as("planted kind " + kind + " for seed " + seed).isGreaterThanOrEqualTo(FLOOR_KIND);
        }
    }

    @Test
    void seed20261129() {
        runSeed(SEEDS[0], false);
    }

    @Test
    void seed20261130() {
        runSeed(SEEDS[1], false);
    }

    @Test
    void seed20261201() {
        runSeed(SEEDS[2], false);
    }

    /** Property (c): under unknown and near-miss keys alone, nothing planted survives at any depth (fail closed). */
    @Test
    void aPlantedValueUnderAnUnknownKeyNeverSurvives() {
        for (long seed : SEEDS) runSeed(seed, true);
    }

    @Test
    void keyPoolsAreDisjointWhereTheyMustBe() {
        assertThat(UNKNOWN_KEYS).doesNotContainAnyElementsOf(POOL1);
        assertThat(NEAR_MISS_KEYS).doesNotContainAnyElementsOf(POOL1);
        assertThat(NEAR_MISS_KEYS).doesNotContainAnyElementsOf(UNKNOWN_KEYS);
        assertThat(NEAR_MISS_KEYS.size()).isGreaterThan(200);
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Property (b): closed vocabularies answer only the vocabulary or the documented fallback.
    // ---------------------------------------------------------------------------------------------------------------

    private static Predicate<String> in(Collection<String> vocabulary, String... extra) {
        Set<String> all = new HashSet<>(vocabulary);
        all.addAll(List.of(extra));
        return all::contains;
    }

    private static Predicate<String> instantOrBlank(String blank) {
        return s -> s.equals(blank) || parses(() -> java.time.Instant.parse(s));
    }

    private static boolean parses(Runnable r) {
        try {
            r.run();
            return true;
        } catch (RuntimeException e) {
            return false;
        }
    }

    @SuppressWarnings("unchecked")
    private static Set<String> enums() {
        try {
            var f = PolicyPrivacy.class.getDeclaredField("ENUMS");
            f.setAccessible(true);
            return (Set<String>) f.get(null);
        } catch (ReflectiveOperationException e) {
            throw new IllegalStateException(e);
        }
    }

    private static Map<String, Predicate<String>> closed() {
        Map<String, Predicate<String>> c = new LinkedHashMap<>();
        Set<String> enums = enums();
        Set<String> hygiene = PolicyHygiene.REASONS;
        c.put("usageReasons", in(PolicyDomainIndex.REASONS, "UNKNOWN"));
        c.put("unusedReasons", in(PolicyDomainIndex.REASONS, "UNKNOWN"));
        c.put("usageGaps", in(PolicyDomainIndex.REASONS, "UNKNOWN"));
        c.put("resolution", in(Set.of("DOMAIN_INVENTORY"), "UNKNOWN"));
        c.put("scopeKind", in(Set.of("SHARED", "DEVICE_GROUP"), "UNKNOWN"));
        c.put("attemptStatus", in(Set.of("RESOLVED", "COLLECTION_FAILED"), "UNKNOWN"));
        c.put("inventoryStatus", in(Set.of("RESOLVED", "COLLECTION_FAILED"), "UNKNOWN"));
        c.put("inventoryReason", in(PolicyQueryService.PAN_INVENTORY_REASONS, "UNKNOWN"));
        c.put("inventoryNote", in(Set.of(PolicyQueryService.PAN_INVENTORY_NOTE), "UNKNOWN"));
        c.put("memberStatus", in(Set.of("RESOLVED"), "UNKNOWN"));
        c.put("dimension", in(Set.of("source", "destination", "service"), "UNKNOWN"));
        c.put("observedService", s -> s.equals("UNKNOWN") || s.matches("(?:tcp|udp)/[0-9]{1,5}(?:-[0-9]{1,5})?"));
        for (String k : List.of("periodStart", "periodEnd", "firstTime", "lastTime")) c.put(k, instantOrBlank(""));
        for (String k : List.of("firstHit", "lastHit", "createdAt", "modifiedAt", "startedAt", "lastActivityAt", "publishTime",
                "hitsCollectedAt", "rangeStart", "rangeEnd")) c.put(k, instantOrBlank("<null>"));
        c.put("changedOn", instantOrBlank("<null>").or(s -> parses(() -> com.securityexpert.nexus.ui2.policy.PolicySchedule.date(s))
                || parses(() -> java.time.LocalTime.parse(s))));
        c.put("start", s -> s.equals("<null>") || parses(() -> java.time.LocalTime.parse(s))
                || parses(() -> com.securityexpert.nexus.ui2.policy.PolicySchedule.date(s)));
        c.put("end", c.get("start"));
        // A zone that does not read is UNKNOWN, never a UTC placeholder (PO 2026-11-30 B10).
        c.put("timezone", s -> s.equals("UNKNOWN") || parses(() -> java.time.ZoneId.of(s)));
        c.put("statReason", s -> s.equals("UNKNOWN") || PolicyLookup.REASONS.contains(s) || hygiene.contains(s)
                || Set.of("column count mismatch", "invalid count", "invalid time (use ISO-8601 UTC or epoch seconds/milliseconds)",
                        "invalid IP address", "invalid destination port", "invalid protocol", "invalid zone", "IPv6 unsupported",
                        "protocol unsupported", "no deciding rule", "ALLOWED", "DENIED", "PARTIAL").contains(s));
        c.put("zeroTraffic", s -> s.equals("No traffic in this sample; period UNKNOWN.")
                || s.matches("No traffic in this sample \\(period [0-9TZ:.+–-]+, [0-9]+ rows\\)\\.")
                || s.matches("No traffic in this sample \\(period UNKNOWN–UNKNOWN, [0-9]+ rows\\)\\."));
        c.put("caution", in(Set.of(OfflineAnalysis.CAUTION)));
        c.put("comparisonNote", in(Set.of(OfflineAnalysis.COMPARISON)));
        c.put("attributionNote", in(Set.of(OfflineAnalysis.ATTRIBUTION)));
        c.put("suggestionNote", in(Set.of(OfflineAnalysis.SET_LIMIT)));
        c.put("verdict", in(Set.of("ALLOWED", "DENIED", "PARTIAL"), "UNKNOWN"));
        c.put("lookupReason", in(PolicyLookup.REASONS, "unsupported rule constraint").or(hygiene::contains));
        c.put("limitations", in(Set.of(PolicyLookup.LIMITATIONS), "Withheld in AIView"));
        c.put("caveat", in(Set.of(PolicyProposalView.CAVEAT), "Withheld in AIView"));
        c.put("packageVerdict", in(PolicyProposal.VERDICTS, PolicyReorder.NOT_PROVEN));
        c.put("label", in(PolicyProposalView.LABELS, "UNKNOWN"));
        c.put("emptyReason", in(PolicyProposalView.EMPTY_REASONS, "UNKNOWN"));
        c.put("result", in(PolicyProposalView.STEP_RESULTS, "UNKNOWN"));
        c.put("refusal", in(PolicyProposal.REFUSALS, "UNKNOWN"));
        c.put("notTriedNote", s -> s.equals("UNKNOWN") || s.matches("\\+[0-9]+ more not tried"));
        c.put("queryService", s -> s.equals("UNKNOWN") || s.matches("any|(?:tcp|udp)/[0-9]{1,5}"));
        c.put("actorState", in(Set.of("MATCHED", "AMBIGUOUS"), "UNKNOWN"));
        c.put("changedFields", in(PolicyChangesService.FIELDS, "UNKNOWN"));
        c.put("shadowStatus", in(Set.of("UNKNOWN", "NOT_SHADOWED", "REDUNDANT", "CONFLICT")));
        c.put("shadowReason", in(hygiene, "unsupported rule constraint"));
        c.put("insightType", in(PolicyInsights.TYPES, "UNKNOWN"));
        c.put("evidenceGrade", in(PolicyInsights.GRADES, "NOT_EVALUABLE"));
        c.put("insightNeeds", in(PolicyInsights.NEEDS, "NOT_RESOLVABLE"));
        c.put("coverAction", in(PolicyUnionCover.COVER_ACTIONS, "UNKNOWN"));
        c.put("unionReason", in(PolicyUnionCover.NOT_EVALUABLE_REASONS, PolicyUnionCover.BUDGET, "UNKNOWN"));
        c.put("partialReason", in(PolicyPartialShadow.NOT_EVALUABLE_REASONS, PolicyPartialShadow.BUDGET, "UNKNOWN"));
        c.put("mergeReason", in(PolicyMerge.NOT_EVALUABLE_REASONS, PolicyMerge.BUDGET, "UNKNOWN"));
        c.put("mergeResult", in(PolicyMerge.OFFERED, "UNKNOWN"));
        c.put("differingCell", in(PolicyMerge.CELLS, "UNKNOWN"));
        c.put("reorderReason", in(PolicyReorder.NOT_EVALUABLE_REASONS, PolicyReorder.BUDGET, "UNKNOWN"));
        c.put("reorderResult", in(PolicyReorder.OFFERED, "UNKNOWN"));
        c.put("equivalence", in(PolicyReorder.EQUIVALENCE, PolicyReorder.NOT_PROVEN));
        c.put("crossedReason", in(PolicyReorder.CROSSED_REASONS, "UNKNOWN"));
        c.put("insightCaveats", in(Set.of(PolicyInsights.INSTALL_STATE_NOT_VERIFIED), "UNKNOWN"));
        c.put("insightScope", in(Set.of("package", "domain"), "UNKNOWN"));
        c.put("insightRole", in(Set.of("subject", "covering", "overlapping", "promoteAbove", "crossed", "merged"), "UNKNOWN"));
        c.put("reasonClass", in(PolicyInsights.REASON_CLASSES, PolicyInsights.NOT_RESOLVABLE));
        c.put("findingClass", in(PolicyHygiene.CLASSES, "unknown"));
        c.put("severity", in(PolicyHygiene.SEVERITIES, "LOW"));
        c.put("hitSource", in(Set.of("device", "mds"), "UNKNOWN"));
        c.put("counterWindow", s -> s.equals("Counter window unknown; first hit is not a counter start.")
                || s.equals("Counter window unknown.") || s.matches("Counter window unknown; bounded above by rule age: [0-9]+ days\\."));
        c.put("evidence", s -> s.equals("Evidence withheld in AIView.") || PolicyHygiene.EVIDENCE.contains(s)
                || PolicyInsights.EVIDENCE.contains(s) || hygiene.stream().anyMatch(r -> s.equals("Shadowing: " + r + "."))
                || s.matches("(?:Any |Large CIDR in |Negated )(source|destination|service|application)(?: needs analysis)?") || PolicyRuleMetrics.FIXED_REASONS.contains(s));
        c.put("status", in(enums, "COLLECTING", "COLLECTED", "REUSED", "UNKNOWN"));
        c.put("mode", in(Set.of("ONE_RULE", "WHOLE_POLICY"), "UNKNOWN"));
        c.put("state", in(Set.of("USED", "NOT_SEEN", "NOT_AUDITABLE", "REQUESTED", "CLAIMED", "EXECUTING", "RECONCILING",
                "COMPLETED", "FAILED", "REJECTED", "CANCELLED", "OUTCOME_UNKNOWN", "RECONCILED"), "UNKNOWN"));
        c.put("outcome", in(Set.of("COMPLETED", "PARTIAL", "FAILED", "UNKNOWN")));
        c.put("haOutcome", s -> s.equals("UNKNOWN") || java.util.Arrays.stream(HaPolicyPairing.Outcome.values()).anyMatch(o -> o.name().equals(s)));
        c.put("haReason", s -> s.equals("UNKNOWN") || java.util.Arrays.stream(HaPolicyPairing.Reason.values()).anyMatch(o -> o.name().equals(s)));
        c.put("part", in(Set.of("NAT", "UNKNOWN")));
        c.put("reasonCode", in(com.securityexpert.nexus.ui2.policy.PolicySnapshot.UNKNOWN_PART_REASONS, "UNKNOWN"));
        c.put("natUidProbe", in(com.securityexpert.nexus.ui2.policy.PolicySnapshot.NAT_UID_PROBE_OUTCOMES, "UNKNOWN"));
        // "reason" answers a code, "COLLECTION_FAILED" or "COLLECTION_FAILED: code" and a few step shapes, never free text
        c.put("reason", s -> s.equals("COLLECTION_SKIPPED") || s.equals(PolicyProposal.BUDGET)
                || s.matches("(?:INLINE_LAYER_NAME_MISSING|COLLECTION_PENDING|THROTTLED|VENDOR_NAME_NOT_UNIQUE|COLLECTION_FAILED"
                    + "|FGT_CONFIG_UNBALANCED|FGT_DEFAULTS_UNPROVEN|FGT_UNSUPPORTED_MODE|ASA_UNSUPPORTED_MODE|ASA_NAT_SECTION2_ORDER_UNPROVEN)")
                || s.startsWith("COLLECTION_FAILED: ") || s.contains(" target="));
        c.put("unitFailureCodes", s -> s.matches("[A-Z][A-Z0-9_]{2,60}") || s.startsWith("COLLECTION_FAILED"));
        c.put("kind", in(Set.of("one-time", "recurring", "unknown")));
        c.put("timeStatus", in(Set.of("always", "active", "expired", "upcoming", "unknown")));
        c.put("timeStatusReason", in(Set.of("TIMEZONE_UNKNOWN"), "UNKNOWN"));
        c.put("changeType", in(Set.of("added", "removed", "modified"), "UNKNOWN"));
        c.put("ruleType", in(Set.of("universal", "interzone", "intrazone"), "UNKNOWN"));
        c.put("level", in(Set.of("zero", "low", "medium", "high"), "UNKNOWN"));
        for (String k : List.of("type", "vendor", "action", "syncStatus", "policyKind")) c.put(k, in(enums, "UNKNOWN"));
        c.put("log", in(enums, "all", "utm", "disable", "UNKNOWN").or(s -> s.matches("start=(yes|no|UNKNOWN), end=(yes|no|UNKNOWN)")));
        return c;
    }

    @Test
    void closedVocabularyKeysAnswerOnlyTheirVocabularyOrTheFallback() {
        Map<String, Predicate<String>> closed = closed();
        assertThat(closed.keySet()).containsExactlyInAnyOrderElementsOf(CLOSED_KEYS);
        List<String> hostile = new ArrayList<>();
        Random r = new Random(POOL_SEED);
        for (PlantKind kind : PlantKind.values()) hostile.addAll(pools.get(kind).subList(0, 12));
        hostile.addAll(List.of("Synthetic free text", "x", "UNKNOWN", "any", "../etc", "<script>", "a: b", "target=source-12: HTTP_500",
                "PARTIAL_SNAPSHOT show-domains target=source-1: TIMEOUT", "2026-11-29", "07:30", "Europe/Paris", "nosuchzone"));
        for (int i = 0; i < 60; i++) {
            StringBuilder sb = new StringBuilder();
            int len = 1 + r.nextInt(30);
            for (int j = 0; j < len; j++) sb.append((char) (32 + r.nextInt(95)));
            hostile.add(sb.toString());
        }
        List<String> failures = new ArrayList<>();
        for (Map.Entry<String, Predicate<String>> e : closed.entrySet()) {
            for (String input : hostile) {
                for (Object shape : List.of(input, List.of(input))) {
                    Object out = PolicyPrivacy.mask(shape, e.getKey(), names, ips);
                    for (String s : strings(out)) {
                        String shown = s == null ? "<null>" : s;
                        if (!s.isEmpty() && !e.getValue().test(shown)) failures.add("key=" + e.getKey() + " shape=" + shape.getClass().getSimpleName()
                                + " out-length=" + s.length() + " in-length=" + input.length());
                    }
                }
            }
        }
        assertThat(failures).as(failures.size() + " answers outside the vocabulary: " + failures.subList(0, Math.min(10, failures.size()))).isEmpty();
        // every vocabulary member survives: a vocabulary check that rejects everything proves nothing
        assertThat(PolicyPrivacy.mask("PARTIAL", "verdict", names, ips)).isEqualTo("PARTIAL");
        assertThat(PolicyPrivacy.mask("DENIED", "statReason", names, ips)).isEqualTo("DENIED");
        assertThat(PolicyPrivacy.mask(PolicyHygiene.CLASSES.iterator().next(), "findingClass", names, ips)).isIn(PolicyHygiene.CLASSES);
        assertThat(PolicyPrivacy.mask(PolicyInsights.TYPES.get(0), "insightType", names, ips)).isEqualTo(PolicyInsights.TYPES.get(0));
    }

    private static List<String> strings(Object out) {
        List<String> acc = new ArrayList<>();
        if (out instanceof String s) acc.add(s);
        else if (out instanceof Map<?, ?> m) m.values().forEach(v -> acc.addAll(strings(v)));
        else if (out instanceof Collection<?> c) c.forEach(v -> acc.addAll(strings(v)));
        return acc;
    }

    @Test
    void theKeyedWholesaleKeysAnswerAPseudonymOrAFixedWordNeverTheValue() {
        Pattern token = Pattern.compile("[A-Z][A-Za-z0-9]*(?:-[A-Za-z0-9]+)+|\\[REDACTED_[A-Z_]+]");
        Set<String> words = Set.of("UNKNOWN", "Withheld in AIView", "any", "single", TopologyNamePseudonymizer.GAP);
        List<String> failures = new ArrayList<>();
        for (String key : List.of("memberId", "serial", "ruleName", "policyName", "comment", "sourceName", "containerName",
                "haContext", "changedBy", "from", "to", "source-user", "category", "source", "scopeName", "label-x")) {
            for (PlantKind kind : PlantKind.values()) {
                for (String raw : pools.get(kind).subList(0, 15)) {
                    String out = String.valueOf(PolicyPrivacy.mask(raw, key, names, ips));
                    if (boundary.get(raw).matcher(out).find()) failures.add("key=" + key + " kind=" + kind + " raw survived");
                    else if (!words.contains(out) && !token.matcher(out).matches()) failures.add("key=" + key + " kind=" + kind + " shape of answer unexpected");
                }
            }
        }
        assertThat(failures).as(failures.size() + " findings: " + failures.subList(0, Math.min(10, failures.size()))).isEmpty();
    }

    // ---------------------------------------------------------------------------------------------------------------
    // OBSERVED_ pins: behaviours the oracle documents as they are; each is a question for the Product Owner, not a decision.
    // ---------------------------------------------------------------------------------------------------------------

    private String host(int i) {
        return pools.get(PlantKind.HOST).get(i);
    }

    private String serial(int i) {
        return pools.get(PlantKind.SERIAL).get(i);
    }

    private String masked(Object body) {
        return json(PolicyPrivacy.mask(body, "", names, ips));
    }

    private boolean survives(String json, String raw) {
        return boundary.get(raw).matcher(json).find();
    }

    @Test
    void OBSERVED_aBareNameListUnderAnOpaqueKeyPassesVerbatim() {
        // QUESTION FOR THE PRODUCT OWNER: a list of strings under an opaque-id key (ruleIds, objectIds, refs, members,
        // ...) is returned as it is, because the key promises opaque references. If a mapper ever put a bare hostname
        // there it would reach aiview. The projection cannot tell a reference from a name; we pin today's answer.
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("ruleIds", List.of(host(1)));
        body.put("objectIds", List.of(host(2), serial(1)));
        body.put("refs", List.of(host(3)));
        body.put("members", List.of(host(4)));
        String out = masked(body);
        for (String raw : List.of(host(1), host(2), serial(1), host(3), host(4))) assertThat(survives(out, raw)).isTrue();
        // the same names under a nested map inside the list are masked: only the bare scalar passes
        assertThat(survives(masked(Map.of("refs", List.of(Map.of("name", host(5))))), host(5))).isFalse();
    }

    @Test
    void OBSERVED_orderBeforeAndAfterCarryBareStringsVerbatim() {
        // QUESTION FOR THE PRODUCT OWNER: maskOrder keeps the strings of before / after as "the mapper's opaque hashed
        // references" without checking their shape; a bare name there would pass. Every other key of a section is dropped.
        Map<String, Object> section = new LinkedHashMap<>();
        section.put("sectionId", "s-1");
        section.put("name", host(6));
        section.put("before", List.of(host(7)));
        section.put("after", List.of());
        String out = masked(Map.of("order", List.of(section)));
        assertThat(survives(out, host(7))).isTrue();
        assertThat(survives(out, host(6))).isFalse();
    }

    @Test
    void OBSERVED_mapKeysAreNeverMasked() {
        // QUESTION FOR THE PRODUCT OWNER: PolicyPrivacy projects values; a map key is written as it is (field names of the
        // typed payloads). A map keyed by data would carry its keys to aiview, including the unfamiliar field names of
        // "extras". No payload today is keyed by a name; this pins the behaviour, it does not bless a new payload.
        Map<String, Object> keyed = new LinkedHashMap<>();
        keyed.put(host(8), 1);
        Map<String, Object> extras = new LinkedHashMap<>();
        extras.put(host(9), List.of("free text"));
        String out = masked(Map.of("rows", keyed, "extras", extras));
        assertThat(survives(out, host(8))).isTrue();
        assertThat(survives(out, host(9))).isTrue();
        assertThat(out).contains("Withheld in AIView").doesNotContain("free text");
    }

    @Test
    void OBSERVED_gateShapedTextPassesBecauseTheGateCannotTellANameFromAToken() {
        // QUESTION FOR THE PRODUCT OWNER: these gates return text unchanged by shape only. A serial-like token or a dotless
        // hostname is a valid cursor; an IPv4 literal is a valid lookup address (user-entered by design, the comment says
        // so); "native-type: <token>" and a lower-case "extra:<token>" cell are valid vendor schema tokens. A name of the
        // same shape passes. IPv6 and dotted hostnames do not.
        String dotless = "fw-tango-001";
        assertThat(PolicyPrivacy.mask(serial(2), "nextCursor", names, ips)).isEqualTo(serial(2));
        assertThat(PolicyPrivacy.mask(dotless, "nextCursor", names, ips)).isEqualTo(dotless);
        assertThat(PolicyPrivacy.mask("edge-000.example.invalid", "nextCursor", names, ips)).isEqualTo("");
        assertThat(PolicyPrivacy.mask("192.0.2.15", "querySource", names, ips)).isEqualTo("192.0.2.15");
        assertThat(PolicyPrivacy.mask("198.51.100.0/24", "queryDestination", names, ips)).isEqualTo("198.51.100.0/24");
        assertThat(PolicyPrivacy.mask("2001:db8::7", "querySource", names, ips)).isEqualTo("Withheld in AIView");
        assertThat(PolicyPrivacy.mask("native-type: " + serial(3), "values", names, ips)).isEqualTo("native-type: " + serial(3));
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("blockedRules", 1);
        row.put("partialPrior", true);
        row.put("cell", "extra:" + dotless);
        assertThat(masked(row)).contains("extra:" + dotless);
        // a registered name that is not token-shaped does not pass the same gates
        assertThat(PolicyPrivacy.mask("Block Guest 001", "nextCursor", names, ips)).isEqualTo("");
        assertThat(PolicyPrivacy.mask("native-type: Block Guest 001", "values", names, ips)).isNotEqualTo("native-type: Block Guest 001");
    }

    @Test
    void OBSERVED_extrasReferenceFieldsPassLikeRefs() {
        // QUESTION FOR THE PRODUCT OWNER: extras fields "time", "install-on", "vpn", "content", "inline-layer" and the
        // translated-* fields are masked under the key "refs", i.e. verbatim; a field the mapper fills with a name rather
        // than a reference would pass. Every other extras field answers "Withheld in AIView".
        Map<String, Object> extras = new LinkedHashMap<>();
        extras.put("install-on", List.of(host(10)));
        extras.put("vpn", host(11));
        extras.put("owner-notes", List.of(host(12)));
        extras.put("tag", host(13));
        String out = masked(Map.of("extras", extras));
        assertThat(survives(out, host(10))).isTrue();
        assertThat(survives(out, host(11))).isTrue();
        assertThat(survives(out, host(12))).isFalse();
        assertThat(survives(out, host(13))).isFalse();
    }

    @Test
    void regression_aNameBesideADeviceIdThatIsNotATextIsMaskedWithoutCrashing() {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("deviceId", "d-1");
        body.put("name", List.of(host(14)));
        assertThat(survives(masked(body), host(14))).isFalse();
        Map<String, Object> number = new LinkedHashMap<>();
        number.put("deviceId", "d-1");
        number.put("name", 7);
        assertThat(masked(number)).contains("7");
    }
}
