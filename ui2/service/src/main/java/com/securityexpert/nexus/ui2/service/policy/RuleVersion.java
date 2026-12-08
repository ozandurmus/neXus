package com.securityexpert.nexus.ui2.service.policy;

import com.securityexpert.nexus.ui2.policy.PolicySchedule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Cell;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.PolicyObject;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Section;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

/**
 * Pure rule-version pin ({@code ruleHash}, {@code objectsHash}, {@code hashVersion = 1}) shared by Policy Insights
 * Part R ({@code POLICY_INSIGHTS_ACTIONABLE_DESIGN_2026_12_07.md} §2.4.2, §2.6.1, §4.1 row R-1, FROZEN) and Rule
 * Recertification ({@code RULE_RECERTIFICATION_CONTRACT.md} §5.2, step 1) for Check Point ({@code CP}) and Palo Alto
 * ({@code PAN}) rules.
 *
 * <ul>
 *   <li><b>{@code ruleHash}</b>: SHA-256 over the canonical JSON of the rule's security-relevant fields: enabled state,
 *       action, {@code source}/{@code destination}/{@code service}/{@code application} object-id references with their
 *       negation flags, {@code from} and {@code to} zones (plus PAN {@code rule-type}), {@code install-on} / Panorama
 *       targets ({@code target/negate}, {@code target-selectors}, {@code target-vsys}, {@code target-tags},
 *       {@code target-unrecognized}), users ({@code source-user}; CP access roles travel as cell object references),
 *       time and schedule references ({@code time}, {@code time-uncollected}, {@code schedule}), {@code vpn},
 *       {@code content} (plus PAN {@code category} and {@code profile-setting/*}), {@code inline-layer} reference, and
 *       the section or layer the rule belongs to ({@code section.source}, {@code section.name},
 *       {@code section.parentRuleId}, {@code layer-name}). Excluded per §5.2: rule number and position (including a
 *       Check Point {@code section.id} shift when rule #1 of the section changes, matching V120/V150), rule name,
 *       comment, hit counts, last-modified fields ({@code last-modified}, {@code last-modifier}), logging settings
 *       ({@code Rule.log}, {@code log-setting}, {@code track-*}), and administrative Panorama {@code tag}.</li>
 *   <li><b>{@code objectsHash}</b>: SHA-256 over the canonical JSON of the stored {@link PolicyObject} definitions
 *       reachable from the rule's cells and object-reference fields, expanding groups (and Check Point
 *       {@code group-with-exclusion} {@code include:}/{@code except:} operands and {@code access-role}
 *       {@code networks:} references) recursively by opaque id under the engine's depth ({@link #MAX_OBJECT_DEPTH})
 *       and cycle limits. An object absent from {@code snapshot.objects()} hashes deterministically as a
 *       {@code "missing <id>"} marker; any cycle or depth &gt; {@link #MAX_OBJECT_DEPTH} yields {@link #UNKNOWN}.</li>
 * </ul>
 */
public record RuleVersion(String ruleHash, String objectsHash, int hashVersion) {

    public static final int HASH_VERSION = 1;
    public static final String UNKNOWN = "UNKNOWN";
    public static final Set<String> VENDORS = Set.of("CP", "PAN");
    /** Matches {@code PolicyNormalization} / {@code PolicyRuleMetrics} / mapper object traversal depth bound (32). */
    public static final int MAX_OBJECT_DEPTH = 32;

    private static final String PROFILE_PREFIX = "profile-setting/";
    private static final String TRACK_PREFIX = "track-";

    /** Extras handled explicitly in dedicated canonical JSON slots of {@code ruleHash}. */
    private static final Set<String> HANDLED_EXTRAS = Set.of(
            "layer-name", "from", "to", "rule-type",
            "install-on", "target/negate", "target-selectors", "target-vsys", "target-tags", "target-unrecognized",
            "source-user", "time", "time-uncollected", "schedule", "vpn", "content", "category", "inline-layer");

    /** Non-semantic / excluded extras per §5.2 (last-modified fields, logging settings, inert UI tags). */
    private static final Set<String> EXCLUDED_EXTRAS = Set.of(
            "last-modified", "last-modifier", "log-setting", "tag");

    /** Rule extras whose values are opaque {@link PolicyObject} identifiers in {@code snapshot.objects()}. */
    private static final List<String> OBJECT_REF_EXTRAS = List.of(
            "time", "schedule", "install-on", "vpn", "content");

    public RuleVersion {
        if (ruleHash == null || !ruleHash.matches("[0-9a-f]{64}")) {
            throw new IllegalArgumentException("INVALID_RULE_HASH");
        }
        if (objectsHash == null || (!UNKNOWN.equals(objectsHash) && !objectsHash.matches("[0-9a-f]{64}"))) {
            throw new IllegalArgumentException("INVALID_OBJECTS_HASH");
        }
        if (hashVersion < 1) {
            throw new IllegalArgumentException("INVALID_HASH_VERSION");
        }
    }

    public boolean objectsHashUnknown() {
        return UNKNOWN.equals(objectsHash);
    }

    /** Defensive 32-byte SHA-256 digest of {@link #ruleHash} for {@code BYTEA} storage. */
    public byte[] ruleHashBytes() {
        return HexFormat.of().parseHex(ruleHash);
    }

    /** Defensive 32-byte SHA-256 digest of {@link #objectsHash}, or {@code null} when {@link #objectsHashUnknown()}. */
    public byte[] objectsHashBytes() {
        return objectsHashUnknown() ? null : HexFormat.of().parseHex(objectsHash);
    }

    /**
     * Computes {@code (ruleHash, objectsHash, hashVersion = 1)} for {@code rule} inside {@code snapshot}. Locates the
     * rule's enclosing {@link Section} first by reference identity and then by unique {@link Rule#id()}.
     */
    public static RuleVersion compute(PolicySnapshot snapshot, Rule rule) {
        Objects.requireNonNull(snapshot, "snapshot");
        Objects.requireNonNull(rule, "rule");
        Section enclosing = findSection(snapshot, rule);
        return compute(snapshot, enclosing, rule);
    }

    /** Computes {@code (ruleHash, objectsHash, hashVersion = 1)} for {@code rule} inside {@code section} of {@code snapshot}. */
    public static RuleVersion compute(PolicySnapshot snapshot, Section section, Rule rule) {
        Objects.requireNonNull(snapshot, "snapshot");
        Objects.requireNonNull(section, "section");
        Objects.requireNonNull(rule, "rule");
        if (snapshot.metadata() == null || !VENDORS.contains(snapshot.metadata().vendor())) {
            throw new IllegalArgumentException("UNSUPPORTED_VENDOR_FOR_RULE_VERSION");
        }
        String vendor = snapshot.metadata().vendor();
        String ruleDigest = sha256(ruleCanonicalJson(vendor, section, rule));
        String objectsJson = objectsCanonicalJson(snapshot, rule);
        String objectsDigest = objectsJson == null ? UNKNOWN : sha256(objectsJson);
        return new RuleVersion(ruleDigest, objectsDigest, HASH_VERSION);
    }

    private static Section findSection(PolicySnapshot snapshot, Rule target) {
        for (Section section : snapshot.sections()) {
            for (Rule candidate : section.rules()) {
                if (candidate == target) {
                    return section;
                }
            }
        }
        Section matched = null;
        for (Section section : snapshot.sections()) {
            for (Rule candidate : section.rules()) {
                if (Objects.equals(candidate.id(), target.id())) {
                    if (matched != null && matched != section) {
                        throw new IllegalArgumentException("RULE_AMBIGUOUS_IN_SNAPSHOT");
                    }
                    matched = section;
                }
            }
        }
        if (matched == null) {
            throw new IllegalArgumentException("RULE_NOT_FOUND_IN_SNAPSHOT");
        }
        return matched;
    }

    static String ruleCanonicalJson(String vendor, Section section, Rule rule) {
        Map<String, List<String>> extras = rule.extras();
        StringBuilder out = new StringBuilder(512);
        out.append("{\"hashVersion\":").append(HASH_VERSION);
        out.append(",\"vendor\":"); string(out, vendor);
        out.append(",\"section\":{\"source\":"); nullable(out, section.source());
        out.append(",\"name\":"); nullable(out, section.name());
        out.append(",\"parentRuleId\":"); nullable(out, section.parentRuleId());
        out.append(",\"layerName\":"); strings(out, extras.getOrDefault("layer-name", List.of()));
        out.append('}');
        out.append(",\"enabled\":"); boolOrNull(out, rule.enabled());
        out.append(",\"action\":"); nullable(out, rule.action());
        out.append(",\"source\":"); cell(out, rule.source());
        out.append(",\"destination\":"); cell(out, rule.destination());
        out.append(",\"service\":"); cell(out, rule.service());
        out.append(",\"application\":"); cell(out, rule.application());
        out.append(",\"from\":"); strings(out, sorted(extras.getOrDefault("from", List.of())));
        out.append(",\"to\":"); strings(out, sorted(extras.getOrDefault("to", List.of())));
        out.append(",\"ruleType\":"); strings(out, extras.getOrDefault("rule-type", List.of()));
        out.append(",\"targets\":{\"installOn\":"); strings(out, sorted(extras.getOrDefault("install-on", List.of())));
        out.append(",\"negate\":"); strings(out, extras.getOrDefault("target/negate", List.of()));
        out.append(",\"selectors\":"); strings(out, sorted(extras.getOrDefault("target-selectors", List.of())));
        out.append(",\"vsys\":"); strings(out, sorted(extras.getOrDefault("target-vsys", List.of())));
        out.append(",\"tags\":"); strings(out, sorted(extras.getOrDefault("target-tags", List.of())));
        out.append(",\"unrecognized\":"); strings(out, sorted(extras.getOrDefault("target-unrecognized", List.of())));
        out.append('}');
        out.append(",\"users\":"); strings(out, sorted(extras.getOrDefault("source-user", List.of())));
        out.append(",\"timeAndSchedule\":{\"time\":"); strings(out, sorted(extras.getOrDefault("time", List.of())));
        out.append(",\"timeUncollected\":"); strings(out, extras.getOrDefault("time-uncollected", List.of()));
        out.append(",\"schedule\":"); strings(out, sorted(extras.getOrDefault("schedule", List.of())));
        out.append('}');
        out.append(",\"vpn\":"); strings(out, sorted(extras.getOrDefault("vpn", List.of())));
        out.append(",\"content\":{\"content\":"); strings(out, sorted(extras.getOrDefault("content", List.of())));
        out.append(",\"category\":"); strings(out, sorted(extras.getOrDefault("category", List.of())));
        out.append(",\"profiles\":{");
        Map<String, List<String>> profiles = new TreeMap<>();
        Map<String, List<String>> otherConstraints = new TreeMap<>();
        for (Map.Entry<String, List<String>> entry : extras.entrySet()) {
            String key = entry.getKey();
            if (key.startsWith(PROFILE_PREFIX)) {
                profiles.put(key, sorted(entry.getValue()));
            } else if (!HANDLED_EXTRAS.contains(key) && !EXCLUDED_EXTRAS.contains(key) && !key.startsWith(TRACK_PREFIX)) {
                otherConstraints.put(key, entry.getValue());
            }
        }
        appendStringListMap(out, profiles);
        out.append("}}");
        out.append(",\"inlineLayer\":"); strings(out, extras.getOrDefault("inline-layer", List.of()));
        if (!otherConstraints.isEmpty()) {
            out.append(",\"otherExtras\":{");
            appendStringListMap(out, otherConstraints);
            out.append('}');
        }
        return out.append('}').toString();
    }

    /**
     * Canonical JSON of every object reachable from the rule's cells and object-reference fields, or {@code null} when
     * a cycle or depth &gt; {@link #MAX_OBJECT_DEPTH} makes {@code objectsHash} {@link #UNKNOWN}.
     */
    static String objectsCanonicalJson(PolicySnapshot snapshot, Rule rule) {
        List<String> roots = new ArrayList<>();
        for (Cell c : List.of(rule.source(), rule.destination(), rule.service(), rule.application())) {
            if (c != null) {
                roots.addAll(c.refs());
            }
        }
        for (String key : OBJECT_REF_EXTRAS) {
            roots.addAll(rule.extras().getOrDefault(key, List.of()));
        }

        Set<String> reachable = new TreeSet<>();
        Set<String> visiting = new HashSet<>();
        Map<String, Integer> memoHeight = new HashMap<>();
        Map<String, PolicyObject> objects = snapshot.objects();
        for (String root : roots) {
            if (walkObject(root, objects, visiting, memoHeight, reachable) < 0) {
                return null;
            }
        }

        StringBuilder out = new StringBuilder(128 + reachable.size() * 128);
        out.append("{\"hashVersion\":").append(HASH_VERSION).append(",\"objects\":[");
        boolean first = true;
        for (String id : reachable) {
            if (!first) {
                out.append(',');
            }
            first = false;
            PolicyObject obj = objects.get(id);
            if (obj == null) {
                out.append("{\"id\":"); string(out, id);
                out.append(",\"missing\":"); string(out, "missing " + id);
                out.append('}');
            } else {
                out.append("{\"id\":"); string(out, obj.id());
                out.append(",\"name\":"); nullable(out, obj.name());
                out.append(",\"type\":"); nullable(out, obj.type());
                out.append(",\"status\":"); nullable(out, obj.status());
                out.append(",\"members\":"); strings(out, sorted(obj.members()));
                out.append(",\"values\":"); strings(out, sorted(obj.values()));
                out.append(",\"schedule\":"); schedule(out, obj.schedule());
                out.append('}');
            }
        }
        return out.append("]}").toString();
    }

    /**
     * DFS with cycle check and memoized subtree height so diamond DAGs stay {@code O(V + E)} while enforcing the exact
     * path depth ceiling ({@code path.size() <= MAX_OBJECT_DEPTH}). Returns subtree height (&gt;= 1), or {@code -1} on
     * any cycle or depth-limit violation.
     */
    private static int walkObject(String id, Map<String, PolicyObject> objects, Set<String> visiting,
            Map<String, Integer> memoHeight, Set<String> reachable) {
        if (id == null || visiting.contains(id)) {
            return -1;
        }
        Integer cachedHeight = memoHeight.get(id);
        if (cachedHeight != null) {
            return visiting.size() + cachedHeight > MAX_OBJECT_DEPTH ? -1 : cachedHeight;
        }
        if (visiting.size() + 1 > MAX_OBJECT_DEPTH) {
            return -1;
        }
        reachable.add(id);
        PolicyObject obj = objects.get(id);
        if (obj == null) {
            memoHeight.put(id, 1);
            return 1;
        }
        visiting.add(id);
        int maxChild = 0;
        for (String child : childRefs(obj)) {
            int h = walkObject(child, objects, visiting, memoHeight, reachable);
            if (h < 0) {
                visiting.remove(id);
                return -1;
            }
            if (h > maxChild) {
                maxChild = h;
            }
        }
        visiting.remove(id);
        int height = 1 + maxChild;
        memoHeight.put(id, height);
        return height;
    }

    /** Direct member ids plus embedded Check Point operand references ({@code group-with-exclusion}, {@code access-role}). */
    private static List<String> childRefs(PolicyObject obj) {
        List<String> children = new ArrayList<>(obj.members());
        if ("group".equals(obj.type())) {
            for (String v : obj.values()) {
                if (v.startsWith("include: ")) {
                    children.add(v.substring("include: ".length()));
                } else if (v.startsWith("except: ")) {
                    children.add(v.substring("except: ".length()));
                }
            }
        } else if ("access-role".equals(obj.type())) {
            for (String v : obj.values()) {
                if (v.startsWith("networks: ") && !"networks: any".equals(v)) {
                    children.add(v.substring("networks: ".length()));
                }
            }
        }
        return children;
    }

    private static void cell(StringBuilder out, Cell cell) {
        if (cell == null) {
            out.append("{\"negated\":false,\"refs\":[]}");
            return;
        }
        out.append("{\"negated\":").append(cell.negated()).append(",\"refs\":");
        strings(out, sorted(cell.refs()));
        out.append('}');
    }

    private static void schedule(StringBuilder out, PolicySchedule schedule) {
        if (schedule == null) {
            out.append("null");
            return;
        }
        out.append("{\"kind\":"); nullable(out, schedule.kind());
        out.append(",\"start\":"); nullable(out, schedule.start());
        out.append(",\"end\":"); nullable(out, schedule.end());
        // The zone is evidence about the device (read from its stored configuration, and for Check Point stamped on at request time),
        // not part of the rule's identity: it is always written in the form every stored schedule was hashed in before zones were
        // read ("UTC", not known), so a rule version never depends on whether a zone has been loaded yet.
        out.append(",\"timezone\":\"UTC\",\"timezoneKnown\":false");
        out.append(",\"windows\":[");
        List<PolicySchedule.Window> windows = schedule.windows();
        for (int i = 0; i < windows.size(); i++) {
            PolicySchedule.Window w = windows.get(i);
            if (i > 0) {
                out.append(',');
            }
            out.append("{\"days\":"); ints(out, w.days());
            out.append(",\"monthDays\":"); ints(out, w.monthDays());
            out.append(",\"months\":"); ints(out, w.months());
            out.append(",\"start\":"); nullable(out, w.start());
            out.append(",\"end\":"); nullable(out, w.end());
            out.append('}');
        }
        out.append("]}");
    }

    private static void appendStringListMap(StringBuilder out, Map<String, List<String>> map) {
        boolean first = true;
        for (Map.Entry<String, List<String>> e : map.entrySet()) {
            if (!first) {
                out.append(',');
            }
            first = false;
            string(out, e.getKey());
            out.append(':');
            strings(out, e.getValue());
        }
    }

    private static List<String> sorted(List<String> values) {
        return values.size() <= 1 ? values : values.stream().sorted().toList();
    }

    private static void boolOrNull(StringBuilder out, Boolean value) {
        out.append(value == null ? "null" : value.booleanValue());
    }

    private static void nullable(StringBuilder out, String value) {
        if (value == null) {
            out.append("null");
        } else {
            string(out, value);
        }
    }

    private static void ints(StringBuilder out, List<Integer> values) {
        out.append('[');
        for (int i = 0; i < values.size(); i++) {
            if (i > 0) {
                out.append(',');
            }
            Integer v = values.get(i);
            out.append(v == null ? "null" : v.intValue());
        }
        out.append(']');
    }

    private static void strings(StringBuilder out, List<String> values) {
        out.append('[');
        for (int i = 0; i < values.size(); i++) {
            if (i > 0) {
                out.append(',');
            }
            nullable(out, values.get(i));
        }
        out.append(']');
    }

    private static void string(StringBuilder out, String value) {
        out.append('"');
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            switch (c) {
                case '"' -> out.append("\\\"");
                case '\\' -> out.append("\\\\");
                case '\b' -> out.append("\\b");
                case '\f' -> out.append("\\f");
                case '\n' -> out.append("\\n");
                case '\r' -> out.append("\\r");
                case '\t' -> out.append("\\t");
                default -> {
                    if (c < 0x20) {
                        out.append(String.format("\\u%04x", (int) c));
                    } else {
                        out.append(c);
                    }
                }
            }
        }
        out.append('"');
    }

    private static String sha256(String canonicalJson) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(canonicalJson.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest);
        } catch (NoSuchAlgorithmException impossible) {
            throw new IllegalStateException(impossible);
        }
    }
}
