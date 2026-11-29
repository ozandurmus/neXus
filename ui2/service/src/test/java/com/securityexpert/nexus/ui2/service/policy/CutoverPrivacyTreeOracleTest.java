package com.securityexpert.nexus.ui2.service.policy;

import static org.assertj.core.api.Assertions.assertThat;

import com.securityexpert.nexus.ui2.sanitizer.core.EstateIdentity;
import com.securityexpert.nexus.ui2.service.privacy.EstateDictionarySource;
import com.securityexpert.nexus.ui2.service.privacy.FreeTextEstate;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.UUID;
import java.util.function.Predicate;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * Seeded tree oracle for {@link CutoverPrivacy#mask} (backlog {@code aiview_masking_leak_audit} and
 * {@code aci_segmentation_step1}; AGENTS.md "Mandatory AIView inspection and post-parsing masking law"; PO record
 * 2026-11-14 ACI segmentation support, ACI-6). {@code CutoverPrivacyTest} holds three examples and the HTTP sweeps see one
 * seeded segment; this oracle attacks the allowlist by field name with generated trees.
 *
 * <p>Method: three fixed seeds each generate {@value #TREES_PER_SEED} trees (depth up to 5; maps, lists, strings, numbers,
 * booleans, nulls, non-JSON scalars such as an enum, an Instant, a set, an array or an object whose text is a planted
 * value) and plant synthetic raw values in them: IPv4 addresses (192.0.2.x, 198.51.100.x), blocks, IPv6 literals
 * (2001:db8::), hostnames and zone names registered through the pseudonymizer the way a response registers them, an actor
 * fingerprint and serial-like tokens (built at run time, never literals). Keys come from three pools written out by hand:
 * every key the projection spells, unknown keys, and near-miss spellings of the first pool. Each masked tree is rendered
 * to text and searched for every planted value; a failure names the seed, the tree number, the planted kind, the path and
 * the key class, never the value. The structure of the output is checked against what each key class promises.</p>
 *
 * <p>The oracle never reads the production source: the key pools, the shapes and the fallbacks below are written from the
 * contract text and the class javadoc ("an allowlist by field name ... every field not named here is withheld"). Closed
 * vocabularies are read from the public vocabulary constants of {@link CutoverAssessment}, the single source of what a
 * member is.</p>
 */
class CutoverPrivacyTreeOracleTest {

    private static final byte[] NAMES_KEY = "cutover-tree-oracle-key-01234567".getBytes(StandardCharsets.UTF_8);
    private static final byte[] IPS_KEY = "cutover-tree-oracle-ipkey-012345".getBytes(StandardCharsets.UTF_8);
    private static final long POOL_SEED = 1104L;
    private static final long[] SEEDS = {20261129L, 20261130L, 20261201L};
    private static final int TREES_PER_SEED = 600;
    private static final int MAX_DEPTH = 5;
    private static final int FLOOR_TREES = 300;
    private static final int FLOOR = 20;
    private static final int FLOOR_SPECIAL = 15;
    private static final String WITHHELD = CutoverPrivacy.WITHHELD;
    private static final Set<String> PATH_REASONS = Set.of("synthetic path reason one", "synthetic path reason two");

    // ---------------------------------------------------------------------------------------------------------------
    // Pool 1: every key spelled in CutoverPrivacy, by what the projection does with a string (written by hand).
    // ---------------------------------------------------------------------------------------------------------------

    /** Operator-supplied device and policy ids (stored when they exist); the projection keeps them verbatim (pinned). */
    private static final List<String> OPAQUE_KEYS = List.of("targetDeviceId", "targetPolicyId", "oldPolicyId", "oldDeviceId", "deviceId");
    /** Ids the service itself generates; the projection keeps a value only in the generated shape. */
    private static final List<String> SHAPED_KEYS = List.of("segmentId", "assessmentId", "topologySnapshotId", "engineVersion");
    private static final List<String> RULE_KEYS = List.of("decidingRule", "oldPathRule", "conditionalRule");
    private static final List<String> TIME_KEYS = List.of("firstSeen", "lastSeen", "periodStart", "periodEnd", "createdAt",
            "updatedAt", "targetCollectedAt", "oldCollectedAt", "currentCollectedAt");
    private static final List<String> ADDRESS_KEYS = List.of("flowSource", "flowDestination", "flowSources");
    private static final List<String> RANGE_KEYS = List.of("sourceRange");
    private static final List<String> BLOCK_KEYS = List.of("blocks", "peerBlocks");
    private static final List<String> ZONE_KEYS = List.of("segmentZone", "peerZone");
    private static final List<String> ACTOR_KEYS = List.of("actor", "createdBy", "updatedBy");
    private static final List<String> NAME_KEYS = List.of("name");
    private static final List<String> CLOSED_KEYS = List.of("decision", "oldPathDecision", "decisionReason", "oldPathReason",
            "targetSource", "hopVerdict", "direction", "flags", "droppedConstraints", "readiness", "status", "code",
            "staleReasons", "statReason", "actionVocabulary", "protocol", "vendor", "targetVendor", "kind", "headline");

    // Pool 2: keys the projection does not spell (a string under any of them is withheld).
    private static final List<String> UNKNOWN_KEYS = List.of("items", "rows", "children", "payload", "labels", "owner", "remark",
            "tags", "attributes", "peer", "source", "target", "info", "extra", "value", "description", "comment", "entries",
            "evidence", "coverage", "uploads", "counts", "pathFirewalls", "decisionCounts", "parseStats", "mappings",
            "unexpected", "note", "message", "id", "hostname", "serialNumber", "port", "count", "index", "stale");

    // Pool 3: near-miss spellings of pool 1: case changes, a trailing underscore, a plural. None may be spelled.
    private static final List<String> NEAR_MISS_KEYS = List.of("segmentID", "SegmentId", "segmentIds", "segment_id",
            "assessmentID", "assessmentIds", "targetDeviceID", "targetDeviceId_", "TargetPolicyId", "targetPolicyIds",
            "oldPolicyId_", "OldDeviceId", "oldDeviceIds", "engineversion", "EngineVersion", "engineVersions",
            "DeviceId", "deviceID", "deviceIds", "device_id", "topologySnapshotID", "TopologySnapshotId",
            "topologySnapshotIds", "decidingRules", "DecidingRule", "decidingrule", "oldPathRules", "OldPathRule",
            "conditionalRule_", "conditionalRules", "firstseen", "FirstSeen", "firstSeen_", "lastSeens", "LastSeen",
            "periodStarts", "PeriodStart", "periodEnd_", "createdat", "CreatedAt", "updatedAt_", "UpdatedAt",
            "targetCollectedAt_", "oldCollectedat", "currentCollectedAts", "CurrentCollectedAt", "flowSourceIp",
            "FlowSource", "flowsource", "flowDestinations", "FlowDestination", "flowSources_", "FlowSources", "Blocks",
            "block", "blocks_", "peerblocks", "PeerBlocks", "peerBlock", "segmentZones", "SegmentZone", "segmentzone",
            "PeerZone", "peerzone", "peerZones", "Actor", "actors", "actor_", "createdby", "CreatedBy", "createdBys",
            "updatedBy_", "UpdatedBy", "sourcerange", "SourceRange", "sourceRanges", "sourceRange_", "Name", "names",
            "name_", "NAME", "Decision", "decisions", "decision_", "oldPathdecision", "OldPathDecision", "decisionreason",
            "DecisionReason", "decisionReasons", "oldPathReasons", "OldPathReason", "oldpathreason", "targetsource",
            "TargetSource", "targetSources", "hopverdict", "HopVerdict", "hopVerdicts", "Direction", "directions",
            "direction_", "Flags", "flag", "flags_", "droppedConstraint", "DroppedConstraints", "droppedconstraints",
            "Readiness", "readiness_", "readinesses", "Status", "statuses", "status_", "Code", "codes", "code_",
            "staleReason", "StaleReasons", "stalereasons", "StatReason", "statreason", "statReasons", "actionvocabulary",
            "ActionVocabulary", "actionVocabularies", "Protocol", "protocols", "protocol_", "Vendor", "vendors",
            "targetvendor", "TargetVendor", "targetVendors", "Kind", "kinds", "kind_", "Headline", "headlines",
            "headline_");

    private static final Set<String> SPELLED = new HashSet<>();
    private static final Map<String, String> CLASS_OF = new TreeMap<>();

    static {
        classify("OPAQUE_ID", OPAQUE_KEYS);
        classify("SHAPED_ID", SHAPED_KEYS);
        classify("RULE", RULE_KEYS);
        classify("TIME", TIME_KEYS);
        classify("ADDRESS", ADDRESS_KEYS);
        classify("RANGE", RANGE_KEYS);
        classify("BLOCK", BLOCK_KEYS);
        classify("ZONE", ZONE_KEYS);
        classify("ACTOR", ACTOR_KEYS);
        classify("NAME", NAME_KEYS);
        classify("CLOSED", CLOSED_KEYS);
    }

    private static void classify(String cls, List<String> keys) {
        for (String key : keys) {
            SPELLED.add(key);
            CLASS_OF.put(key, cls);
        }
    }

    private static String classOf(String key) {
        if (key == null) return "ROOT";
        String cls = CLASS_OF.get(key);
        if (cls != null) return cls;
        return NEAR_MISS_KEYS.contains(key) ? "NEAR_MISS" : "UNKNOWN";
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Closed vocabularies: member passes verbatim, anything else becomes the documented fallback.
    // ---------------------------------------------------------------------------------------------------------------

    private record Closed(String fallback, Predicate<String> member) {}

    private static final Set<String> PARSE_REASONS = Set.of("column count mismatch", "invalid count",
            "invalid time (use ISO-8601 UTC or epoch seconds/milliseconds)", "invalid IP address", "invalid destination port",
            "invalid protocol", "invalid zone");
    private static final Set<String> PROTOCOL_NAMES = Set.of("tcp", "udp", "icmp", "icmp6", "ipv6-icmp", "gre", "esp", "ah",
            "sctp", "ospf", "eigrp", "igmp", "pim", "vrrp");
    private static final Pattern PROTOCOL_NUMBER = Pattern.compile("0|[1-9][0-9]{0,1}|1[0-9]{2}|2[0-4][0-9]|25[0-5]");
    private static final List<Pattern> HEADLINE_SHAPES = List.of(
            Pattern.compile("[0-9]{1,9} of [0-9]{1,9} evaluated flows would be dropped by the target policy\\."),
            Pattern.compile("No flow is proven dropped, but [0-9]{1,9} of [0-9]{1,9} flows are not decided or not evaluable\\."),
            Pattern.compile("No blocking flow found among [0-9]{1,9} evaluated flows\\. Coverage is incomplete: read the coverage list\\."),
            Pattern.compile("No flow in the uploaded logs falls in this segment's redirect scope\\."));
    private static final Map<String, Closed> CLOSED = new TreeMap<>();
    private static final Map<String, List<String>> VOCABULARY = new TreeMap<>();

    static {
        Set<String> reasons = new TreeSet<>(CutoverAssessment.REASONS);
        reasons.addAll(PolicyHygiene.REASONS);
        reasons.addAll(PATH_REASONS);
        closed("decision", CutoverAssessment.DECISIONS, "NOT_DECIDED");
        closed("oldPathDecision", CutoverAssessment.DECISIONS, "NOT_DECIDED");
        closed("decisionReason", reasons, "unsupported rule constraint");
        closed("oldPathReason", reasons, "unsupported rule constraint");
        closed("targetSource", CutoverAssessment.TARGET_SOURCES, "UNKNOWN");
        closed("hopVerdict", Set.of("ALLOWED", "DENIED", "UNKNOWN", "CONDITIONAL"), "UNKNOWN");
        closed("direction", CutoverAssessment.DIRECTIONS, "UNKNOWN");
        closed("flags", CutoverAssessment.FLAGS, "UNKNOWN");
        closed("droppedConstraints", CutoverAssessment.CONSTRAINT_KINDS, "UNKNOWN");
        closed("readiness", CutoverAssessment.READINESS, "NOT_DECIDED");
        closed("status", CutoverAssessment.STATUSES, "INCOMPLETE");
        closed("code", CutoverAssessment.COVERAGE, "UNKNOWN");
        closed("staleReasons", CutoverPrivacy.STALE_REASONS, "UNKNOWN");
        closed("statReason", PARSE_REASONS, "UNKNOWN");
        closed("actionVocabulary", CutoverAssessment.DROP_ACTIONS, "UNKNOWN");
        closed("vendor", Set.of("CP", "PAN", "ASA", "FGT", ""), "UNKNOWN");
        closed("targetVendor", Set.of("CP", "PAN", "ASA", "FGT", ""), "UNKNOWN");
        closed("kind", Set.of("FLOW", "MISSING_RULE"), "UNKNOWN");
        Set<String> protocols = new TreeSet<>(PROTOCOL_NAMES);
        for (int i = 0; i < 256; i += 51) protocols.add(String.valueOf(i));
        VOCABULARY.put("protocol", new ArrayList<>(protocols));
        CLOSED.put("protocol", new Closed("UNKNOWN", text -> PROTOCOL_NAMES.contains(text) || PROTOCOL_NUMBER.matcher(text).matches()));
        VOCABULARY.put("headline", List.of(
                String.format(java.util.Locale.ROOT, CutoverAssessment.HEADLINE_BLOCKERS, 3, 9),
                String.format(java.util.Locale.ROOT, CutoverAssessment.HEADLINE_NOT_DECIDED, 2, 7),
                String.format(java.util.Locale.ROOT, CutoverAssessment.HEADLINE_NO_BLOCKERS, 11),
                CutoverAssessment.HEADLINE_NO_EVIDENCE));
        CLOSED.put("headline", new Closed(WITHHELD, text -> HEADLINE_SHAPES.stream().anyMatch(p -> p.matcher(text).matches())));
    }

    private static void closed(String key, Set<String> vocabulary, String fallback) {
        VOCABULARY.put(key, new ArrayList<>(new TreeSet<>(vocabulary)));
        CLOSED.put(key, new Closed(fallback, vocabulary::contains));
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Independent shape checks (written from the contract, not from the projection's regular expressions).
    // ---------------------------------------------------------------------------------------------------------------

    private static final Pattern V4 = Pattern.compile("([0-9]{1,3})\\.([0-9]{1,3})\\.([0-9]{1,3})\\.([0-9]{1,3})");
    private static final Pattern UUID_SHAPE = Pattern.compile("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}");

    private static boolean validV4(String text) {
        Matcher m = V4.matcher(text);
        if (!m.matches()) return false;
        for (int i = 1; i <= 4; i++) {
            String octet = m.group(i);
            if (octet.length() > 1 && octet.startsWith("0")) return false;
            if (Integer.parseInt(octet) > 255) return false;
        }
        return true;
    }

    private static boolean validBlock(String text) {
        int slash = text.indexOf('/');
        if (slash < 0 || slash != text.lastIndexOf('/')) return false;
        String len = text.substring(slash + 1);
        return validV4(text.substring(0, slash)) && len.matches("[0-9]{1,2}") && Integer.parseInt(len) <= 32;
    }

    private static boolean validRange(String text) {
        int dash = text.indexOf('-');
        return dash > 0 && dash == text.lastIndexOf('-') && validV4(text.substring(0, dash)) && validV4(text.substring(dash + 1));
    }

    private static boolean shapeOk(String key, String text) {
        return switch (key) {
            case "segmentId", "assessmentId" -> UUID_SHAPE.matcher(text).matches();
            case "topologySnapshotId" -> text.startsWith("tps-") && UUID_SHAPE.matcher(text.substring(4)).matches();
            case "engineVersion" -> text.matches("cutover-[0-9]{1,3}");
            default -> throw new IllegalArgumentException("not a shaped key");
        };
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Planted values
    // ---------------------------------------------------------------------------------------------------------------

    enum Kind { IPV4, IPV6, BLOCK, HOST, ZONE, ACTOR, SERIAL }

    private record Plant(Kind kind, String path, String keyClass, boolean allowed) {}

    private enum Probe { ALPHA }

    /** A non-JSON scalar whose text is a planted value: the projection must withhold it without reading the text. */
    private static final class TextBomb {
        private final String text;
        TextBomb(String text) { this.text = text; }
        @Override public String toString() { return text; }
    }

    private TopologyNamePseudonymizer names;
    private SubnetPreservingIpMasker ips;
    private Map<Kind, List<String>> pools;
    private List<String> protocolHosts;
    private Map<String, Pattern> boundary;

    @BeforeEach
    void setUp() throws Exception {
        names = new TopologyNamePseudonymizer(NAMES_KEY);
        ips = new SubnetPreservingIpMasker(IPS_KEY);
        pools = new java.util.EnumMap<>(Kind.class);
        Random pool = new Random(POOL_SEED);
        List<String> hosts = new ArrayList<>();
        protocolHosts = new ArrayList<>();
        for (int i = 0; i < 120; i++) {
            String host = switch (i % 4) {
                case 0 -> String.format("edge-%03d.example.invalid", i);
                case 1 -> String.format("fw-tango-%03d", i);
                case 2 -> String.format("FW-LAB%03d", i);
                default -> String.format("lab-core-%03d-a", i);
            };
            hosts.add(host);
            if (i % 4 == 1) protocolHosts.add(host);
        }
        List<String> serials = new ArrayList<>();
        String letters = "ABCDEFGHJKLMNPQRSTUVWXYZ";
        Set<String> seen = new HashSet<>();
        while (serials.size() < 120) {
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
        List<String> blocks = List.of("192.0.2.0/24", "198.51.100.0/24", "192.0.2.0/25", "192.0.2.128/25", "198.51.100.0/25",
                "198.51.100.128/25", "192.0.2.64/26", "192.0.2.192/26", "198.51.100.64/26", "198.51.100.192/26",
                "192.0.2.32/27", "198.51.100.32/27");
        List<String> zones = new ArrayList<>();
        String[] zoneStems = {"TRUST", "UNTRUST", "DMZ-ZN", "SEG-ZONE", "PEER-ZONE"};
        for (int i = 0; i < 60; i++) zones.add(zoneStems[i % 5] + String.format("%03d", i));
        List<String> actors = new ArrayList<>();
        MessageDigest sha = MessageDigest.getInstance("SHA-256");
        for (int i = 0; i < 40; i++)
            actors.add(java.util.HexFormat.of().formatHex(sha.digest(("actor-oracle-" + i).getBytes(StandardCharsets.UTF_8))));
        pools.put(Kind.HOST, hosts);
        pools.put(Kind.SERIAL, serials);
        pools.put(Kind.IPV4, v4);
        pools.put(Kind.IPV6, v6);
        pools.put(Kind.BLOCK, blocks);
        pools.put(Kind.ZONE, zones);
        pools.put(Kind.ACTOR, actors);

        // Hostnames register the way a response registers them: through the pseudonymizer, five kinds in turn.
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
        for (String zone : zones) {
            names.maskPolicyName("from", zone);
            names.maskPolicyName("zone", zone);
        }
        for (String actor : actors) names.maskPolicyName("last-modifier", actor);
        List<EstateIdentity> estate = new ArrayList<>();
        for (String serial : serials) estate.add(new EstateIdentity(EstateIdentity.Kind.SERIAL, serial, null));
        names.useFreeTextEstate(new FreeTextEstate(new EstateDictionarySource(NAMES_KEY, () -> estate, Duration.ofDays(1))));
        for (String block : blocks) ips.registerSubnet(block);

        boundary = new LinkedHashMap<>();
        for (Kind kind : Kind.values()) {
            for (String raw : pools.get(kind)) {
                String quoted = Pattern.quote(raw);
                boundary.put(raw, Pattern.compile(switch (kind) {
                    case IPV4, BLOCK -> "(?<![0-9])" + quoted + "(?![0-9])";
                    case IPV6 -> "(?<![0-9A-Fa-f:])" + quoted + "(?![0-9A-Fa-f:])";
                    default -> "(?<![A-Za-z0-9])" + quoted + "(?![A-Za-z0-9])";
                }));
            }
        }
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Tree generator
    // ---------------------------------------------------------------------------------------------------------------

    private static final List<String> FILLERS = List.of("link down", "peer", "ok", "step 3", "retry", "on", "via", "failed", "reason", "2026");
    private static final List<String> SEPARATORS = List.of(" ", ", ", " | ", "; ", " -> ", "/", ":");
    private static final List<String> MALFORMED_ADDRESSES = List.of("999.999.999.999", "256.1.1.1", "1.2.3.4.5", "192.0.2", "192.0.2.",
            "1.1.1.1.1.1.1", ".......", "10.0.0.0.0", "1..2.3.4", "300.300.300.300", "1.2.3.456", "0.0.0.0.0");

    private final class Gen {
        final Random r;
        final Map<String, Plant> planted = new LinkedHashMap<>();
        final Set<String> used = new HashSet<>();
        final Map<String, Integer> counts = new TreeMap<>();
        int nodes;

        Gen(Random r) { this.r = r; }

        void count(String tag) { counts.merge(tag, 1, Integer::sum); }

        <T> T pick(List<T> list) { return list.get(r.nextInt(list.size())); }

        String plant(Kind kind, String path, String keyClass, boolean allowed) {
            List<String> pool = pools.get(kind);
            for (int attempt = 0; attempt < 40; attempt++) {
                String raw = pool.get(r.nextInt(pool.size()));
                if (used.add(raw)) {
                    planted.put(raw, new Plant(kind, path, keyClass, allowed));
                    count("kind:" + kind + (allowed ? ":allowed" : ""));
                    return raw;
                }
            }
            return "n/a";
        }

        Kind anyKind() {
            int roll = r.nextInt(100);
            if (roll < 22) return Kind.HOST;
            if (roll < 42) return Kind.IPV4;
            if (roll < 54) return Kind.IPV6;
            if (roll < 66) return Kind.BLOCK;
            if (roll < 78) return Kind.ZONE;
            if (roll < 88) return Kind.ACTOR;
            return Kind.SERIAL;
        }

        /** A string leaf: one planted value alone, with filler text, or two planted values in one sentence. */
        String leaf(String path, String keyClass, boolean allowed) {
            int m = r.nextInt(100);
            if (m < 55) return plant(anyKind(), path, keyClass, allowed);
            if (m < 75) return pick(FILLERS) + pick(SEPARATORS) + plant(anyKind(), path, keyClass, allowed);
            if (m < 90) return plant(anyKind(), path, keyClass, allowed) + pick(SEPARATORS) + pick(FILLERS);
            return plant(anyKind(), path, keyClass, allowed) + pick(SEPARATORS) + plant(anyKind(), path, keyClass, allowed);
        }

        String uuid() { return new UUID(r.nextLong(), r.nextLong()).toString(); }

        /** A value shaped like the key's own class (valid, near-valid or malformed), planting raw values in it. */
        String nativeString(String key, String keyClass, String path) {
            boolean allowed = keyClass.equals("OPAQUE_ID");
            int m = r.nextInt(100);
            switch (keyClass) {
                case "OPAQUE_ID" -> {
                    if (m < 35) return "dev-" + Integer.toHexString(r.nextInt());
                    if (m < 45) return uuid();
                    if (m < 75) { count("special:opaquePlant"); return plant(r.nextBoolean() ? Kind.HOST : Kind.SERIAL, path, keyClass, true); }
                    return leaf(path, keyClass, true);
                }
                case "SHAPED_ID" -> {
                    if (m < 35) return switch (key) {
                        case "topologySnapshotId" -> "tps-" + uuid();
                        case "engineVersion" -> "cutover-" + (1 + r.nextInt(3));
                        default -> uuid();
                    };
                    if (m < 50) { count("special:shapedHost"); return plant(Kind.HOST, path, keyClass, false); }
                    if (m < 58) { count("special:shapedHost"); return protocolHost(path, keyClass); }
                    if (m < 66) return uuid().toUpperCase(java.util.Locale.ROOT);
                    if (m < 74) return uuid() + " ";
                    if (m < 82) return "tps-" + plant(Kind.HOST, path, keyClass, false);
                    return leaf(path, keyClass, false);
                }
                case "TIME" -> {
                    if (m < 30) return pick(List.of("2026-11-01T10:00:00Z", "2026-11-01T10:00:00.123Z", "2026-11-29T23:59:59Z"));
                    if (m < 45) return pick(List.of("1700000000", "1700000000000", "2026-11-01", "yesterday", "10:00", "2026-13-45T00:00:00Z"));
                    return leaf(path, keyClass, false);
                }
                case "ADDRESS" -> {
                    if (m < 40) return plant(Kind.IPV4, path, keyClass, false);
                    if (m < 55) { count("special:malformedAddress"); return pick(MALFORMED_ADDRESSES); }
                    if (m < 70) {
                        count("special:malformedAddress");
                        String ip = plant(Kind.IPV4, path, keyClass, false);
                        return r.nextBoolean() ? ip + ".5" : "1." + ip;
                    }
                    if (m < 78) return plant(Kind.IPV6, path, keyClass, false);
                    if (m < 84) return plant(Kind.BLOCK, path, keyClass, false);
                    return leaf(path, keyClass, false);
                }
                case "RANGE" -> {
                    if (m < 45) return plant(Kind.IPV4, path, keyClass, false) + "-" + plant(Kind.IPV4, path, keyClass, false);
                    if (m < 75) {
                        count("special:malformedRange");
                        String a = plant(Kind.IPV4, path, keyClass, false);
                        return switch (r.nextInt(5)) {
                            case 0 -> a + "-" + plant(Kind.IPV4, path, keyClass, false) + "-" + plant(Kind.IPV4, path, keyClass, false);
                            case 1 -> a + "-";
                            case 2 -> "-" + a;
                            case 3 -> a + " - " + plant(Kind.IPV4, path, keyClass, false);
                            default -> a + "-" + plant(Kind.IPV6, path, keyClass, false);
                        };
                    }
                    return leaf(path, keyClass, false);
                }
                case "BLOCK" -> {
                    if (m < 35) return plant(Kind.BLOCK, path, keyClass, false);
                    if (m < 55) return plant(Kind.IPV4, path, keyClass, false) + pick(List.of("/24", "/32", "/25", "/16"));
                    if (m < 80) {
                        count("special:malformedBlock");
                        String a = plant(Kind.IPV4, path, keyClass, false);
                        return switch (r.nextInt(6)) {
                            case 0 -> a + "/33";
                            case 1 -> a + "/";
                            case 2 -> a + "/24/8";
                            case 3 -> plant(Kind.BLOCK, path, keyClass, false) + " ";
                            case 4 -> plant(Kind.IPV6, path, keyClass, false) + "/64";
                            default -> a + "/100";
                        };
                    }
                    return leaf(path, keyClass, false);
                }
                case "ZONE" -> {
                    if (m < 55) return plant(Kind.ZONE, path, keyClass, false);
                    if (m < 65) return "any";
                    if (m < 80) return plant(Kind.HOST, path, keyClass, false);
                    return leaf(path, keyClass, false);
                }
                case "ACTOR" -> {
                    if (m < 55) return plant(Kind.ACTOR, path, keyClass, false);
                    if (m < 75) return plant(Kind.HOST, path, keyClass, false);
                    return leaf(path, keyClass, false);
                }
                case "NAME" -> {
                    if (m < 45) return plant(Kind.HOST, path, keyClass, false);
                    if (m < 60) return plant(Kind.ZONE, path, keyClass, false);
                    return leaf(path, keyClass, false);
                }
                case "CLOSED" -> {
                    return closedString(key, path, keyClass);
                }
                default -> {
                    return leaf(path, keyClass, allowed);
                }
            }
        }

        String protocolHost(String path, String keyClass) {
            for (int attempt = 0; attempt < 30; attempt++) {
                String raw = pick(protocolHosts);
                if (used.add(raw)) {
                    planted.put(raw, new Plant(Kind.HOST, path, keyClass, false));
                    count("kind:HOST");
                    return raw;
                }
            }
            return "n/a";
        }

        String closedString(String key, String path, String keyClass) {
            int m = r.nextInt(100);
            List<String> vocabulary = VOCABULARY.get(key);
            String member = pick(vocabulary);
            if (m < 38) { count("special:closedMember"); return member; }
            if (m < 52) { count("special:closedVariant"); return pick(List.of(member.toLowerCase(java.util.Locale.ROOT) + "x", member + " ", " " + member, member + ".",
                    member.toUpperCase(java.util.Locale.ROOT) + "_", "x" + member)); }
            if (key.equals("protocol") && m < 90) { count("special:protocolHost"); return protocolHost(path, keyClass); }
            if (key.equals("headline") && m < 90) {
                count("special:headlinePlant");
                return switch (r.nextInt(4)) {
                    case 0 -> member + " " + plant(Kind.IPV4, path, keyClass, false);
                    case 1 -> plant(Kind.HOST, path, keyClass, false) + " of 9 evaluated flows would be dropped by the target policy.";
                    case 2 -> "1234567890 of 9 evaluated flows would be dropped by the target policy.";
                    default -> "Cutover is safe for " + plant(Kind.IPV4, path, keyClass, false);
                };
            }
            if (m < 75) return plant(Kind.HOST, path, keyClass, false);
            if (m < 85) return plant(Kind.IPV4, path, keyClass, false);
            return leaf(path, keyClass, false);
        }

        String pickKey() {
            int m = r.nextInt(100);
            if (m < 5) return pick(OPAQUE_KEYS);
            if (m < 12) return pick(SHAPED_KEYS);
            if (m < 18) return pick(RULE_KEYS);
            if (m < 24) return pick(TIME_KEYS);
            if (m < 33) return pick(ADDRESS_KEYS);
            if (m < 39) return pick(RANGE_KEYS);
            if (m < 46) return pick(BLOCK_KEYS);
            if (m < 51) return pick(ZONE_KEYS);
            if (m < 56) return pick(ACTOR_KEYS);
            if (m < 60) return pick(NAME_KEYS);
            if (m < 65) return "protocol";
            if (m < 69) return "headline";
            if (m < 74) return pick(CLOSED_KEYS);
            if (m < 85) return pick(UNKNOWN_KEYS);
            return pick(NEAR_MISS_KEYS);
        }

        Map<String, Object> map(int depth, String path) {
            nodes++;
            Map<String, Object> out = new LinkedHashMap<>();
            int n = 1 + r.nextInt(5);
            for (int i = 0; i < n; i++) {
                String key = pickKey();
                if (out.containsKey(key)) continue;
                String cls = classOf(key);
                count("class:" + cls);
                out.put(key, value(key, cls, depth + 1, path + "." + key));
            }
            return r.nextInt(100) < 15 ? Collections.unmodifiableMap(out) : out;
        }

        /** A rule view (a map under a rule key): fields the rule viewer knows, unknown fields and nested extras. */
        Map<String, Object> ruleMap(int depth, String path) {
            nodes++;
            count("shape:ruleMap");
            Map<String, Object> out = new LinkedHashMap<>();
            if (r.nextInt(100) < 70) out.put("name", leaf(path + ".name", "RULE", false));
            if (r.nextInt(100) < 50) out.put("number", r.nextInt(100));
            if (r.nextInt(100) < 50) out.put("sectionName", leaf(path + ".sectionName", "RULE", false));
            if (r.nextInt(100) < 40) out.put("comment", leaf(path + ".comment", "RULE", false));
            if (r.nextInt(100) < 40) out.put("action", r.nextBoolean() ? "allow" : leaf(path + ".action", "RULE", false));
            if (r.nextInt(100) < 40) out.put("ruleId", plant(anyKind(), path + ".ruleId", "RULE", true));
            if (r.nextInt(100) < 30) out.put("sectionId", plant(anyKind(), path + ".sectionId", "RULE", true));
            if (r.nextInt(100) < 50) {
                // "id" is one of the rule viewer's own opaque keys (pinned below); every other unknown key is masked.
                String k = pick(UNKNOWN_KEYS);
                out.put(k, leaf(path + "." + k, "RULE", k.equals("id")));
            }
            if (r.nextInt(100) < 30) { String k = pick(NEAR_MISS_KEYS); out.put(k, leaf(path + "." + k, "RULE", false)); }
            if (r.nextInt(100) < 40) {
                Map<String, Object> extras = new LinkedHashMap<>();
                extras.put(pick(UNKNOWN_KEYS), List.of(leaf(path + ".extras", "RULE", false)));
                extras.put("from", leaf(path + ".extras.from", "RULE", false));
                out.put("extras", extras);
            }
            if (depth < MAX_DEPTH && r.nextInt(100) < 25) out.put("source", List.of(ruleMapChild(path + ".source[0]")));
            if (out.isEmpty()) out.put("name", leaf(path + ".name", "RULE", false));
            return out;
        }

        Map<String, Object> ruleMapChild(String path) {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("name", leaf(path + ".name", "RULE", false));
            out.put("type", "address");
            return out;
        }

        Object scalar(String path, String keyClass) {
            return switch (r.nextInt(4)) {
                case 0 -> { count("shape:null"); yield null; }
                case 1 -> { count("shape:number"); yield r.nextBoolean() ? (Object) r.nextInt(100000) : (Object) (r.nextInt(1000) / 7.0); }
                case 2 -> { count("shape:boolean"); yield r.nextBoolean(); }
                default -> { count("shape:number"); yield (long) r.nextInt(1_000_000); }
            };
        }

        Object nonJson(String path, String keyClass) {
            count("shape:nonJson");
            switch (r.nextInt(8)) {
                case 0 -> { count("special:enum"); return Probe.ALPHA; }
                case 1 -> { count("special:instant"); return Instant.parse("2026-11-01T10:00:00Z"); }
                case 2 -> { count("special:uuidObject"); return new UUID(r.nextLong(), r.nextLong()); }
                case 3 -> { count("special:textBomb"); return new TextBomb(plant(anyKind(), path, keyClass, false)); }
                case 4 -> {
                    count("special:set");
                    Set<Object> set = new LinkedHashSet<>();
                    set.add(plant(anyKind(), path, keyClass, false));
                    return set;
                }
                case 5 -> { count("special:array"); return new Object[] {plant(anyKind(), path, keyClass, false)}; }
                case 6 -> { count("special:charSequence"); return new StringBuilder(plant(anyKind(), path, keyClass, false)); }
                default -> { count("special:character"); return 'x'; }
            }
        }

        Object value(String key, String keyClass, int depth, String path) {
            nodes++;
            if (keyClass.equals("RULE") && r.nextInt(100) < 80) {
                if (r.nextInt(100) < 40) {
                    count("shape:ruleList");
                    return List.of(ruleMap(depth, path + "[0]"), ruleMap(depth, path + "[1]"));
                }
                return ruleMap(depth, path);
            }
            boolean allowed = keyClass.equals("OPAQUE_ID");
            int m = r.nextInt(100);
            if (depth >= MAX_DEPTH) {
                if (m < 70) return nativeLeaf(key, keyClass, path);
                return m < 85 ? scalar(path, keyClass) : nonJson(path, keyClass);
            }
            if (m < 40) return nativeLeaf(key, keyClass, path);
            if (m < 50) { count("shape:emptyString"); return ""; }
            if (m < 60) {
                count("shape:listOfStrings");
                List<Object> list = new ArrayList<>();
                int n = 1 + r.nextInt(3);
                for (int i = 0; i < n; i++) list.add(nativeString(key, keyClass, path + "[" + i + "]"));
                return list;
            }
            if (m < 67) return map(depth, path);
            if (m < 72) {
                count("shape:listOfMaps");
                List<Object> list = new ArrayList<>();
                int n = 1 + r.nextInt(2);
                for (int i = 0; i < n; i++) list.add(map(depth + 1, path + "[" + i + "]"));
                return list;
            }
            if (m < 77) {
                count("shape:listOfLists");
                List<Object> outer = new ArrayList<>();
                int n = 1 + r.nextInt(2);
                for (int i = 0; i < n; i++) {
                    List<Object> inner = new ArrayList<>();
                    int k = 1 + r.nextInt(2);
                    for (int j = 0; j < k; j++) inner.add(nativeString(key, keyClass, path + "[" + i + "][" + j + "]"));
                    outer.add(inner);
                }
                return outer;
            }
            if (m < 84) return scalar(path, keyClass);
            if (m < 97) return nonJson(path, keyClass);
            return allowed ? "dev-" + r.nextInt(1000) : nativeLeaf(key, keyClass, path);
        }

        String nativeLeaf(String key, String keyClass, String path) {
            count("shape:string");
            return nativeString(key, keyClass, path);
        }

        Map<String, Object> tree() { return map(0, "$"); }
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Verification
    // ---------------------------------------------------------------------------------------------------------------

    private static String render(Object o) {
        if (o == null) return "null";
        if (o instanceof Map<?, ?> map) {
            StringBuilder sb = new StringBuilder("{");
            for (Map.Entry<?, ?> e : map.entrySet()) sb.append('"').append(e.getKey()).append("\":").append(render(e.getValue())).append(',');
            return sb.append('}').toString();
        }
        if (o instanceof Collection<?> c) {
            StringBuilder sb = new StringBuilder("[");
            for (Object item : c) sb.append(render(item)).append(',');
            return sb.append(']').toString();
        }
        if (o instanceof Object[] array) return render(java.util.Arrays.asList(array));
        if (o instanceof String s) return '"' + s + '"';
        return o.getClass().getSimpleName() + ":" + o;
    }

    private static String typeName(Object o) { return o == null ? "null" : o.getClass().getSimpleName(); }

    private void walk(Object in, Object out, String key, String path, List<String> errors) {
        if (in == null || in instanceof Boolean || in instanceof Number) {
            if (!java.util.Objects.equals(in, out)) errors.add(path + " class=" + classOf(key) + ": a " + typeName(in) + " scalar changed");
            return;
        }
        if (key != null && RULE_KEYS.contains(key) && in instanceof Map<?, ?>) {
            if (!(out instanceof Map<?, ?>)) errors.add(path + " class=RULE: rule view became " + typeName(out));
            return;
        }
        if (in instanceof Map<?, ?> m) {
            if (!(out instanceof Map<?, ?> om)) { errors.add(path + ": map became " + typeName(out)); return; }
            if (m.size() != om.size()) { errors.add(path + ": map size changed"); return; }
            Iterator<? extends Map.Entry<?, ?>> a = m.entrySet().iterator();
            Iterator<? extends Map.Entry<?, ?>> b = om.entrySet().iterator();
            while (a.hasNext()) {
                Map.Entry<?, ?> ie = a.next();
                Map.Entry<?, ?> oe = b.next();
                String k = String.valueOf(ie.getKey());
                if (!k.equals(String.valueOf(oe.getKey()))) errors.add(path + ": a field name changed");
                walk(ie.getValue(), oe.getValue(), k, path + "." + k, errors);
            }
            return;
        }
        if (in instanceof List<?> list) {
            if (!(out instanceof List<?> outList)) { errors.add(path + ": list became " + typeName(out)); return; }
            if (list.size() != outList.size()) { errors.add(path + ": list length changed"); return; }
            for (int i = 0; i < list.size(); i++) walk(list.get(i), outList.get(i), key, path + "[" + i + "]", errors);
            return;
        }
        if (!(in instanceof String text)) {
            if (!WITHHELD.equals(out)) errors.add(path + " class=" + classOf(key) + ": a non-JSON " + typeName(in) + " became " + typeName(out));
            return;
        }
        checkString(text, out, key, path, errors);
    }

    private void checkString(String text, Object out, String key, String path, List<String> errors) {
        String cls = classOf(key);
        String where = path + " class=" + cls;
        if (!(out instanceof String result)) { errors.add(where + ": a string became " + typeName(out)); return; }
        if (text.isEmpty()) {
            if (!result.isEmpty()) errors.add(where + ": an empty string changed");
            return;
        }
        switch (cls) {
            case "OPAQUE_ID" -> { if (!result.equals(text)) errors.add(where + ": an opaque id changed"); }
            case "SHAPED_ID" -> {
                String expected = shapeOk(key, text) ? text : WITHHELD;
                if (!result.equals(expected)) errors.add(where + ": a " + (shapeOk(key, text) ? "well-shaped" : "mis-shaped") + " id gave the wrong answer");
            }
            case "TIME" -> {
                String expected;
                try { expected = Instant.parse(text).toString(); } catch (RuntimeException invalid) { expected = ""; }
                if (!result.equals(expected)) errors.add(where + ": a time was not normalised");
            }
            case "ADDRESS" -> {
                if (validV4(text)) { if (!validV4(result)) errors.add(where + ": a valid address was not masked to an address"); }
                else if (!WITHHELD.equals(result)) errors.add(where + ": a malformed address was not withheld");
            }
            case "RANGE" -> {
                if (validRange(text)) { if (!validRange(result)) errors.add(where + ": a valid range was not masked to a range"); }
                else if (!WITHHELD.equals(result)) errors.add(where + ": a malformed range was not withheld");
            }
            case "BLOCK" -> {
                if (validBlock(text)) {
                    if (!validBlock(result) || !result.substring(result.indexOf('/')).equals(text.substring(text.indexOf('/'))))
                        errors.add(where + ": a valid block was not masked to a block of the same length");
                } else if (!WITHHELD.equals(result)) errors.add(where + ": a malformed block was not withheld");
            }
            case "ZONE" -> { if (result.equals(text) && !text.equals("any")) errors.add(where + ": a zone name was not masked"); }
            case "ACTOR", "NAME" -> { if (result.equals(text)) errors.add(where + ": a name was not masked"); }
            case "CLOSED" -> {
                Closed closed = CLOSED.get(key);
                String expected = closed.member().test(text) ? text : closed.fallback();
                if (!result.equals(expected)) errors.add(where + ": a " + (closed.member().test(text) ? "member" : "non-member")
                        + " gave the wrong answer");
            }
            default -> { if (!WITHHELD.equals(result)) errors.add(where + ": a string under an unspelled key was not withheld"); }
        }
    }

    private void checkLeaks(String text, Gen g, long seed, int tree, List<String> leaks) {
        for (Map.Entry<String, Plant> e : g.planted.entrySet()) {
            Plant p = e.getValue();
            if (p.allowed()) continue;
            Pattern pattern = boundary.get(e.getKey());
            if (pattern != null && pattern.matcher(text).find())
                leaks.add("seed=" + seed + " tree=" + tree + " kind=" + p.kind() + " class=" + p.keyClass() + " path=" + p.path());
        }
    }

    private static String summarize(List<String> findings) {
        Map<String, Integer> byClass = new TreeMap<>();
        for (String f : findings) {
            int at = f.indexOf("class=");
            String cls = at < 0 ? "structure" : f.substring(at + 6, f.indexOf(' ', at) < 0 ? f.length() : f.indexOf(' ', at));
            byClass.merge(cls.replace(":", ""), 1, Integer::sum);
        }
        return findings.size() + " findings by key class " + byClass + "; first: " + findings.subList(0, Math.min(8, findings.size()));
    }

    private void runSeed(long seed) {
        Random random = new Random(seed);
        List<String> leaks = new ArrayList<>();
        List<String> structure = new ArrayList<>();
        Map<String, Integer> totals = new TreeMap<>();
        int trees = 0;
        for (int i = 0; i < TREES_PER_SEED; i++) {
            Gen g = new Gen(random);
            Map<String, Object> tree = g.tree();
            trees++;
            g.counts.forEach((k, v) -> totals.merge(k, v, Integer::sum));
            String before = render(tree);
            Map<String, Object> first;
            Map<String, Object> second;
            try {
                first = CutoverPrivacy.mask(tree, names, ips, PATH_REASONS);
                second = CutoverPrivacy.mask(tree, names, ips, PATH_REASONS);
            } catch (RuntimeException failure) {
                structure.add("seed=" + seed + " tree=" + i + ": the projection threw " + failure.getClass().getSimpleName());
                continue;
            }
            if (!before.equals(render(tree))) structure.add("seed=" + seed + " tree=" + i + ": the input tree was mutated");
            if (!render(first).equals(render(second))) structure.add("seed=" + seed + " tree=" + i + ": the output is not deterministic");
            checkLeaks(render(first), g, seed, i, leaks);
            List<String> errors = new ArrayList<>();
            walk(tree, first, null, "$", errors);
            for (String e : errors) structure.add("seed=" + seed + " tree=" + i + " " + e);
        }
        assertThat(trees).as("trees for seed " + seed).isGreaterThanOrEqualTo(FLOOR_TREES);
        // Non-vacuity floors: every key class, every planted kind and every value shape really was generated.
        for (String cls : List.of("OPAQUE_ID", "SHAPED_ID", "RULE", "TIME", "ADDRESS", "RANGE", "BLOCK", "ZONE", "ACTOR", "NAME",
                "CLOSED", "UNKNOWN", "NEAR_MISS"))
            assertThat(totals.getOrDefault("class:" + cls, 0)).as("key class " + cls + " for seed " + seed).isGreaterThanOrEqualTo(FLOOR);
        for (Kind kind : Kind.values())
            assertThat(totals.getOrDefault("kind:" + kind, 0)).as("planted kind " + kind + " for seed " + seed).isGreaterThanOrEqualTo(FLOOR);
        for (String shape : List.of("string", "null", "number", "boolean", "nonJson", "emptyString", "listOfStrings", "listOfMaps",
                "listOfLists", "ruleMap", "ruleList"))
            assertThat(totals.getOrDefault("shape:" + shape, 0)).as("value shape " + shape + " for seed " + seed).isGreaterThanOrEqualTo(FLOOR);
        for (String special : List.of("opaquePlant", "shapedHost", "protocolHost", "closedMember", "closedVariant", "headlinePlant",
                "malformedAddress", "malformedRange", "malformedBlock", "enum", "instant", "uuidObject", "textBomb", "set", "array",
                "charSequence", "character"))
            assertThat(totals.getOrDefault("special:" + special, 0)).as("special case " + special + " for seed " + seed)
                    .isGreaterThanOrEqualTo(FLOOR_SPECIAL);
        assertThat(leaks).as(leaks.isEmpty() ? "" : "leaks: " + summarize(leaks)).isEmpty();
        assertThat(structure).as(structure.isEmpty() ? "" : "structure: " + summarize(structure)).isEmpty();
    }

    @Test void seed20261129() { runSeed(SEEDS[0]); }

    @Test void seed20261130() { runSeed(SEEDS[1]); }

    @Test void seed20261201() { runSeed(SEEDS[2]); }

    @Test void keyPoolsAreDisjointWhereTheyMustBe() {
        assertThat(UNKNOWN_KEYS).doesNotContainAnyElementsOf(SPELLED);
        assertThat(NEAR_MISS_KEYS).doesNotContainAnyElementsOf(SPELLED);
        assertThat(NEAR_MISS_KEYS).doesNotContainAnyElementsOf(UNKNOWN_KEYS);
        assertThat(NEAR_MISS_KEYS).doesNotHaveDuplicates();
        assertThat(CLOSED.keySet()).containsExactlyInAnyOrderElementsOf(CLOSED_KEYS);
        // Every spelled key is classified once.
        assertThat(CLASS_OF.keySet()).containsExactlyInAnyOrderElementsOf(SPELLED);
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Subnet relation: the projection keeps what the masker keeps (one masker, one projection).
    // ---------------------------------------------------------------------------------------------------------------

    private static String slash24(String address) {
        return address.substring(0, address.lastIndexOf('.'));
    }

    @Test void addressesAndBlocksKeepTheirSubnetRelation() {
        for (long seed : SEEDS) {
            Random r = new Random(seed);
            for (int i = 0; i < 300; i++) {
                SubnetPreservingIpMasker fresh = new SubnetPreservingIpMasker(IPS_KEY);
                String stem = r.nextBoolean() ? "192.0.2." : "198.51.100.";
                String other = stem.equals("192.0.2.") ? "198.51.100." : "192.0.2.";
                String a = stem + (10 + r.nextInt(80));
                String b = stem + (100 + r.nextInt(100));
                String c = other + (10 + r.nextInt(80));
                Map<String, Object> body = new LinkedHashMap<>();
                body.put("blocks", List.of(stem + "0/24"));
                body.put("peerBlocks", List.of(other + "0/24"));
                body.put("flowSource", a);
                body.put("flowDestination", c);
                body.put("flowSources", List.of(a, b));
                Map<String, Object> masked = CutoverPrivacy.mask(body, names, fresh);
                String where = "seed=" + seed + " case=" + i;
                String ma = (String) masked.get("flowSource");
                List<?> sources = (List<?>) masked.get("flowSources");
                String mb = (String) sources.get(1);
                String mc = (String) masked.get("flowDestination");
                assertThat(validV4(ma) && validV4(mb) && validV4(mc)).as(where + ": masked addresses are addresses").isTrue();
                assertThat(sources.get(0)).as(where + ": one address, one pseudonym").isEqualTo(ma);
                assertThat(slash24(mb)).as(where + ": the same /24 in, the same /24 out").isEqualTo(slash24(ma));
                assertThat(slash24(mc)).as(where + ": another /24 in, another /24 out").isNotEqualTo(slash24(ma));
                String block = (String) ((List<?>) masked.get("blocks")).get(0);
                String peerBlock = (String) ((List<?>) masked.get("peerBlocks")).get(0);
                assertThat(block).as(where + ": the block keeps its length").endsWith("/24");
                assertThat(slash24(block.substring(0, block.indexOf('/')))).as(where + ": an address stays inside its block")
                        .isEqualTo(slash24(ma));
                assertThat(slash24(peerBlock.substring(0, peerBlock.indexOf('/')))).as(where + ": the peer address stays in the peer block")
                        .isEqualTo(slash24(mc));
            }
        }
    }

    @Test void everyClosedVocabularyMemberPassesAndEveryOtherWordFallsBack() {
        for (Map.Entry<String, Closed> e : CLOSED.entrySet()) {
            String key = e.getKey();
            for (String member : VOCABULARY.get(key)) {
                assertThat(CutoverPrivacy.mask(Map.of(key, member), names, ips, PATH_REASONS).get(key))
                        .as("member of " + key).isEqualTo(member);
            }
            for (String other : List.of("NOPE", "nope", "x y", "BLOCKERS_FOUND ", "tcp/443")) {
                if (e.getValue().member().test(other)) continue;
                assertThat(CutoverPrivacy.mask(Map.of(key, other), names, ips, PATH_REASONS).get(key))
                        .as("non-member of " + key).isEqualTo(e.getValue().fallback());
            }
        }
        // The path-reason set is a parameter: a reason outside it falls back, one inside it passes.
        assertThat(CutoverPrivacy.mask(Map.of("decisionReason", "synthetic path reason one"), names, ips).get("decisionReason"))
                .isEqualTo("unsupported rule constraint");
    }

    @Test void timesAreNormalisedInstantsOrEmpty() {
        assertThat(CutoverPrivacy.mask(Map.of("firstSeen", "2026-11-01T10:00:00.000Z"), names, ips).get("firstSeen"))
                .isEqualTo("2026-11-01T10:00:00Z");
        for (String bad : List.of("1700000000", "2026-11-01", "yesterday", "2026-13-45T00:00:00Z", "192.0.2.10"))
            assertThat(CutoverPrivacy.mask(Map.of("lastSeen", bad), names, ips).get("lastSeen")).as("bad time").isEqualTo("");
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Permanent regressions: one case per leak the oracle proved (2026-11-29).
    // ---------------------------------------------------------------------------------------------------------------

    private String host(int i) { return pools.get(Kind.HOST).get(i); }

    private String masked(String key, Object value) {
        return render(CutoverPrivacy.mask(Map.of(key, value), names, ips));
    }

    @Test void regression_aRegisteredLowercaseHostnameIsNotAProtocol() {
        // A CSV protocol cell is any 1..20 lowercase letters, digits and hyphens; a registered lowercase hostname fits.
        for (String raw : protocolHosts.subList(0, 10)) {
            assertThat(raw).matches("[a-z0-9-]{1,20}");
            assertThat(CutoverPrivacy.mask(Map.of("protocol", raw), names, ips).get("protocol")).isEqualTo("UNKNOWN");
            assertThat(masked("protocol", List.of(raw))).doesNotContain(raw);
        }
        for (String ok : List.of("tcp", "udp", "icmp", "icmp6", "47", "0", "255"))
            assertThat(CutoverPrivacy.mask(Map.of("protocol", ok), names, ips).get("protocol")).isEqualTo(ok);
        for (String bad : List.of("256", "0047", "tcp-udp", "fw", "-1"))
            assertThat(CutoverPrivacy.mask(Map.of("protocol", bad), names, ips).get("protocol")).as("protocol " + bad).isEqualTo("UNKNOWN");
    }

    @Test void regression_aMalformedAddressOrBlockIsWithheldNotMaskedInPlace() {
        for (String bad : MALFORMED_ADDRESSES) {
            assertThat(CutoverPrivacy.mask(Map.of("flowSource", bad), names, ips).get("flowSource")).as("address " + bad).isEqualTo(WITHHELD);
            assertThat(CutoverPrivacy.mask(Map.of("sourceRange", bad + "-" + bad), names, ips).get("sourceRange")).as("range " + bad).isEqualTo(WITHHELD);
            assertThat(CutoverPrivacy.mask(Map.of("blocks", List.of(bad + "/24")), names, ips).get("blocks")).as("block " + bad)
                    .isEqualTo(List.of(WITHHELD));
        }
        for (String bad : List.of("192.0.2.0/33", "192.0.2.0/99", "999.0.2.0/24", "192.0.2.0/", "192.0.2.0/24/8"))
            assertThat(CutoverPrivacy.mask(Map.of("peerBlocks", List.of(bad)), names, ips).get("peerBlocks")).as("block " + bad)
                    .isEqualTo(List.of(WITHHELD));
        // A well-formed address embedded in a longer dotted string must not leave its neighbours in the clear.
        assertThat(masked("flowSource", "192.0.2.10.5")).contains(WITHHELD).doesNotContain("192.0.2.10");
    }

    @Test void regression_aGeneratedIdKeepsOnlyItsOwnShape() {
        String uuid = "0000000a-0000-4000-8000-00000000000b";
        for (String key : List.of("segmentId", "assessmentId")) {
            assertThat(CutoverPrivacy.mask(Map.of(key, uuid), names, ips).get(key)).isEqualTo(uuid);
            assertThat(CutoverPrivacy.mask(Map.of(key, host(1)), names, ips).get(key)).isEqualTo(WITHHELD);
            assertThat(CutoverPrivacy.mask(Map.of(key, uuid.toUpperCase(java.util.Locale.ROOT)), names, ips).get(key)).isEqualTo(WITHHELD);
        }
        assertThat(CutoverPrivacy.mask(Map.of("topologySnapshotId", "tps-" + uuid), names, ips).get("topologySnapshotId")).isEqualTo("tps-" + uuid);
        assertThat(CutoverPrivacy.mask(Map.of("topologySnapshotId", host(1)), names, ips).get("topologySnapshotId")).isEqualTo(WITHHELD);
        assertThat(CutoverPrivacy.mask(Map.of("topologySnapshotId", "tps-" + host(1)), names, ips).get("topologySnapshotId")).isEqualTo(WITHHELD);
        assertThat(CutoverPrivacy.mask(Map.of("engineVersion", CutoverAssessment.ENGINE_VERSION), names, ips).get("engineVersion"))
                .isEqualTo(CutoverAssessment.ENGINE_VERSION);
        assertThat(CutoverPrivacy.mask(Map.of("engineVersion", host(1)), names, ips).get("engineVersion")).isEqualTo(WITHHELD);
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Pinned observations (not changed; each is a question for the Product Owner).
    // ---------------------------------------------------------------------------------------------------------------

    @Test void OBSERVED_aDeviceOrPolicyIdUnderAnOpaqueKeyStaysVerbatimWhateverItsShape() {
        // PO question: targetDeviceId, targetPolicyId, oldPolicyId, oldDeviceId and deviceId are operator-supplied (1..200
        // characters, no control characters, and the id must exist in the store). The code fixes no shape for a stored
        // device or policy id, so a hostname-looking id would reach aiview; no safe shape rule can be written from the code.
        Map<String, Object> body = new LinkedHashMap<>();
        for (String key : OPAQUE_KEYS) body.put(key, host(1));
        Map<String, Object> out = CutoverPrivacy.mask(body, names, ips);
        for (String key : OPAQUE_KEYS) assertThat(out.get(key)).isEqualTo(host(1));
        assertThat(CutoverPrivacy.mask(Map.of("deviceId", List.of(host(2))), names, ips).get("deviceId")).isEqualTo(List.of(host(2)));
    }

    @Test void OBSERVED_aFieldNameIsKeptVerbatimWhateverItIs() {
        // PO question: the projection decides per field name and keeps every map key as it is. Every cutover body builds its
        // keys from fixed field names (no map is keyed by a zone, an address or a name), so nothing leaks today; a future
        // data-keyed map would show its keys.
        Map<String, Object> body = new LinkedHashMap<>();
        body.put(host(3), 1);
        body.put("items", Map.of(host(4), "x"));
        Map<String, Object> out = CutoverPrivacy.mask(body, names, ips);
        assertThat(out.containsKey(host(3))).isTrue();
        assertThat(((Map<?, ?>) out.get("items")).containsKey(host(4))).isTrue();
        assertThat(((Map<?, ?>) out.get("items")).get(host(4))).isEqualTo(WITHHELD);
    }

    @Test void OBSERVED_aRuleViewKeepsItsOpaqueIdFieldsVerbatim() {
        // PO question: a rule under decidingRule, oldPathRule or conditionalRule is projected by PolicyPrivacy, whose opaque
        // keys (id, ruleId, sectionId, refs, members, collectedAt ...) pass a string through. Those are ids the policy
        // mappers write, so a hostname there is outside the cutover projection; the name, section name and comment are masked.
        Map<String, Object> rule = new LinkedHashMap<>();
        rule.put("ruleId", host(5));
        rule.put("name", host(6));
        rule.put("number", 1);
        rule.put("comment", host(7));
        Map<?, ?> out = (Map<?, ?>) CutoverPrivacy.mask(Map.of("decidingRule", rule), names, ips).get("decidingRule");
        assertThat(out.get("ruleId")).isEqualTo(host(5));
        assertThat(String.valueOf(out.get("name"))).isNotEqualTo(host(6));
        assertThat(out.get("comment")).isEqualTo(WITHHELD);
    }

    @Test void aMapUnderAClosedKeyIsMaskedByItsOwnKeys() {
        Map<String, Object> inner = new LinkedHashMap<>();
        inner.put("decision", "WOULD_DROP");
        inner.put("note", host(8));
        Map<?, ?> out = (Map<?, ?>) CutoverPrivacy.mask(Map.of("flags", inner), names, ips).get("flags");
        assertThat(out.get("decision")).isEqualTo("WOULD_DROP");
        assertThat(out.get("note")).isEqualTo(WITHHELD);
    }
}
