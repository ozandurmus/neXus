package com.securityexpert.nexus.ui2.service.policy;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import static com.securityexpert.nexus.ui2.policy.PolicySnapshot.*;
import com.securityexpert.nexus.ui2.service.privacy.*;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;
import org.junit.jupiter.api.Test;
import org.mockito.MockedStatic;
import java.time.Instant;
import java.util.*;
import java.util.regex.Pattern;

/**
 * Seeded oracle for the counters-only blocker split ({@link PolicyBlockerSplit}, X0): conservation of the counts,
 * determinism, closed vocabulary, no effect on the verdict, and no planted value in a row. Synthetic fixtures only:
 * every marker is built here, addresses are documentation blocks. Each failure names the seed and the snapshot index.
 */
class PolicyBlockerSplitOracleTest {
    static final long[] SEEDS = {20261129L, 4217L};
    static final int SNAPSHOTS = 320;
    static final Instant NOW = Instant.parse("2026-10-09T12:00:00Z");

    final ObjectMapper mapper = new ObjectMapper();
    final TopologyNamePseudonymizer names = new TopologyNamePseudonymizer(new byte[32]);
    final SubnetPreservingIpMasker ips = new SubnetPreservingIpMasker(new byte[32]);
    final TransactionBoundary transactions = mock(TransactionBoundary.class);

    /* Planted markers: a rule name, an object name, an address, a uid, a comment text. */
    static final String RULE_NAME = "ZqRule Payroll " + 7731, OBJECT_NAME = "ZqVault Server " + 4410,
        ADDRESS = "192.0.2." + 201, UID = "zq7f" + "-uid-" + 9913, COMMENT = "zqcomment do not show " + 5521;
    static final List<String> MARKERS = List.of(RULE_NAME, OBJECT_NAME, ADDRESS, UID, COMMENT);

    /* Stored type / native-type tokens that must never leave the masked view: name- or address-shaped, too long, or carrying a marker. */
    static final List<String> HOSTILE_TYPES = List.of("ZQ-HOST-" + 9931, "zqhost" + 9931, "zq.host.example", ADDRESS,
        "zq admin@" + ADDRESS, "Zq-Core-Switch", "Zq" + "a".repeat(38), "Zq" + "a".repeat(39), "see " + OBJECT_NAME + " notes",
        "net/" + UID, COMMENT);
    static final List<String> PLAIN_TYPES = List.of("host", "network", "address-range", "group", "address-group", "service-tcp",
        "access-role", "updatable-object", "dynamic-object", "dns-domain", "external-list", "application-filter",
        "CpmiHostCkp", "CpmiUpdatableObject", "any", "unresolved", "security-zone", "wildcard");
    static final List<String> OBJECT_STATUSES = List.of("RESOLVED", "RESOLVED", "RESOLVED", "RESOLVED", "UNRESOLVED",
        "UNKNOWN", "DYNAMIC", "UNSUPPORTED", "CYCLE", "LIMIT", "odd status");

    /* ---------------------------------------------------------------- generator */

    static <T> T pick(Random random, List<T> values) { return values.get(random.nextInt(values.size())); }

    static PolicyObject obj(String id, String type, List<String> members, List<String> values, String status) {
        return new PolicyObject(id, OBJECT_NAME + " " + id, type, members, values, status);
    }

    static Map<String, PolicyObject> objects(Random random, boolean cp) {
        Map<String, PolicyObject> objects = new LinkedHashMap<>();
        objects.put("any", obj("any", "any", List.of(), List.of(), "RESOLVED"));
        objects.put("net", obj("net", "network", List.of(), List.of("ip-netmask: 192.0.2.0/24"), "RESOLVED"));
        objects.put("other", obj("other", "network", List.of(), List.of("ip-netmask: 198.51.100.0/24"), "RESOLVED"));
        objects.put("host", obj("host", cp ? "host" : "address", List.of(), List.of("ipv4-address: " + ADDRESS), "RESOLVED"));
        objects.put("port", obj("port", "service", List.of(), List.of("protocol: tcp", "port: 443"), "RESOLVED"));
        objects.put("app", obj("app", "application", List.of(), List.of(), "RESOLVED"));
        for (int i = 0; i < 8; i++) {
            String type = random.nextBoolean() ? pick(random, HOSTILE_TYPES) : pick(random, PLAIN_TYPES);
            List<String> values = new ArrayList<>();
            if (random.nextInt(4) != 0) values.add("comment: " + COMMENT);
            int nativeTypes = random.nextInt(8) == 0 ? 2 : random.nextInt(4) == 0 ? 0 : 1;
            for (int n = 0; n < nativeTypes; n++)
                values.add("native-type: " + (random.nextInt(3) == 0 ? pick(random, HOSTILE_TYPES) : pick(random, PLAIN_TYPES)));
            objects.put("odd" + i, obj("odd" + i, type, List.of(), values, pick(random, OBJECT_STATUSES)));
        }
        String group = cp ? "group" : "address-group";
        objects.put("group", obj("group", group, List.of("net", "host", "odd" + random.nextInt(8)), List.of(), "RESOLVED"));
        objects.put("nested", obj("nested", group, List.of("group", "net"), List.of(), "RESOLVED"));
        objects.put("cycle", obj("cycle", group, List.of("cycle"), List.of(), "RESOLVED"));
        objects.put("holed", obj("holed", group, List.of("net", UID), List.of(), "RESOLVED"));
        return objects;
    }

    static Cell randomCell(Random random, String good) {
        int roll = random.nextInt(100);
        if (roll < 80) return new Cell(List.of(random.nextBoolean() ? "any" : good), false);
        if (roll < 83) return new Cell(List.of(good), true);
        if (roll < 85) return new Cell(List.of(), false);
        if (roll < 88) return new Cell(List.of(UID), false);
        List<String> refs = List.of("group", "nested", "cycle", "holed", "odd0", "odd1", "odd2", "odd3", "odd4", "odd5", "odd6", "odd7");
        List<String> chosen = new ArrayList<>();
        for (int i = 0, n = 1 + (random.nextInt(4) == 0 ? random.nextInt(3) : 0); i < n; i++) chosen.add(pick(random, refs));
        return new Cell(chosen, false);
    }

    static Map<String, List<String>> randomExtras(Random random, boolean cp) {
        Map<String, List<String>> extras = new LinkedHashMap<>();
        if (cp) {
            if (random.nextInt(15) != 0) extras.put("install-on", List.of(random.nextInt(10) == 0 ? pick(random, List.of(UID, "odd1", "odd2")) : "any"));
            if (random.nextInt(15) != 0) extras.put("time", List.of(random.nextInt(10) == 0 ? pick(random, List.of(UID, "odd3")) : "any"));
            extras.put("layer-name", List.of("LAYER-ALPHA"));
        } else {
            if (random.nextInt(15) != 0) extras.put("from", List.of("any"));
            if (random.nextInt(15) != 0) extras.put("to", List.of("any"));
        }
        if (random.nextInt(4) == 0) for (int i = 0, n = 1 + random.nextInt(2); i < n; i++) {
            String key = pick(random, List.of("schedule", "vpn", "content", "source-user", "category", "rule-type", "zq-unknown-field",
                "Upper-Case-Key", "a/b-field", "k".repeat(70), "target/negate"));
            extras.put(key, List.of(pick(random, List.of("any", UID, COMMENT, ADDRESS, "odd4", OBJECT_NAME))));
        }
        return extras;
    }

    static PolicySnapshot random(long seed, int index) {
        var random = new Random(seed * 1_000_003L + index);
        String vendor = List.of("CP", "PAN", "ASA", "FGT").get(index % 4);
        boolean cp = vendor.equals("CP");
        int size = 3 + random.nextInt(10), sectionCount = 1 + random.nextInt(4);
        List<List<Rule>> buckets = new ArrayList<>();
        for (int s = 0; s < sectionCount; s++) buckets.add(new ArrayList<>());
        for (int r = 0; r < size; r++) {
            Cell application = cp || vendor.equals("ASA") ? (random.nextInt(8) == 0 ? randomCell(random, "app") : new Cell(List.of(), false))
                : randomCell(random, "app");
            String action = random.nextInt(10) == 0 ? "Inform" : cp ? "Accept" : "allow";
            Boolean enabled = random.nextInt(14) == 0 ? null : random.nextInt(14) != 0;
            buckets.get(r * sectionCount / size).add(new Rule("r" + r, "uuid-" + r, r + 1, RULE_NAME + " " + r, enabled,
                randomCell(random, "net"), randomCell(random, "other"), randomCell(random, "port"), application, action, "Log", COMMENT,
                randomExtras(random, cp)));
        }
        // Without these two, most later rules are fully covered by an earlier one and name no blocker.
        if (random.nextInt(10) < 7) {
            var first = buckets.stream().filter(b -> !b.isEmpty()).findFirst().orElseThrow();
            var r = first.get(0);
            first.set(0, new Rule(r.id(), r.uuid(), r.number(), r.name(), true, new Cell(List.of("odd" + random.nextInt(8)), false),
                r.destination(), r.service(), r.application(), r.action(), r.log(), r.comment(), r.extras()));
        }
        if (random.nextInt(10) < 8) {
            var last = buckets.stream().filter(b -> !b.isEmpty()).reduce((x, y) -> y).orElseThrow();
            var r = last.get(last.size() - 1);
            var any = new Cell(List.of("any"), false);
            Map<String, List<String>> clean = cp ? Map.of("install-on", List.of("any"), "time", List.of("any"), "layer-name", List.of("LAYER-ALPHA"))
                : Map.of("from", List.of("any"), "to", List.of("any"));
            last.set(last.size() - 1, new Rule(r.id(), r.uuid(), r.number(), r.name(), true, any, any, any,
                cp || vendor.equals("ASA") ? new Cell(List.of(), false) : any, cp ? "Accept" : "allow", r.log(), r.comment(), clean));
        }
        List<Section> sections = new ArrayList<>();
        String id = "p-" + seed + "-" + index;
        // Panorama evaluation order; a section id that is not the scoped one would read "earlier sections not analysed".
        List<List<String>> panorama = List.of(List.of("Shared", "pre-rulebase"), List.of("DG-TANGO-04", "pre-rulebase"),
            List.of("DG-TANGO-04", "post-rulebase"), List.of("Shared", "post-rulebase"));
        for (int s = 0; s < sectionCount; s++) {
            String name = "OBJ-SECTION-0" + s;
            sections.add(cp ? new Section("s" + s, name, "CP access layer", null, buckets.get(s))
                : vendor.equals("PAN") ? new Section(ref(id, panorama.get(s).get(0), panorama.get(s).get(1)), name, panorama.get(s).get(0), null, buckets.get(s))
                : new Section("s" + s, name, "access", null, buckets.get(s)));
        }
        var metadata = new Metadata(id, "src-1", "MGR-BRAVO-01", vendor, "ctr-1", "DOM-TANGO-01", "POL-ALPHA-01", NOW.toString(), "a1", List.of());
        return new PolicySnapshot(metadata, sections, objects(random, cp));
    }

    /** The same snapshot with the object and extras maps filled in another insertion order. */
    static PolicySnapshot reordered(PolicySnapshot snapshot, Random random) {
        List<Section> sections = snapshot.sections().stream().map(s -> new Section(s.id(), s.name(), s.source(), s.parentRuleId(),
            s.rules().stream().map(r -> new Rule(r.id(), r.uuid(), r.number(), r.name(), r.enabled(), r.source(), r.destination(), r.service(),
                r.application(), r.action(), r.log(), r.comment(), shuffled(r.extras(), random), r.hitCounts())).toList())).toList();
        return new PolicySnapshot(snapshot.metadata(), sections, shuffled(snapshot.objects(), random), snapshot.failures());
    }
    static <V> Map<String, V> shuffled(Map<String, V> map, Random random) {
        List<String> keys = new ArrayList<>(map.keySet());
        Collections.shuffle(keys, random);
        Map<String, V> out = new LinkedHashMap<>();
        for (String key : keys) out.put(key, map.get(key));
        return out;
    }

    /** The map PolicyQueryService.hygiene builds: blocking rule id to the number of later rules it blocks. */
    static Map<String, int[]> blockedOf(PolicySnapshot snapshot) {
        var analysis = PolicyHygiene.analyze(snapshot, 90, NOW, 250_000);
        Map<String, int[]> blocked = new HashMap<>();
        for (var assessment : analysis.rules().values())
            if (assessment.blockingRuleId() != null) blocked.computeIfAbsent(assessment.blockingRuleId(), k -> new int[1])[0]++;
        return blocked;
    }

    /** Arbitrary blocker ids and counts: present rules, ids the snapshot does not have, counts 0, 1 and large. */
    static Map<String, int[]> arbitraryBlocked(PolicySnapshot snapshot, Random random) {
        Map<String, int[]> blocked = new LinkedHashMap<>();
        for (var section : snapshot.sections()) for (var rule : section.rules())
            if (random.nextInt(3) != 0) blocked.put(rule.id(), new int[]{count(random)});
        for (int i = 0, n = random.nextInt(3); i < n; i++) blocked.put("absent-" + i, new int[]{count(random)});
        return blocked;
    }
    static int count(Random random) { return pick(random, List.of(0, 1, 1, 2, 7, 1_000_000_000, Integer.MAX_VALUE)); }

    PolicyQueryService query() { return new PolicyQueryService(transactions, mapper, names, null, ips); }
    Object body(PolicySnapshot snapshot) { return query().hygiene(snapshot, 0, "", "", 90, NOW).body(); }

    /* ---------------------------------------------------------------- properties */

    static void assertConserved(List<Map<String, Object>> rows, Map<String, int[]> blocked, String at) {
        long blockers = 0, rules = 0;
        for (var row : rows) {
            assertTrue((long) row.get("blockers") > 0, at + " row with no blocker " + row);
            blockers += (long) row.get("blockers"); rules += (long) row.get("blockedRules");
        }
        assertEquals(blocked.size(), blockers, at + " blockers");
        assertEquals(blocked.values().stream().mapToLong(c -> c[0]).sum(), rules, at + " blockedRules");
    }

    static final Comparator<Map<String, Object>> ORDER = Comparator.<Map<String, Object>>comparingLong(r -> -(long) r.get("blockedRules"))
        .thenComparing(r -> (String) r.get("class")).thenComparing(r -> (String) r.get("cell")).thenComparing(r -> (String) r.get("status"))
        .thenComparing(r -> (String) r.get("type")).thenComparing(r -> (String) r.get("nativeType")).thenComparing(r -> String.valueOf(r.get("partialPrior")));

    @Test void countsAreConserved() {
        for (long seed : SEEDS) for (int index = 0; index < SNAPSHOTS; index++) {
            String at = "seed " + seed + " snapshot " + index;
            var snapshot = random(seed, index);
            var blocked = arbitraryBlocked(snapshot, new Random(seed + index));
            assertConserved(PolicyBlockerSplit.split(snapshot, blocked), blocked, at);
            var real = blockedOf(snapshot);
            assertConserved(PolicyBlockerSplit.split(snapshot, real), real, at);
            JsonNode page = mapper.valueToTree(body(snapshot));
            long blockers = 0, rules = 0;
            for (var row : page.path("blockers").path("split")) { blockers += row.path("blockers").asLong(); rules += row.path("blockedRules").asLong(); }
            assertEquals(page.path("blockers").path("distinct").asLong(), blockers, at + " page blockers");
            assertEquals(real.values().stream().mapToLong(c -> c[0]).sum(), rules, at + " page blockedRules");
        }
    }

    @Test void theSplitIsDeterministicAndOrdered() {
        for (long seed : SEEDS) for (int index = 0; index < SNAPSHOTS; index++) {
            String at = "seed " + seed + " snapshot " + index;
            var random = new Random(seed - index);
            var snapshot = random(seed, index);
            var blocked = arbitraryBlocked(snapshot, new Random(seed + index));
            var rows = PolicyBlockerSplit.split(snapshot, blocked);
            var again = PolicyBlockerSplit.split(reordered(snapshot, random), shuffled(blocked, random));
            assertEquals(rows, again, at);
            assertEquals(rows.stream().sorted(ORDER).toList(), rows, at + " order");
        }
    }

    static final Pattern EXTRA_CELL = Pattern.compile("extra:(?:[a-z0-9/_-]{1,60}|UNKNOWN)");

    static void assertVocabulary(Map<String, Object> row, String at) {
        String cls = (String) row.get("class"), cell = (String) row.get("cell");
        assertTrue(PolicyHygiene.REASONS.contains(cls) || cls.equals("UNKNOWN") || cls.equals("analysis budget"), at + " class " + row);
        assertTrue(PolicyBlockerSplit.CELLS.contains(cell) || EXTRA_CELL.matcher(cell).matches(), at + " cell " + row);
        assertTrue(PolicyBlockerSplit.STATUSES.contains((String) row.get("status")), at + " status " + row);
        for (String field : List.of("type", "nativeType")) {
            String token = (String) row.get(field);
            assertTrue(token.equals("NONE") || token.equals("MISSING") || token.equals("UNKNOWN") || PolicyBlockerSplit.TYPE.matcher(token).matches(),
                at + " " + field + " " + row);
        }
        Object partial = row.get("partialPrior");
        assertTrue(partial instanceof Boolean || "UNKNOWN".equals(partial), at + " partialPrior " + row);
    }

    @Test void everyTokenIsFromTheClosedVocabulary() {
        for (long seed : SEEDS) for (int index = 0; index < SNAPSHOTS; index++) {
            String at = "seed " + seed + " snapshot " + index;
            var snapshot = random(seed, index);
            for (var row : PolicyBlockerSplit.split(snapshot, arbitraryBlocked(snapshot, new Random(seed + index)))) assertVocabulary(row, at);
            for (var row : PolicyBlockerSplit.split(snapshot, blockedOf(snapshot))) assertVocabulary(row, at);
        }
    }

    /* ---------------------------------------------------------------- non-vacuity floors, one test each so a failure names its floor */

    private static final class Seen {
        int withRows, partialTrue, partialFalse, missing, cpNative, heldBack;
        final Set<String> classes = new TreeSet<>(), cells = new TreeSet<>();
        public String toString() {
            return "rows " + withRows + ", classes " + classes + ", cells " + cells + ", partial " + partialTrue + "/" + partialFalse
                + ", missing " + missing + ", cpNative " + cpNative + ", heldBack " + heldBack;
        }
    }

    /** What the rows of the analysis' own blockers cover, per seed. */
    private Seen seen(long seed) {
        Seen seen = new Seen();
        for (int index = 0; index < SNAPSHOTS; index++) {
            var snapshot = random(seed, index);
            var rows = PolicyBlockerSplit.split(snapshot, blockedOf(snapshot));
            if (!rows.isEmpty()) seen.withRows++;
            boolean held = false;
            JsonNode shown = mapper.valueToTree(PolicyPrivacy.mask(Map.of("blockers", Map.of("split", rows)), "", names, ips)).path("blockers").path("split");
            for (int i = 0; i < rows.size(); i++) {
                var row = rows.get(i);
                seen.classes.add((String) row.get("class")); seen.cells.add((String) row.get("cell"));
                if (Boolean.TRUE.equals(row.get("partialPrior"))) seen.partialTrue++;
                if (Boolean.FALSE.equals(row.get("partialPrior"))) seen.partialFalse++;
                if ("MISSING".equals(row.get("status"))) seen.missing++;
                else if (!"NONE".equals(row.get("status")) && ("UNKNOWN".equals(row.get("type")) || "UNKNOWN".equals(row.get("nativeType")))) held = true;
                if (snapshot.metadata().vendor().equals("CP") && !"NONE".equals(row.get("nativeType"))) seen.cpNative++;
                if (!shown.get(i).path("type").asText().equals(row.get("type")) || !shown.get(i).path("nativeType").asText().equals(row.get("nativeType"))) held = true;
            }
            if (held) seen.heldBack++;
        }
        return seen;
    }

    @Test void floorSnapshotsWithRows() { for (long seed : SEEDS) { var s = seen(seed); assertTrue(s.withRows >= 150, "seed " + seed + ": " + s); } }
    @Test void floorClasses() { for (long seed : SEEDS) { var s = seen(seed); assertTrue(s.classes.size() >= 6, "seed " + seed + ": " + s); } }
    @Test void floorCells() { for (long seed : SEEDS) { var s = seen(seed); assertTrue(s.cells.size() >= 8, "seed " + seed + ": " + s); } }
    @Test void floorPartialPriorTrue() { for (long seed : SEEDS) { var s = seen(seed); assertTrue(s.partialTrue >= 20, "seed " + seed + ": " + s); } }
    @Test void floorPartialPriorFalse() { for (long seed : SEEDS) { var s = seen(seed); assertTrue(s.partialFalse >= 20, "seed " + seed + ": " + s); } }
    @Test void floorMissingObjects() { for (long seed : SEEDS) { var s = seen(seed); assertTrue(s.missing >= 10, "seed " + seed + ": " + s); } }
    @Test void floorCheckPointNativeTypes() { for (long seed : SEEDS) { var s = seen(seed); assertTrue(s.cpNative >= 15, "seed " + seed + ": " + s); } }
    @Test void floorHeldBackTokens() { for (long seed : SEEDS) { var s = seen(seed); assertTrue(s.heldBack >= 30, "seed " + seed + ": " + s); } }

    /** Several offending extra fields on one rule: the split names the first in sorted key order, whatever order they were stored in. */
    @Test void theExtrasWalkNamesTheFirstFieldInSortedOrder() {
        List<String> offending = List.of("content", "schedule", "vpn", "source-user", "category", "rule-type", "zq-field", "alpha-field",
            "mid/field", "beta_field", "omega-field");
        for (long seed : SEEDS) {
            var random = new Random(seed);
            for (int index = 0; index < 150; index++) {
                String at = "seed " + seed + " case " + index;
                List<String> keys = new ArrayList<>(offending);
                Collections.shuffle(keys, random);
                keys = keys.subList(0, 2 + random.nextInt(5));
                Map<String, List<String>> extras = new LinkedHashMap<>();
                extras.put("from", List.of("any")); extras.put("to", List.of("any"));
                for (String key : keys) extras.put(key, List.of("zq-value"));
                var any = new Cell(List.of("any"), false);
                var rule = new Rule("r1", "uuid-1", 1, RULE_NAME, true, any, any, any, any, "allow", "Log", "", extras);
                var snapshot = new PolicySnapshot(new Metadata("x" + seed + index, "src-1", "MGR-BRAVO-01", "PAN", "ctr-1", "DOM-TANGO-01",
                    "POL-ALPHA-01", NOW.toString(), "a1", List.of()), List.of(new Section("s1", "OBJ-SECTION-01", "Shared", null, List.of(rule))),
                    objects(new Random(1), false));
                var rows = PolicyBlockerSplit.split(snapshot, Map.of("r1", new int[]{1}));
                String first = Collections.min(keys);
                assertEquals("extra:" + first, rows.get(0).get("cell"), at + " " + keys);
                String cls = Set.of("content", "schedule", "vpn").contains(first) ? "time or content constraint"
                    : Set.of("source-user", "category").contains(first) ? "user or category constraint"
                    : first.equals("rule-type") ? "zone rule type constraint" : "unsupported rule constraint";
                assertEquals(cls, rows.get(0).get("class"), at + " " + keys);
            }
        }
    }

    /**
     * The split is diagnostic only: analysis is equal before and after it runs, and the page without {@code blockers.split}
     * equals the page of the same snapshot when the split throws (static mock, no production change).
     */
    @Test void theSplitChangesNoVerdictFindingCountOrEvidence() {
        for (long seed : SEEDS) for (int index = 0; index < SNAPSHOTS; index++) {
            String at = "seed " + seed + " snapshot " + index;
            var snapshot = random(seed, index);
            var before = PolicyHygiene.analyze(snapshot, 90, NOW, 250_000).rules();
            ObjectNode page = mapper.valueToTree(body(snapshot));
            assertEquals(before, PolicyHygiene.analyze(snapshot, 90, NOW, 250_000).rules(), at);
            assertTrue(page.path("blockers").has("split"), at);
            ((ObjectNode) page.get("blockers")).remove("split");
            try (MockedStatic<PolicyBlockerSplit> broken = mockStatic(PolicyBlockerSplit.class, invocation -> { throw new IllegalStateException("split"); })) {
                JsonNode without = mapper.valueToTree(body(snapshot));
                assertFalse(without.path("blockers").has("split"), at + " the split did not throw");
                assertEquals(without, page, at);
            }
        }
    }

    @Test void noPlantedValueReachesTheMaskedPageAndNoMarkerReachesARow() throws Exception {
        for (long seed : SEEDS) for (int index = 0; index < SNAPSHOTS; index++) {
            String at = "seed " + seed + " snapshot " + index;
            var snapshot = random(seed, index);
            var body = body(snapshot);
            String masked = mapper.writeValueAsString(PolicyPrivacy.mask(body, "", names, ips));
            for (String marker : MARKERS) assertFalse(masked.contains(marker), at + " masked page carries " + marker);
            for (String hostile : HOSTILE_TYPES) assertFalse(masked.contains(hostile), at + " masked page carries " + hostile);
            // Also every blocker, not only the ones this snapshot's analysis names.
            var rows = PolicyBlockerSplit.split(snapshot, arbitraryBlocked(snapshot, new Random(seed + index)));
            String projected = mapper.writeValueAsString(PolicyPrivacy.mask(Map.of("blockers", Map.of("split", rows)), "", names, ips));
            for (String marker : MARKERS) assertFalse(projected.contains(marker), at + " masked rows carry " + marker);
            for (String hostile : HOSTILE_TYPES) assertFalse(projected.contains(hostile), at + " masked rows carry " + hostile);
            // Unmasked rows: a marker inside a longer text never gets through; a whole stored token only if it matches TYPE.
            String raw = mapper.writeValueAsString(rows);
            for (String marker : List.of(RULE_NAME, OBJECT_NAME, ADDRESS, COMMENT)) assertFalse(raw.contains(marker), at + " raw rows carry " + marker);
            for (var row : rows) for (var value : row.values()) assertFalse(UID.equals(value), at + " raw rows carry the uid " + row);
        }
    }

    /* ---------------------------------------------------------------- behaviour the text is silent about, pinned, not decided */

    private List<JsonNode> storedType(String token) {
        var any = new Cell(List.of("any"), false);
        var odd = new Rule("r1", "uuid-1", 1, "OBJ-RULE-1", true, new Cell(List.of("odd"), false), any, any, new Cell(List.of(), false),
            "Accept", "Log", "", Map.of("install-on", List.of("any"), "time", List.of("any")));
        var objects = Map.of("any", obj("any", "any", List.of(), List.of(), "RESOLVED"),
            "odd", obj("odd", token, List.of(), List.of("native-type: " + token), "UNRESOLVED"));
        var snapshot = new PolicySnapshot(new Metadata("o-" + token, "src-1", "MGR-BRAVO-01", "CP", "ctr-1", "DOM-TANGO-01", "POL-ALPHA-01",
            NOW.toString(), "a1", List.of()), List.of(new Section("s1", "OBJ-SECTION-01", "CP access layer", null, List.of(odd))), objects);
        var rows = PolicyBlockerSplit.split(snapshot, Map.of("r1", new int[]{1}));
        return List.of(mapper.<JsonNode>valueToTree(rows.get(0)),
            mapper.valueToTree(PolicyPrivacy.mask(Map.of("blockers", Map.of("split", rows)), "", names, ips)).path("blockers").path("split").get(0));
    }

    @Test void OBSERVED_theUnmaskedRowShowsANameShapedTypeThatMatchesThePatternAndTheMaskedRowDoesNot() {
        String token = "ZQ-HOST-" + 9931;
        var rows = storedType(token);
        assertEquals(token, rows.get(0).path("type").asText()); assertEquals(token, rows.get(0).path("nativeType").asText());
        assertEquals("UNKNOWN", rows.get(1).path("type").asText()); assertEquals("UNKNOWN", rows.get(1).path("nativeType").asText());
    }

    @Test void OBSERVED_theMaskedRowShowsALowercaseHyphenWordOrCpmiLettersEvenIfItIsAName() {
        for (String token : List.of("zq-core-switch", "CpmiZqSecretName")) {
            var shown = storedType(token).get(1);
            assertEquals(token, shown.path("type").asText()); assertEquals(token, shown.path("nativeType").asText());
        }
    }

    @Test void OBSERVED_theMaskedRowShowsAnExtraFieldKeyThatMatchesTheKeyPattern() {
        Map<String, Object> row = new LinkedHashMap<>(Map.of("class", "unsupported rule constraint", "cell", "extra:zq-host-9931",
            "status", "NONE", "type", "NONE", "nativeType", "NONE", "partialPrior", false, "blockers", 1, "blockedRules", 1));
        var shown = mapper.valueToTree(PolicyPrivacy.mask(Map.of("blockers", Map.of("split", List.of(row))), "", names, ips)).path("blockers").path("split").get(0);
        assertEquals("extra:zq-host-9931", shown.path("cell").asText());
    }
}
