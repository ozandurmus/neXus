package com.securityexpert.nexus.ui2.service.policy;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import static com.securityexpert.nexus.ui2.policy.PolicySnapshot.*;
import static org.junit.jupiter.api.Assertions.*;
import org.junit.jupiter.api.Test;
import java.util.regex.Pattern;
import java.io.IOException;
import java.nio.file.*;
import java.util.*;

/**
 * A seeded oracle for Rule object usage, One-rule mode ({@code docs/design/RULE_OBJECT_USAGE_CONTRACT.md}, FROZEN 2026-11-13).
 * The one property the contract is built on: an object is {@code NOT_SEEN} only when it is fully resolved, auditable and
 * no attributed flow falls inside it. A false {@code NOT_SEEN} becomes a cleanup decision (recertification contract 3.4).
 *
 * <p>The model below is written from the contract, independent of {@link OfflineAnalysis}: a tiny address universe
 * (192.0.2.0 to 192.0.2.63, four /28 subnets) and a tiny port universe are enumerated by brute force, every object is a
 * plain set, a flow is inside an object when its value is a member of that set. Fixed seeds; every failure prints the
 * seed and the generated case.
 *
 * <p>Traceability, ROU-1 .. ROU-9 (status as of 2026-11-29):
 * <table>
 *   <caption>Which test proves which acceptance criterion</caption>
 *   <tr><th>Id</th><th>Test</th><th>Status</th></tr>
 *   <tr><td>ROU-1</td><td>{@code RuleObjectUsageOracleTest#nearMissAndAmbiguousIdentifiersAreRefusedNeverGuessed};
 *       {@code OfflineAnalysisTest#oneRuleRefusesUnknownAndAmbiguousIdentifiers}</td><td>PROVEN</td></tr>
 *   <tr><td>ROU-2</td><td>Attribution follows the log: {@code #generatedRulebasesAndLogsMatchTheBruteForceOracle} (independent log-decides model over usable-chosen,
 *       usable-other, empty, unknown and ambiguous rule values, rows the engine cannot decide, and the metamorphic check that rows given to another rule
 *       change no member state), {@code #logAttributionFollowsTheRuleIdentityColumn}, {@code #aRowTheLogGivesToAnotherRuleIsNotAttributed},
 *       {@code #aRowTheLookupCannotDecideIsAttributedByTheLogAndStillCountedUnknown}, {@code #aRowTheLogGivesNoUsableAnswerForStaysWithTheLookupEngine},
 *       {@code #aMalformedRowIsNeverAttributedWhateverTheLogSays}. Disagreements counted, never resolved:
 *       {@code #logAttributionDisagreementsAreCountedNeverResolved} and the agreement / disagreement / unknown counters of the oracle.
 *       Flows the log gives to the chosen rule that cannot be attributed (IPv6, other protocol) stay UNKNOWN, never NOT_SEEN:
 *       {@code #logNamingTheRuleForFlowsNoIntervalCanBeBuiltForNeverLeavesNotSeen}</td>
 *       <td>PROVEN (automated validation only)</td></tr>
 *   <tr><td>ROU-3</td><td>{@code RuleObjectUsageOracleTest#generatedRulebasesAndLogsMatchTheBruteForceOracle},
 *       {@code #unresolvedCyclicDeepIncompleteAndOverBudgetNeverShowNotSeen}, {@code #negatedAnyIpv6AndNonTcpUdpMembersAreNotAuditable};
 *       {@code OfflineAnalysisTest#oneRuleNestedGroupShowsUsedAndNotSeenMembers}</td><td>PROVEN</td></tr>
 *   <tr><td>ROU-4</td><td>{@code RuleObjectUsageOracleTest#unresolvedCyclicDeepIncompleteAndOverBudgetNeverShowNotSeen};
 *       {@code OfflineAnalysisTest#oneRuleUnresolvedMemberIsUnknownAndNothingBelowItIsNotSeen},
 *       {@code OfflineAnalysisTest#oneRuleIncompleteSnapshotCollectionIsUnknown}</td><td>PROVEN</td></tr>
 *   <tr><td>ROU-5</td><td>{@code RuleObjectUsageOracleTest#generatedRulebasesAndLogsMatchTheBruteForceOracle} (serialized result holds
 *       no input line, header or mapping value);
 *       {@code OfflineAnalysisTest#wholePolicyOutputIsUnchangedExceptModeAndStoredAggregatesKeepForbiddenKeysOut};
 *       the V146 CHECK: {@code OfflineAnalysisSchemaTest#migrationIsIdempotentRollbackSafeGrantsAppWritesAndAuditsDeletionWithoutAggregates}</td>
 *       <td>PROVEN</td></tr>
 *   <tr><td>ROU-6</td><td>Masked half: {@code OfflineAnalysisApiTest#realGateRefusesViewerUploadDeleteAndMasksStoredReads},
 *       {@code OfflineAnalysisControllerTest#objectUsageEntriesKeepStatesAndLinksButPseudonymizeNames},
 *       {@code OfflineAnalysisControllerTest#projectionMasksEveryObservedAddressNameFilenameAndUploader},
 *       {@code AiviewInsightsOfflineTopologySweepTest#noPlantedRawValueSurvivesInInsightsOfflineTopologyAndSystemLogPlanes};
 *       Raw-view half and the file: {@code OfflineAnalysisRawViewApiTest#everyRoleWithPolicyReadExceptTheReplayViewerSeesRealObservedValuesAndTheReplayViewerSeesMaskedOnes},
 *       {@code OfflineAnalysisRawViewApiTest#theListRouteGivesTheSameRawAndMaskedPair},
 *       {@code OfflineAnalysisRawViewApiTest#aRoleWithoutPolicyReadAndAnAnonymousCallerGetNoAnswerAtAll},
 *       {@code OfflineAnalysisRawViewApiTest#noRouteReturnsTheUploadedFileAndTheStoredResultCarriesNoFileKey}</td>
 *       <td>PROVEN (same input per role through the real gate chain: security_admin, onboarding_admin and the root identity see the real
 *       values, the replay viewer the masked ones; one pinned observation, {@code OBSERVED_anIdentityHoldingReplayViewerAndARawViewRoleIsMasked})</td></tr>
 *   <tr><td>ROU-7</td><td>{@code LegacyRoutes.test.ts} ("Offline analysis is Rule object usage in Whole policy mode, its parameters kept")</td><td>PROVEN</td></tr>
 *   <tr><td>ROU-8</td><td>{@code RuleObjectUsageOracleTest#wholePolicyResultOnAFixedFixtureIsPinned};
 *       {@code OfflineAnalysisTest#wholePolicyOutputIsUnchangedExceptModeAndStoredAggregatesKeepForbiddenKeysOut}</td><td>PINNED</td></tr>
 *   <tr><td>ROU-9</td><td>{@code RuleObjectUsageOracleTest#eachVendorPresetCitesItsMeasurementRecord}</td><td>PROVEN (each preset in the mapping code cites an existing measurement record)</td></tr>
 * </table>
 * The wording rule: the contract sentence "Not seen in the uploaded period. This is not proof ..." is a frontend constant
 * ({@code NOT_SEEN_WORDING}, {@code RuleUsageResult.tsx}, pinned by {@code RuleUsage.test.tsx}); the result document carries
 * {@link OfflineAnalysis#ATTRIBUTION} ("Unseen means not seen in attributed flows only"), asserted here on every analysis.
 */
class RuleObjectUsageOracleTest {
    // ---------------------------------------------------------------- columns (distinctive, so a leak is visible)
    static final String H_SRC = "c_src_q1", H_DST = "c_dst_q2", H_PORT = "c_prt_q3", H_PROTO = "c_pro_q4", H_COUNT = "c_cnt_q5", H_RULE = "c_rul_q6";
    static Map<String, String> mapping(boolean identity) {
        var m = new HashMap<String, String>(Map.of("source", H_SRC, "destination", H_DST, "port", H_PORT, "protocol", H_PROTO, "count", H_COUNT));
        if (identity) m.put("rule", H_RULE);
        return m;
    }
    static String header(boolean identity) { return String.join(",", H_SRC, H_DST, H_PORT, H_PROTO, H_COUNT) + (identity ? "," + H_RULE : "") + "\n"; }
    static final String[] RULE_IDS = {"ra", "rb", "rc"}, RULE_NAMES = {"OBJ-RULE-ONE", "OBJ-RULE-TWO", "OBJ-RULE-TWO"};
    static final String[] DIM = {"source", "destination", "service"};
    static final Set<String> STATES = Set.of("USED", "NOT_SEEN", "NOT_AUDITABLE", "UNKNOWN");

    // ---------------------------------------------------------------- tiny PRNG
    static final class Rng {
        private long s;
        Rng(long seed) { s = seed * 0x9E3779B97F4A7C15L + 0x2545F4914F6CDD1DL; if (s == 0) s = 1; for (int i = 0; i < 4; i++) next(); }
        long next() { s ^= s << 13; s ^= s >>> 7; s ^= s << 17; return s; }
        int n(int bound) { return (int) Long.remainderUnsigned(next(), bound); }
        boolean chance(int percent) { return n(100) < percent; }
        <T> T pick(List<T> list) { return list.get(n(list.size())); }
    }

    // ---------------------------------------------------------------- the model
    record MObj(boolean any, List<String> members, Set<Integer> leaf) {}
    enum Kind { FLOW, V6, PROTO, BAD_PORT, BAD_ADDR, BAD_COUNT, SHORT }
    static final class Row {
        final Kind kind; final String src, dst, port, proto, count, rule; final int srcOff, dstOff, svc; final long weight;
        Row(Kind kind, String src, String dst, String port, String proto, String count, String rule, int srcOff, int dstOff, int svc, long weight) {
            this.kind = kind; this.src = src; this.dst = dst; this.port = port; this.proto = proto; this.count = count; this.rule = rule;
            this.srcOff = srcOff; this.dstOff = dstOff; this.svc = svc; this.weight = weight;
        }
        boolean invalid() { return kind.ordinal() >= Kind.BAD_PORT.ordinal(); }
        int value(int dimension) { return dimension == 0 ? srcOff : dimension == 1 ? dstOff : svc; }
        String line(boolean identity) {
            if (kind == Kind.SHORT) return src + "," + dst;
            return String.join(",", src, dst, port, proto, count) + (identity ? "," + rule : "");
        }
    }
    static String addrText(int offset) {
        return offset >= 0 ? "192.0.2." + offset : offset == -1 ? "198.51.100.8" : offset == -2 ? "203.0.113.8" : "198.51.100.77";
    }

    static final class Case {
        final long seed; final boolean identity; final Rng r;
        final Map<String, PolicyObject> objects = new LinkedHashMap<>(); final Map<String, MObj> model = new HashMap<>();
        final List<List<List<String>>> refs = new ArrayList<>(); final boolean[] negated = new boolean[3];
        final String[] uuids = {"uuid-ra", "uuid-rb", "uuid-rc"};
        int chosen; String identifier; final List<Row> rows = new ArrayList<>();
        List<CollectionFailure> failures = List.of();
        final List<String> addressPool = new ArrayList<>(), servicePool = new ArrayList<>(), leaves = new ArrayList<>();
        Case(long seed, boolean identity) { this.seed = seed; this.identity = identity; r = new Rng(seed); }

        void addLeaf(String id, String type, Set<Integer> set, String... values) {
            objects.put(id, new PolicyObject(id, "OBJ-" + type.toUpperCase(Locale.ROOT) + "-" + id.toUpperCase(Locale.ROOT), type, List.of(), List.of(values), "RESOLVED"));
            model.put(id, new MObj(false, List.of(), set));
        }
        void addGroup(String id, String type, List<String> members) {
            objects.put(id, new PolicyObject(id, "OBJ-GRP-" + id.toUpperCase(Locale.ROOT), type, members, List.of(), "RESOLVED"));
            model.put(id, new MObj(false, members, null));
        }
        /** Brute-force set of an object: null is "everything" (the any object). */
        Set<Integer> set(String id) {
            var o = model.get(id);
            if (o.any()) return null;
            if (o.leaf() != null) return o.leaf();
            var out = new HashSet<Integer>();
            for (String member : o.members()) { var s = set(member); if (s == null) return null; out.addAll(s); }
            return out;
        }
        Set<Integer> cellSet(int rule, int dim) {
            var out = new HashSet<Integer>();
            for (String id : refs.get(rule).get(dim)) { var s = set(id); if (s == null) return null; out.addAll(s); }
            return out;
        }
        Rule rule(int i) {
            Cell source = new Cell(refs.get(i).get(0), i == chosen && negated[0]), destination = new Cell(refs.get(i).get(1), i == chosen && negated[1]),
                service = new Cell(refs.get(i).get(2), i == chosen && negated[2]);
            return new Rule(RULE_IDS[i], uuids[i], i + 1, RULE_NAMES[i], true, source, destination, service, new Cell(List.of("any"), false),
                i == 2 ? "deny" : "allow", "Log", "", Map.of("from", List.of("any"), "to", List.of("any")));
        }
        PolicySnapshot snapshot() {
            var base = PolicyLookupTest.pan(rule(0), rule(1), rule(2));
            return new PolicySnapshot(base.metadata(), base.sections(), objects, failures);
        }
        String text() {
            var sb = new StringBuilder(header(identity));
            for (Row row : rows) sb.append(row.line(identity)).append('\n');
            return sb.toString();
        }
        Map<String, Object> run(boolean oneRule) throws Exception {
            return OfflineAnalysis.analyze(snapshot(), OfflineAnalysisTest.csv(text()), mapping(identity), oneRule ? identifier : null);
        }
        String describe() {
            var sb = new StringBuilder("seed=" + seed + " identity=" + identity + " chosen=" + RULE_IDS[chosen] + " identifier=" + identifier + " negated=" + Arrays.toString(negated)
                + " failures=" + failures.size() + "\n");
            for (int i = 0; i < 3; i++) sb.append(" rule ").append(RULE_IDS[i]).append(" ").append(refs.get(i)).append("\n");
            if (objects.size() <= 60) for (var o : objects.values()) sb.append("  ").append(o.id()).append(' ').append(o.type()).append(' ').append(o.members()).append(o.values()).append(' ').append(o.status()).append("\n");
            else sb.append("  (").append(objects.size()).append(" objects)\n");
            sb.append(" rows:");
            for (int i = 0; i < Math.min(rows.size(), 80); i++) sb.append(" [").append(rows.get(i).line(identity)).append("]");
            return sb.toString();
        }
    }

    static final List<Integer> PORTS = new ArrayList<>();
    static { for (int p = 20; p <= 45; p++) PORTS.add(p); PORTS.addAll(List.of(53, 67, 68, 80, 443, 8080)); }

    /** A well-formed, fully resolvable three-rule rulebase and a log; every rule is evaluable, so attribution is by the lookup engine alone. */
    static Case generate(long seed, boolean identity) {
        var c = new Case(seed, identity); var r = c.r;
        c.objects.put("any", new PolicyObject("any", "OBJ-ANY-01", "any", List.of(), List.of(), "RESOLVED")); c.model.put("any", new MObj(true, List.of(), null));
        // Address leaves: 8 hosts, 3 ranges, 3 of the 4 /28 subnets; one host is forced inside a subnet so an overlapping pair exists.
        var blocks = new ArrayList<>(List.of(0, 16, 32, 48)); Collections.shuffle(blocks, new Random(seed));
        for (int i = 0; i < 3; i++) {
            int b = blocks.get(i); var set = new HashSet<Integer>(); for (int k = 0; k < 16; k++) set.add(b + k);
            c.addLeaf("n" + i, "network", set, "ip-netmask: 192.0.2." + b + "/28"); c.leaves.add("n" + i);
        }
        for (int i = 0; i < 8; i++) {
            int off = i == 0 ? blocks.get(0) + r.n(16) : r.n(64);
            c.addLeaf("h" + i, i % 2 == 0 ? "address" : "host", Set.of(off), "ipv4-address: 192.0.2." + off); c.leaves.add("h" + i);
        }
        for (int i = 0; i < 3; i++) {
            int lo = r.n(54), hi = lo + 1 + r.n(9); var set = new HashSet<Integer>(); for (int k = lo; k <= hi; k++) set.add(k);
            c.addLeaf("a" + i, "address-range", set, "ip-range: 192.0.2." + lo + "-192.0.2." + hi); c.leaves.add("a" + i);
        }
        var shuffled = new ArrayList<>(c.leaves); Collections.shuffle(shuffled, new Random(seed + 1));
        c.addGroup("g1", "group", shuffled.subList(0, 2 + r.n(2)));
        c.addGroup("g2", "group", List.of("g1", shuffled.get(5)));
        // g3 shares a member with g1 and nests g2 (depth 3: g3 > g2 > g1 > leaf).
        c.addGroup("g3", "group", List.of("g2", shuffled.get(6), shuffled.get(0)));
        c.addressPool.addAll(c.leaves); c.addressPool.addAll(List.of("g1", "g2", "g3"));
        // Services.
        for (int i = 0; i < 6; i++) {
            boolean udp = r.chance(40); var set = new HashSet<Integer>(); var items = new ArrayList<String>();
            for (int k = 0, n = 1 + r.n(2); k < n; k++) {
                if (r.chance(50)) { int p = r.pick(PORTS); items.add(String.valueOf(p)); set.add((udp ? 100000 : 0) + p); }
                else { int lo = 20 + r.n(15), hi = lo + 1 + r.n(6); items.add(lo + "-" + hi); for (int p = lo; p <= hi; p++) set.add((udp ? 100000 : 0) + p); }
            }
            String ports = String.join(",", items), proto = udp ? "udp" : "tcp";
            if (r.chance(50)) c.addLeaf("sv" + i, "service", set, "protocol: " + proto, "port: " + ports);
            else c.addLeaf("sv" + i, "service", set, "protocol/" + proto + "/port: " + ports);
            c.servicePool.add("sv" + i);
        }
        c.addGroup("sg1", "service-group", List.of("sv0", "sv1")); c.addGroup("sg2", "service-group", List.of("sg1", "sv2", "sv0"));
        c.servicePool.addAll(List.of("sg1", "sg2"));
        // Rule cells: rules ra and rb random, rc is any/any/any deny.
        for (int i = 0; i < 3; i++) {
            var rule = new ArrayList<List<String>>();
            for (int d = 0; d < 3; d++) {
                if (i == 2) { rule.add(List.of("any")); continue; }
                var pool = new ArrayList<>(d == 2 ? c.servicePool : c.addressPool); Collections.shuffle(pool, new Random(seed * 31 + i * 7 + d));
                var cell = new ArrayList<>(pool.subList(0, 1 + r.n(3)));
                if (r.chance(8)) cell.set(0, "any");
                rule.add(cell);
            }
            c.refs.add(rule);
        }
        c.chosen = r.chance(50) ? 0 : 1; c.identifier = r.chance(50) ? RULE_IDS[c.chosen] : c.uuids[c.chosen];
        fillRows(c);
        return c;
    }

    static void fillRows(Case c) {
        var r = c.r; int n = 5 + r.n(56);
        // usable (id, uuid, unique name), empty, a value no rule answers to, and a name two rules share (ambiguous).
        var reported = List.of("ra", "uuid-ra", "OBJ-RULE-ONE", "rb", "uuid-rb", "OBJ-RULE-TWO", "", "rc", "uuid-rc", "zz-no-such-rule", "RA");
        for (int i = 0; i < n; i++) {
            String rule = r.pick(reported); long weight = 1 + r.n(9); String count = String.valueOf(weight);
            int roll = r.n(100);
            if (roll < 70) {
                int target = r.n(3) < 2 ? (r.chance(60) ? c.chosen : 1 - c.chosen) : 2;
                int src = pickAddr(c, c.cellSet(target, 0)), dst = pickAddr(c, c.cellSet(target, 1)), svc = pickSvc(c, c.cellSet(target, 2));
                boolean udp = svc >= 100000; int port = svc % 100000;
                String proto = udp ? r.pick(List.of("udp", "UDP", "17")) : r.pick(List.of("tcp", "TCP", "6"));
                c.rows.add(new Row(Kind.FLOW, addrText(src), addrText(dst), String.valueOf(port), proto, count, rule, src, dst, svc, weight));
            } else if (roll < 76) {
                String v6 = "2001:db8::" + (1 + r.n(9)); boolean first = r.chance(50);
                c.rows.add(new Row(Kind.V6, first ? v6 : "192.0.2.5", first ? "198.51.100.8" : v6, "443", "tcp", count, rule, 0, 0, 0, weight));
            } else if (roll < 82) {
                c.rows.add(new Row(Kind.PROTO, "192.0.2.5", "198.51.100.8", "53", r.pick(List.of("icmp", "gre", "50", "ICMP")), count, rule, 0, 0, 0, weight));
            } else if (roll < 86) {
                c.rows.add(new Row(Kind.BAD_PORT, "192.0.2.5", "198.51.100.8", r.pick(List.of("70000", "abc", "-1", "", "4x")), "tcp", count, rule, 0, 0, 0, weight));
            } else if (roll < 90) {
                c.rows.add(new Row(Kind.BAD_ADDR, r.pick(List.of("192.0.2.256", "host", "1.2.3", "192.0.2.01", "zz::1")), "198.51.100.8", "443", "tcp", count, rule, 0, 0, 0, weight));
            } else if (roll < 94) {
                c.rows.add(new Row(Kind.BAD_COUNT, "192.0.2.5", "198.51.100.8", "443", "tcp", r.pick(List.of("0", "x", "-1", "1e3", "")), rule, 0, 0, 0, weight));
            } else c.rows.add(new Row(Kind.SHORT, "192.0.2.5", "198.51.100.8", "", "", "", rule, 0, 0, 0, weight));
        }
    }
    private static int pickAddr(Case c, Set<Integer> s) {
        var r = c.r;
        if (s != null && !s.isEmpty() && r.chance(75)) return new ArrayList<>(new TreeSet<>(s)).get(r.n(s.size()));
        return r.chance(8) ? -1 - r.n(3) : r.chance(88) ? r.n(64) : 64 + r.n(100);
    }
    private static int pickSvc(Case c, Set<Integer> s) {
        var r = c.r;
        if (s != null && !s.isEmpty() && r.chance(75)) return new ArrayList<>(new TreeSet<>(s)).get(r.n(s.size()));
        return (r.chance(35) ? 100000 : 0) + r.pick(PORTS);
    }

    // ---------------------------------------------------------------- expectations
    static final class Exp {
        long rows, invalid, flows, attributed, other, unknown, unknownOnly, agree, disagree, cmpUnknown, logGap, statUnknown, engineFlows; final long[] perRule = new long[3];
        /** Whole-policy mode with a rule column (L7): flows the log gave to a rule that no interval could be built for, and rows (weighted by count) whose attribution differs from the engine-only one. */
        final long[] gapByRule = new long[3], changedRows = new long[3];
        final List<Row> attributedRows = new ArrayList<>(); final List<List<Row>> byRule = List.of(new ArrayList<>(), new ArrayList<>(), new ArrayList<>());
        final List<Row> setAsideByLog = new ArrayList<>();
        /** One-rule mode (ROU-10): rows the log gives to another rule while the engine decides the chosen rule; they set aside, never attribute, and make the objects they fall in UNKNOWN. */
        final List<Row> engineOwn = new ArrayList<>(); long engineOwnWeight;
        final Map<Kind, Integer> kinds = new EnumMap<>(Kind.class); final Map<String, Long> tags = new TreeMap<>();
        void tag(String key) { tags.merge(key, 1L, Long::sum); }
    }
    static final int EMPTY = -1, UNKNOWN_NAME = -2, AMBIGUOUS = -3;
    /** What the log's rule column says: a rule index (0..2) when the value resolves to exactly one rule, else EMPTY, UNKNOWN_NAME (no rule answers to it) or AMBIGUOUS (two rules do). */
    static int logAnswer(String reported) {
        return switch (reported) {
            case "ra", "uuid-ra", "OBJ-RULE-ONE" -> 0; case "rb", "uuid-rb" -> 1; case "rc", "uuid-rc" -> 2;
            case "" -> EMPTY; case "OBJ-RULE-TWO" -> AMBIGUOUS; default -> UNKNOWN_NAME;
        };
    }
    /**
     * The contract, section 4 / ROU-2, as an independent model. One-rule mode with a rule identity column: a usable log answer decides which rule
     * the row belongs to (the chosen rule, or another one that sets it aside); an empty, unknown or ambiguous value gives no answer and the lookup
     * engine's deciding rule attributes. The counters compare the log with the engine for every row, whoever the row is attributed to.
     */
    static Exp expect(Case c, boolean oneRule) {
        var e = new Exp(); boolean engineBlind = !c.failures.isEmpty();
        for (Row row : c.rows) {
            e.rows++; e.kinds.merge(row.kind, 1, Integer::sum);
            if (row.invalid()) { e.invalid++; continue; }
            e.flows += row.weight;
            int log = c.identity ? logAnswer(row.rule) : EMPTY;
            boolean logChosen = oneRule && log == c.chosen, logOther = oneRule && log >= 0 && log != c.chosen, logWhole = !oneRule && log >= 0;
            if (row.kind == Kind.FLOW) e.engineFlows += row.weight;
            if (oneRule && c.identity) e.tag("log:" + (log >= 0 ? (logChosen ? "chosen" : "other") : log == EMPTY ? "empty" : log == UNKNOWN_NAME ? "unknown" : "ambiguous"));
            if (row.kind != Kind.FLOW || engineBlind) {
                // The lookup engine says UNKNOWN (IPv6, a protocol other than tcp/udp, or an incomplete snapshot).
                e.unknown += row.weight; if (c.identity) e.cmpUnknown += row.weight;
                if (!oneRule && row.kind != Kind.FLOW) e.statUnknown += row.weight;
                if (logChosen && row.kind != Kind.FLOW) { e.logGap += row.weight; e.unknownOnly += row.weight; e.tag("engineUnknown:logChosenNotRepresentable"); }
                else if (logChosen) { attribute(e, row, c.chosen, oneRule, c); e.tag("engineUnknown:attributedByLog"); }
                else if (logOther) { e.other += row.weight; e.setAsideByLog.add(row); }
                else if (logWhole && row.kind != Kind.FLOW) { e.gapByRule[log] += row.weight; e.unknownOnly += row.weight; }
                else if (logWhole) { attribute(e, row, log, false, c); e.changedRows[log] += row.weight; }
                else e.unknownOnly += row.weight;
                continue;
            }
            int decider = 2;
            for (int i = 0; i < 2; i++) {
                boolean in = true;
                for (int d = 0; d < 3; d++) { var s = c.cellSet(i, d); in &= s == null || s.contains(row.value(d)); }
                if (in) { decider = i; break; }
            }
            if (c.identity) {
                int named = logAnswer(row.rule);
                if (named == EMPTY || named == AMBIGUOUS) e.cmpUnknown += row.weight; else if (named == decider) e.agree += row.weight; else e.disagree += row.weight;
            }
            int owner = !oneRule ? (logWhole ? log : decider) : logChosen ? c.chosen : logOther ? log : decider;
            if (logWhole && log != decider) { e.changedRows[log] += row.weight; e.changedRows[decider] += row.weight; }
            if (oneRule && owner != c.chosen) {
                e.other += row.weight; if (logOther) e.setAsideByLog.add(row);
                if (logOther && decider == c.chosen) { e.tag("engineChosen:setAsideByLog"); e.engineOwn.add(row); e.engineOwnWeight += row.weight; }
                continue;
            }
            if (oneRule && logChosen && decider != c.chosen) e.tag("engineOther:attributedByLog");
            attribute(e, row, owner, oneRule, c);
        }
        return e;
    }
    private static void attribute(Exp e, Row row, int owner, boolean oneRule, Case c) {
        e.attributed += row.weight; e.perRule[owner] += row.weight; e.byRule.get(owner).add(row);
        if (owner == c.chosen || !oneRule) e.attributedRows.add(row);
    }
    static Map<String, Object> entry(String dimension, String id, String name, String parent, int depth, String state, long flows, String reason) {
        var e = new LinkedHashMap<String, Object>();
        e.put("dimension", dimension); e.put("objectId", id); e.put("name", name); e.put("parentId", parent); e.put("depth", depth);
        e.put("state", state); e.put("flowCount", flows); e.put("reason", reason);
        return e;
    }
    /** The log names the chosen rule for flows nobody attributed (the engine decided another rule, or could not decide): a member without an attributed flow is then UNKNOWN, never NOT_SEEN. */
    static final String LOG_GAP = "the log names this rule for flows that could not be attributed (IPv6 or a protocol other than TCP or UDP)";
    static String engineOwnReason(long rows) { return "the log gives " + rows + " rows to another rule while the lookup engine decides this rule"; }
    static List<Map<String, Object>> expectUsage(Case c, Exp exp) {
        var out = new ArrayList<Map<String, Object>>();
        for (int d = 0; d < 3; d++) for (String ref : c.refs.get(c.chosen).get(d)) walk(c, out, d, ref, null, 0, exp);
        return out;
    }
    static void walk(Case c, List<Map<String, Object>> out, int d, String id, String parent, int depth, Exp exp) {
        var o = c.objects.get(id); var m = c.model.get(id);
        var e = entry(DIM[d], id, o.name(), parent, depth, "UNKNOWN", 0, ""); out.add(e);
        if (m.any()) { e.put("state", "NOT_AUDITABLE"); e.put("reason", "any"); return; }
        for (String child : m.members()) walk(c, out, d, child, id, depth + 1, exp);
        var s = c.set(id); long total = 0;
        for (Row row : exp.attributedRows) if (s.contains(row.value(d))) total += row.weight;
        boolean hitByEngineOwn = false;
        for (Row row : exp.engineOwn) if (s.contains(row.value(d))) hitByEngineOwn = true;
        e.put("state", total > 0 ? "USED" : exp.logGap > 0 || hitByEngineOwn ? "UNKNOWN" : "NOT_SEEN"); e.put("flowCount", total);
        if (total == 0 && exp.logGap > 0) e.put("reason", LOG_GAP);
        else if (total == 0 && hitByEngineOwn) e.put("reason", engineOwnReason(exp.engineOwnWeight));
    }

    // ---------------------------------------------------------------- tallies
    static final class Tally {
        final Map<String, Long> counts = new TreeMap<>();
        void add(String key) { counts.merge(key, 1L, Long::sum); }
        long get(String key) { return counts.getOrDefault(key, 0L); }
    }
    static void tallyStates(Tally t, List<Map<String, Object>> usage) { for (var e : usage) t.add("state:" + e.get("state")); }

    @SuppressWarnings("unchecked") static List<Map<String, Object>> usageOf(Map<String, Object> result) {
        return (List<Map<String, Object>>) ((Map<String, Object>) ((List<?>) result.get("rules")).get(0)).get("objectUsage");
    }
    static long sum(Object stats) { long total = 0; for (Object o : (List<?>) stats) total += (Long) ((Map<?, ?>) o).get("count"); return total; }
    static <T> T failing(Case c, Throwable cause) {
        throw new AssertionError(cause.getClass().getSimpleName() + ": " + cause.getMessage() + "\n" + c.describe(), cause);
    }

    // ---------------------------------------------------------------- 1. the oracle
    private void checkAccounting(Case c, Map<String, Object> result, Exp e, boolean oneRule) throws Exception {
        assertEquals(oneRule ? "ONE_RULE" : "WHOLE_POLICY", result.get("mode"));
        assertEquals(e.rows, result.get("rowCount")); assertEquals(e.invalid, result.get("invalidRows"));
        assertEquals(e.flows, result.get("flowCount")); assertEquals(e.attributed, result.get("attributedFlows"));
        if (oneRule) assertEquals(e.other, result.get("otherRuleRows"));
        if (oneRule) assertEquals(e.engineOwnWeight, result.getOrDefault("otherRuleRowsEngineThisRule", 0L));
        assertEquals(c.rows.stream().filter(r -> !r.invalid()).count(), (Long) result.get("rowCount") - (Long) result.get("invalidRows"), "rowCount = invalidRows + rows counted valid");
        assertEquals(e.flows, e.attributed + e.other + e.unknownOnly, "flows conserve across attributed + otherRuleRows + flows nobody could give to a rule (an UNKNOWN row the log also attributes or sets aside is counted once, here)");
        assertEquals(e.invalid, sum(result.get("parseStats")), "every invalid row has exactly one parse reason");
        boolean wholeId = !oneRule && c.identity;
        // With a rule column in whole-policy mode a flow the log attributes is not UNKNOWN, and a reason every evaluated flow carries is said once (policyLimitations).
        assertEquals(wholeId ? e.statUnknown : e.unknown, sum(result.get("unknownStats")), "every undecidable flow has exactly one unknown reason");
        if (wholeId) {
            boolean blind = !c.failures.isEmpty() && e.engineFlows > 0;
            assertEquals(blind, !((List<?>) result.get("policyLimitations")).isEmpty()); assertEquals(blind ? e.engineFlows : 0L, result.get("policyLimitedFlows"));
        } else assertFalse(result.containsKey("policyLimitations") || result.containsKey("policyLimitedFlows"), "no rule column or one rule: nothing added");
        assertEquals(e.flows, sum(result.get("verdictStats")), "every valid flow has exactly one verdict");
        assertEquals(c.identity, result.get("comparisonEnabled"));
        assertEquals(e.agree, result.get("agreementCount")); assertEquals(e.disagree, result.get("disagreementCount")); assertEquals(e.cmpUnknown, result.get("comparisonUnknownCount"));
        var rules = OfflineAnalysisTest.rules(result);
        if (oneRule) {
            assertEquals(1, rules.size()); assertEquals(RULE_IDS[c.chosen], rules.get(0).get("ruleId")); assertEquals(RULE_IDS[c.chosen], result.get("ruleId"));
            assertEquals(e.attributed, rules.get(0).get("flowCount"));
            // The values of every attributed row (engine-attributed or log-attributed) feed the chosen rule's observed sets; nothing else does.
            var mine = e.byRule.get(c.chosen);
            assertEquals(mine.stream().map(x -> x.srcOff).distinct().count(), ((Number) rules.get(0).get("distinctSources")).longValue());
            assertEquals(mine.stream().map(x -> x.dstOff).distinct().count(), ((Number) rules.get(0).get("distinctDestinations")).longValue());
            assertEquals(mine.stream().map(x -> x.svc).distinct().count(), ((Number) rules.get(0).get("distinctServices")).longValue());
        } else {
            assertEquals(3, rules.size()); long total = 0;
            for (var rule : rules) {
                int i = Arrays.asList(RULE_IDS).indexOf(rule.get("ruleId")); assertEquals(e.perRule[i], rule.get("flowCount")); total += (Long) rule.get("flowCount");
                if (!wholeId) for (String key : List.of("objectUsage", "objectStates", "objectUsageTruncated", "attributionChangedRows"))
                    assertFalse(rule.containsKey(key), "without a rule column whole-policy mode is exactly what it was: " + key);
                else {
                    assertEquals(e.changedRows[i], rule.get("attributionChangedRows"), "attributionChangedRows " + rule.get("ruleId"));
                    assertEquals(List.of(), rule.get("unknownStats"), "no engine-undecided flow is reported per rule here: every undecided reason is policy-wide");
                    checkWholeStates(c, rule, i, e);
                }
                var rows = e.byRule.get(i);
                assertEquals(rows.stream().map(x -> x.srcOff).distinct().count(), ((Number) rule.get("distinctSources")).longValue());
                assertEquals(rows.stream().map(x -> x.dstOff).distinct().count(), ((Number) rule.get("distinctDestinations")).longValue());
                assertEquals(rows.stream().map(x -> x.svc).distinct().count(), ((Number) rule.get("distinctServices")).longValue());
            }
            assertEquals(e.attributed, total, "nothing is double counted across rules");
        }
        assertEquals(OfflineAnalysis.ATTRIBUTION, result.get("attributionNote")); assertEquals(OfflineAnalysis.CAUTION, result.get("caution"));
        assertTrue(result.get("attributionNote").toString().contains("Unseen means not seen in attributed flows only"));
        // ROU-5: nothing of the input crosses into the result.
        String json = new ObjectMapper().writeValueAsString(result);
        for (String forbidden : List.of(H_SRC, H_DST, H_PORT, H_PROTO, H_COUNT, H_RULE, "\"rows\"", "\"mapping\"", "\"headers\"", "\"csv\"", "\"raw\"", "\"file\""))
            assertFalse(json.contains(forbidden), "result leaks " + forbidden);
        for (Row row : c.rows) assertFalse(json.contains(row.line(c.identity)), "result echoes an input line");
    }

    @Test void generatedRulebasesAndLogsMatchTheBruteForceOracle() {
        var t = new Tally(); int attributedCases = 0, otherCases = 0, identityDisagree = 0;
        for (int i = 0; i < 300; i++) {
            var c = generate(1000 + i, i % 2 == 1);
            // Every sixth case (all with a rule identity column) is an incomplete snapshot: the lookup engine answers UNKNOWN for every row, only the log can attribute.
            if (i % 6 == 5) c.failures = List.of(new CollectionFailure("layer", "reason", "name", 0, null));
            try {
                var e = expect(c, true); var result = c.run(true);
                checkAccounting(c, result, e, true);
                var usage = usageOf(result); var expected = expectUsage(c, e);
                assertEquals(expected.size(), usage.size(), "one entry per expanded member");
                for (int k = 0; k < expected.size(); k++) {
                    var want = expected.get(k);
                    if (!c.failures.isEmpty()) want = entry((String) want.get("dimension"), (String) want.get("objectId"), (String) want.get("name"), (String) want.get("parentId"), (Integer) want.get("depth"), "UNKNOWN", 0L, "snapshot collection incomplete");
                    assertEquals(want, usage.get(k), "entry " + k);
                }
                // The property the contract is built on, stated directly: NOT_SEEN means no attributed flow falls inside the member.
                for (var entry : usage) if (entry.get("state").equals("NOT_SEEN")) {
                    var members = c.set((String) entry.get("objectId")); int d = Arrays.asList(DIM).indexOf(entry.get("dimension"));
                    for (Row row : e.attributedRows) assertFalse(members.contains(row.value(d)), "NOT_SEEN member holds an attributed flow: " + entry);
                    assertTrue(e.logGap == 0 && c.failures.isEmpty(), "NOT_SEEN although a flow the log gave to this rule was left unattributed: " + entry);
                }
                // A row the log gave to another rule never moves a member of the chosen rule, unless the engine decides the chosen rule for it (ROU-10): the same log without
                // the other rows gives the same states, and without the engine-own ones too, no state differs except an UNKNOWN that carried that reason (never a USED).
                if (c.identity && !e.setAsideByLog.isEmpty()) {
                    var saved = new ArrayList<>(c.rows); var plain = new ArrayList<>(e.setAsideByLog); plain.removeAll(e.engineOwn); c.rows.removeAll(plain);
                    try { if (c.rows.stream().anyMatch(x -> !x.invalid())) assertEquals(usage, usageOf(c.run(true)), "rows the log gave to another rule changed a member state"); }
                    finally { c.rows.clear(); c.rows.addAll(saved); }
                    t.add("metamorphic:setAsideRowsRemoved");
                    if (!e.engineOwn.isEmpty()) {
                        c.rows.removeAll(e.setAsideByLog);
                        try {
                            if (c.rows.stream().anyMatch(x -> !x.invalid())) {
                                var without = usageOf(c.run(true));
                                for (int k = 0; k < usage.size(); k++) if (!usage.get(k).equals(without.get(k))) {
                                    assertEquals("UNKNOWN", usage.get(k).get("state"), "an engine-own other-rule row changed a member to " + usage.get(k));
                                    assertEquals(engineOwnReason(e.engineOwnWeight), usage.get(k).get("reason"));
                                    assertEquals("NOT_SEEN", without.get(k).get("state"));
                                }
                            }
                        } finally { c.rows.clear(); c.rows.addAll(saved); }
                        t.add("metamorphic:engineOwnRowsRemoved");
                    }
                }
                for (var tag : e.tags.entrySet()) t.counts.merge("tag:" + tag.getKey(), tag.getValue(), Long::sum);
                for (var entry : usage) {
                    assertTrue(STATES.contains(entry.get("state")), "exactly one state of the closed set");
                    if (entry.get("state").equals("UNKNOWN") || entry.get("state").equals("NOT_AUDITABLE")) assertFalse(entry.get("reason").toString().isBlank(), "ROU-3 reason");
                    if (entry.get("objectId").equals("any") && c.failures.isEmpty()) assertEquals("NOT_AUDITABLE", entry.get("state"));
                }
                tallyStates(t, usage); for (var k : e.kinds.entrySet()) t.counts.merge("row:" + k.getKey(), (long) k.getValue(), Long::sum);
                if (e.attributed > 0) attributedCases++; if (e.other > 0) otherCases++; if (e.disagree > 0) identityDisagree++;
                // The same log through Whole policy mode: per-rule counts and conservation.
                var whole = expect(c, false); checkAccounting(c, c.run(false), whole, false);
            } catch (AssertionError | Exception bad) { failing(c, bad); }
        }
        assertTrue(t.get("state:NOT_SEEN") >= 30, "NOT_SEEN reached " + t.get("state:NOT_SEEN"));
        assertTrue(t.get("state:UNKNOWN") >= 20, "log-gap UNKNOWN reached " + t.get("state:UNKNOWN"));
        assertTrue(t.get("state:USED") >= 30, "USED reached " + t.get("state:USED"));
        assertTrue(t.get("state:NOT_AUDITABLE") >= 5, "any reached " + t.get("state:NOT_AUDITABLE"));
        for (Kind k : Kind.values()) assertTrue(t.get("row:" + k) >= 20, k + " rows reached " + t.get("row:" + k));
        assertTrue(attributedCases >= 100 && otherCases >= 100 && identityDisagree >= 10, attributedCases + " " + otherCases + " " + identityDisagree);
        // Non-vacuity of the log-decides model: every kind of rule column value, and every way the log and the engine can part, was generated.
        for (String tag : List.of("log:chosen", "log:other", "log:empty", "log:unknown", "log:ambiguous", "engineUnknown:attributedByLog", "engineUnknown:logChosenNotRepresentable",
            "engineOther:attributedByLog", "engineChosen:setAsideByLog"))
            assertTrue(t.get("tag:" + tag) >= 20, tag + " reached " + t.get("tag:" + tag) + " " + t.counts);
        assertTrue(t.get("metamorphic:setAsideRowsRemoved") >= 50, "metamorphic reached " + t.get("metamorphic:setAsideRowsRemoved"));
    }

    /** Whole-policy states of rule i equal one-rule mode's, reduced to counts and the capped list (NOT_SEEN, UNKNOWN, NOT_AUDITABLE, USED; tree order within a state). */
    private void checkWholeStates(Case c, Map<String, Object> rule, int i, Exp whole) {
        int chosen = c.chosen; boolean[] negated = c.negated.clone();
        try {
            c.chosen = i; if (i != chosen) Arrays.fill(c.negated, false);
            var exp = new Exp(); exp.attributedRows.addAll(whole.byRule.get(i)); exp.logGap = whole.gapByRule[i];
            var expected = new ArrayList<>(expectUsage(c, exp));
            if (!c.failures.isEmpty()) expected = new ArrayList<>(expected.stream().map(want -> entry((String) want.get("dimension"), (String) want.get("objectId"), (String) want.get("name"),
                (String) want.get("parentId"), (Integer) want.get("depth"), "UNKNOWN", 0L, "snapshot collection incomplete")).toList());
            var states = (Map<?, ?>) rule.get("objectStates");
            for (var pair : List.of(List.of("used", "USED"), List.of("notSeen", "NOT_SEEN"), List.of("notAuditable", "NOT_AUDITABLE"), List.of("unknown", "UNKNOWN")))
                assertEquals(expected.stream().filter(x -> x.get("state").equals(pair.get(1))).count(), states.get(pair.get(0)), "objectStates." + pair.get(0) + " " + rule.get("ruleId"));
            var want = new ArrayList<Map<String, Object>>();
            for (String state : List.of("NOT_SEEN", "UNKNOWN", "NOT_AUDITABLE", "USED")) for (var x : expected) if (x.get("state").equals(state) && want.size() < OfflineAnalysis.MEMBER_CAP) want.add(x);
            assertEquals(want, rule.get("objectUsage"), "capped objectUsage " + rule.get("ruleId")); assertEquals(want.size() < expected.size(), rule.get("objectUsageTruncated"));
        } finally { c.chosen = chosen; System.arraycopy(negated, 0, c.negated, 0, 3); }
    }

    // ---------------------------------------------------------------- 2. ROU-4, hard
    enum Cause { UNRESOLVED, CYCLE, DEEP, INCOMPLETE, BUDGET }
    static Case tainted(long seed, Cause cause) {
        var c = generate(seed, false); var r = c.r; int d = r.n(2); var cell = new ArrayList<>(c.refs.get(c.chosen).get(d));
        String l1 = r.pick(c.leaves), l2 = r.pick(c.leaves), l3 = r.pick(c.leaves);
        switch (cause) {
            case UNRESOLVED -> {
                // A member that is missing or stored unresolved, directly under a group or one group deeper.
                if (r.chance(50)) c.objects.put("t_bad", new PolicyObject("t_bad", "OBJ-BAD-01", "address", List.of(), List.of("ipv4-address: 192.0.2.9"), "UNRESOLVED"));
                c.addGroup("t_mid", "group", List.of(l1, "t_bad", l2));
                c.addGroup("t_top", "group", r.chance(50) ? List.of(l3, "t_mid") : List.of(l3, "t_bad", l2));
                cell.add("t_top");
            }
            case CYCLE -> {
                if (r.chance(50)) { c.addGroup("t_a", "group", List.of(l1, "t_b")); c.addGroup("t_b", "group", List.of(l2, "t_a")); cell.add("t_a"); }
                else { c.addGroup("t_s", "group", List.of("t_s", l1, l2)); cell.add("t_s"); }
            }
            case DEEP -> {
                int length = 36 + r.n(15);
                for (int i = 0; i < length; i++) c.addGroup("t_" + i, "group", i == length - 1 ? List.of(l1, l2) : List.of(l3, "t_" + (i + 1)));
                cell.add("t_0");
            }
            case INCOMPLETE -> c.failures = List.of(new CollectionFailure("layer", "reason", "name", 0, null));
            case BUDGET -> {
                // Shared members reached through many groups: the object count is small, the work (one unit per reference) is not.
                int size = 520 + r.n(40); var hosts = new ArrayList<String>(); var groups = new ArrayList<String>();
                for (int i = 0; i < size; i++) { String id = "bh" + i; c.addLeaf(id, "address", Set.of(i % 64), "ipv4-address: 192.0.2." + (i % 64)); hosts.add(id); }
                for (int i = 0; i < size; i++) { String id = "bg" + i; c.addGroup(id, "group", hosts); groups.add(id); }
                c.addGroup("t_big", "group", groups); cell.add("t_big");
            }
        }
        c.refs.get(c.chosen).set(d, cell);
        return c;
    }
    static boolean closureOk(Case c, String id, Set<String> path) {
        var o = c.objects.get(id);
        if (o == null || !"RESOLVED".equals(o.status())) return false;
        if (path.size() >= 32 || !path.add(id)) return false;
        try { for (String member : o.members()) if (!closureOk(c, member, path)) return false; return true; } finally { path.remove(id); }
    }

    @Test void unresolvedCyclicDeepIncompleteAndOverBudgetNeverShowNotSeen() {
        var t = new Tally();
        for (Cause cause : Cause.values()) {
            int cases = cause == Cause.BUDGET ? 22 : 60;
            for (int i = 0; i < cases; i++) {
                var c = tainted(5000 + cause.ordinal() * 1000 + i, cause);
                try {
                    var usage = usageOf(c.run(true));
                    var chain = new String[200]; assertFalse(usage.isEmpty());
                    for (var entry : usage) {
                        assertTrue(STATES.contains(entry.get("state")), "one state of the closed set");
                        String state = (String) entry.get("state"); String reason = (String) entry.get("reason");
                        if (state.equals("UNKNOWN") || state.equals("NOT_AUDITABLE")) assertFalse(reason == null || reason.isBlank(), "ROU-3 reason: " + entry);
                        int depth = (Integer) entry.get("depth");
                        if (depth == 0) Arrays.fill(chain, null);
                        chain[depth] = (String) entry.get("objectId");
                        t.add("state:" + state);
                        if (state.equals("UNKNOWN")) t.add(cause + ":" + reason);
                        if (state.equals("NOT_SEEN")) {
                            // ROU-4 as the contract states it: nothing under a group that does not resolve as a whole, no cycle, no depth overflow, no incomplete snapshot.
                            assertTrue(c.failures.isEmpty(), "ROU-4: NOT_SEEN in an incomplete snapshot: " + entry);
                            for (int k = 0; k <= depth; k++) assertTrue(closureOk(c, chain[k], new HashSet<>()), "ROU-4: NOT_SEEN below an unresolved/cyclic/too deep group: " + entry);
                        }
                    }
                    // The rule the lookup engine cannot evaluate receives no attributed flows: nothing in it is NOT_SEEN, in any cell.
                    assertTrue(usage.stream().noneMatch(e -> e.get("state").equals("NOT_SEEN")), "a rule that cannot be evaluated has no NOT_SEEN member");
                    if (cause == Cause.INCOMPLETE) assertTrue(usage.stream().allMatch(e -> e.get("state").equals("UNKNOWN") && e.get("reason").equals("snapshot collection incomplete")));
                    if (cause == Cause.UNRESOLVED) assertTrue(usage.stream().anyMatch(e -> e.get("state").equals("UNKNOWN") && (e.get("reason").equals("unresolved object") || e.get("reason").equals("member object not in snapshot"))));
                    if (cause == Cause.CYCLE || cause == Cause.DEEP) assertTrue(usage.stream().anyMatch(e -> "group cycle or depth limit".equals(e.get("reason"))));
                    if (cause == Cause.BUDGET) {
                        assertTrue(usage.size() <= 2001);
                        assertTrue(usage.stream().anyMatch(e -> "object limit".equals(e.get("reason")) || "work budget exceeded".equals(e.get("reason"))));
                    }
                } catch (AssertionError | Exception bad) { failing(c, bad); }
            }
        }
        // Non-vacuity: every cause produced UNKNOWN entries carrying its own reason.
        assertTrue(t.get("UNRESOLVED:unresolved object") + t.get("UNRESOLVED:member object not in snapshot") >= 20, "unresolved " + t.counts);
        assertTrue(t.get("CYCLE:group cycle or depth limit") >= 20, "cycle " + t.counts);
        assertTrue(t.get("DEEP:group cycle or depth limit") >= 20, "deep " + t.counts);
        assertTrue(t.get("INCOMPLETE:snapshot collection incomplete") >= 20, "incomplete " + t.counts);
        assertTrue(t.get("BUDGET:object limit") + t.get("BUDGET:work budget exceeded") >= 20, "budget " + t.counts);
        assertTrue(t.get("state:UNKNOWN") >= 100);
    }

    /** Regression (defect found by the oracle, seed 9000): the rule's own expansion exhausted the work budget, siblings of the big group read NOT_SEEN. */
    @Test void ruleThatExhaustsTheWorkBudgetNeverLeavesASiblingNotSeen() throws Exception {
        var c = tainted(9000, Cause.BUDGET); var usage = usageOf(c.run(true));
        assertTrue(usage.stream().noneMatch(e -> e.get("state").equals("NOT_SEEN")), usage.stream().filter(e -> e.get("state").equals("NOT_SEEN")).toList().toString());
        assertTrue(usage.stream().anyMatch(e -> e.get("reason").toString().contains("analysis budget")), "the siblings say why");
        assertTrue(usage.stream().filter(e -> e.get("state").equals("UNKNOWN")).noneMatch(e -> e.get("reason").toString().isBlank()));
    }

    // ---------------------------------------------------------------- 3. NOT_AUDITABLE members
    @Test void negatedAnyIpv6AndNonTcpUdpMembersAreNotAuditable() {
        var t = new Tally();
        for (int i = 0; i < 60; i++) {
            var c = generate(9000 + i, i % 3 == 0); var r = c.r; int variant = i % 5, d = r.n(3); String special = null; boolean wrapped = false;
            switch (variant) {
                case 0 -> c.negated[d] = true;
                case 1 -> { // IPv6 members, both spellings
                    c.addLeaf("v6a", "address", Set.of(), "ipv6-address: 2001:db8::5"); c.addLeaf("v6b", "network", Set.of(), "ip-netmask: 2001:db8::/32");
                    special = r.chance(50) ? "v6a" : "v6b"; d = r.n(2);
                }
                case 2 -> { // non TCP/UDP service members
                    c.addLeaf("sx1", "service", Set.of(), "protocol: icmp", "icmp-type: 8", "icmp-code: 0"); c.addLeaf("sx2", "service", Set.of(), "protocol: sctp", "port: 80");
                    special = r.chance(50) ? "sx1" : "sx2"; d = 2;
                }
                case 3 -> c.refs.get(c.chosen).set(d, new ArrayList<>(List.of("any")));
                default -> { /* control: a plain case */ }
            }
            if (special != null) {
                var cell = new ArrayList<>(c.refs.get(c.chosen).get(d));
                if (r.chance(50)) { wrapped = true; c.addGroup("wrap", d == 2 ? "service-group" : "group", List.of(d == 2 ? "sv0" : "h0", special)); cell.add("wrap"); }
                else cell.add(special);
                c.refs.get(c.chosen).set(d, cell);
            }
            try {
                var result = c.run(true); var usage = usageOf(result); tallyStates(t, usage);
                for (var entry : usage) {
                    assertTrue(STATES.contains(entry.get("state")));
                    if (entry.get("state").equals("UNKNOWN") || entry.get("state").equals("NOT_AUDITABLE")) assertFalse(entry.get("reason").toString().isBlank(), "ROU-3 reason");
                }
                if (variant == 0) {
                    for (var entry : usage) {
                        if (entry.get("dimension").equals(DIM[c.negated[0] ? 0 : c.negated[1] ? 1 : 2])) { assertEquals("NOT_AUDITABLE", entry.get("state")); assertEquals("negated cell", entry.get("reason")); }
                        // Engine alone: a rule with a negated cell cannot be evaluated, so it got no flow. With the log's rule identity the other cells are judged on their own.
                        else if (!c.identity) assertNotEquals("NOT_SEEN", entry.get("state"), "a rule with a negated cell cannot be evaluated: " + entry);
                        else if (entry.get("state").equals("NOT_SEEN")) assertEquals(0L, entry.get("flowCount"));
                    }
                } else if (variant == 1 || variant == 2) {
                    final String member = special;
                    // Without a rule identity the engine alone attributes, and it cannot evaluate a rule holding an unmatchable member: no flow, so nothing may be called unseen.
                    // With the log's rule identity the flows are attributed anyway, so only the unmatchable member (and a group around it) loses its state and its siblings keep theirs.
                    if (!c.identity) assertTrue(usage.stream().noneMatch(e -> e.get("state").equals("NOT_SEEN")), "an unmatchable member makes the rule unevaluable");
                    else for (var e : usage) if (e.get("state").equals("NOT_SEEN")) assertEquals(0L, e.get("flowCount"), "a NOT_SEEN object carries no flow: " + e);
                    var own = usage.stream().filter(e -> e.get("objectId").equals(member)).toList(); assertFalse(own.isEmpty());
                    for (var entry : own) assertEquals("NOT_AUDITABLE", entry.get("state"), "never NOT_SEEN, never USED: " + entry);
                    if (wrapped) assertEquals("UNKNOWN", usage.stream().filter(e -> e.get("objectId").equals("wrap")).findFirst().orElseThrow().get("state"));
                } else if (variant == 3) {
                    assertEquals(expectUsage(c, expect(c, true)), usage);
                    assertTrue(usage.stream().filter(x -> x.get("objectId").equals("any")).allMatch(x -> x.get("state").equals("NOT_AUDITABLE") && x.get("reason").equals("any")));
                }
            } catch (AssertionError | Exception bad) { failing(c, bad); }
        }
        assertTrue(t.get("state:NOT_AUDITABLE") >= 20, "NOT_AUDITABLE reached " + t.get("state:NOT_AUDITABLE"));
    }

    // ---------------------------------------------------------------- 4. ROU-1
    @Test void nearMissAndAmbiguousIdentifiersAreRefusedNeverGuessed() throws Exception {
        int refused = 0, ambiguous = 0, accepted = 0;
        for (int i = 0; i < 120; i++) {
            var c = generate(20000 + i, false); var r = c.r;
            c.rows.clear(); c.rows.add(new Row(Kind.FLOW, "192.0.2.5", "198.51.100.8", "443", "tcp", "1", "", 5, -1, 443, 1));
            int mode = i % 3;
            if (mode == 1) { c.uuids[1] = "dup-uuid"; c.uuids[2] = "dup-uuid"; }      // two rules share one uuid
            if (mode == 2) { c.uuids[1] = RULE_IDS[0]; c.uuids[2] = "uuid-rc"; }       // a uuid equals another rule's id
            var valid = new HashSet<String>();
            for (int k = 0; k < 3; k++) { valid.add(RULE_IDS[k]); valid.add(c.uuids[k]); }
            try {
                // Exact identifiers: resolve, or are ambiguous when two rules answer to it.
                for (int k = 0; k < 3; k++) for (String id : List.of(RULE_IDS[k], c.uuids[k])) {
                    int holders = 0; for (int j = 0; j < 3; j++) if (id.equals(RULE_IDS[j]) || id.equals(c.uuids[j])) holders++;
                    c.identifier = id;
                    if (holders == 1) { assertEquals(RULE_IDS[k], c.run(true).get("ruleId")); accepted++; }
                    else {
                        var bad = assertThrows(IllegalArgumentException.class, () -> c.run(true));
                        assertTrue(bad.getMessage().startsWith("RULE_AMBIGUOUS"), bad.getMessage()); ambiguous++;
                    }
                }
                // Near misses: never accepted, whatever they resemble (case, spacing, prefix, suffix, a name, the empty text).
                var near = new LinkedHashSet<String>();
                for (String id : new ArrayList<>(valid)) {
                    near.add(id.toUpperCase(Locale.ROOT)); near.add(id.toLowerCase(Locale.ROOT).equals(id) ? id.toUpperCase(Locale.ROOT) : id.toLowerCase(Locale.ROOT));
                    near.add(" " + id); near.add(id + " "); near.add(id + "\t"); near.add(id.substring(0, id.length() - 1)); near.add(id.substring(1)); near.add(id + "x");
                    near.add("0" + id); near.add(id.replace('-', '_'));
                }
                near.addAll(List.of("OBJ-RULE-ONE", "OBJ-RULE-TWO", "obj-rule-one", "r", "u", "uuid", "ra,rb", "*", "%", "ra%", "..", "null"));
                near.removeAll(valid);
                for (String id : near) {
                    c.identifier = id;
                    var bad = assertThrows(IllegalArgumentException.class, () -> c.run(true), "near miss accepted: [" + id + "]");
                    assertTrue(bad.getMessage().startsWith("RULE_NOT_FOUND"), id + " -> " + bad.getMessage()); refused++;
                }
                c.identifier = null; assertEquals("WHOLE_POLICY", c.run(true).get("mode"), "no identifier is Whole policy mode, not a guess");
            } catch (AssertionError | Exception bad) { failing(c, bad); }
        }
        assertTrue(refused >= 1000 && ambiguous >= 40 && accepted >= 200, refused + " " + ambiguous + " " + accepted);
    }

    // ---------------------------------------------------------------- 5. ROU-8 regression pin
    @Test void wholePolicyResultOnAFixedFixtureIsPinned() throws Exception {
        // Derived from the oracle's reading of the fixture, not from a run: r1 (host, tcp/443) decides the first row, the
        // any/any deny r2 decides the second; the third row has an invalid source address.
        var snapshot = PolicyLookupTest.pan(PolicyHygieneTest.rule("r1", "host", "port", "allow", true), PolicyHygieneTest.rule("r2", "any", "any", "deny", true));
        var result = OfflineAnalysis.analyze(snapshot, OfflineAnalysisTest.csv(OfflineAnalysisTest.HEADER
            + "192.0.2.8,198.51.100.8,443,tcp\n203.0.113.8,198.51.100.8,80,tcp\nbad,1,2,3\n"), OfflineAnalysisTest.MAPPING);
        assertEquals(new LinkedHashSet<>(List.of("mode", "policyId", "collectedAt", "rowCount", "invalidRows", "flowCount", "attributedFlows", "periodStart", "periodEnd",
            "parseStats", "unknownStats", "verdictStats", "agreementCount", "disagreementCount", "comparisonUnknownCount", "comparisonEnabled",
            "comparisonNote", "attributionNote", "limitations", "caution", "rules")), new LinkedHashSet<>(result.keySet()));
        assertEquals("WHOLE_POLICY", result.get("mode"));
        assertEquals(3L, result.get("rowCount")); assertEquals(1L, result.get("invalidRows")); assertEquals(2L, result.get("flowCount")); assertEquals(2L, result.get("attributedFlows"));
        assertEquals(List.of(Map.of("statReason", "invalid IP address", "count", 1L)), result.get("parseStats"));
        assertEquals(List.of(), result.get("unknownStats"));
        assertEquals(List.of(Map.of("statReason", "ALLOWED", "count", 1L), Map.of("statReason", "DENIED", "count", 1L)), result.get("verdictStats"));
        assertEquals(0L, result.get("agreementCount")); assertEquals(0L, result.get("disagreementCount")); assertEquals(0L, result.get("comparisonUnknownCount"));
        assertEquals(false, result.get("comparisonEnabled")); assertEquals("", result.get("periodStart")); assertEquals("", result.get("periodEnd"));
        var rules = OfflineAnalysisTest.rules(result); assertEquals(2, rules.size());
        for (var rule : rules) {
            assertEquals(new LinkedHashSet<>(List.of("ruleId", "name", "number", "action", "sectionId", "sectionName", "flowCount", "firstTime", "lastTime", "distinctSources",
                "distinctDestinations", "distinctServices", "topObserved", "zeroTraffic", "severity", "unseenMembers", "narrowing", "memberStatus")), new LinkedHashSet<>(rule.keySet()));
            assertEquals(1L, rule.get("flowCount")); assertEquals(1, rule.get("distinctSources")); assertEquals("RESOLVED", rule.get("memberStatus")); assertEquals("LOW", rule.get("severity"));
        }
        assertEquals(List.of("r1", "r2"), rules.stream().map(x -> x.get("ruleId")).sorted().toList());
        assertEquals(List.of(), rules.stream().filter(x -> x.get("ruleId").equals("r1")).findFirst().orElseThrow().get("unseenMembers"));
    }

    // ---------------------------------------------------------------- 6. ROU-9
    /** ROU-9: a vendor preset may exist only with its measurement record; each file that names a preset cites an existing record. */
    @Test void eachVendorPresetCitesItsMeasurementRecord() throws IOException {
        Path root = Path.of("").toAbsolutePath(); Path java = null, frontend = null, design = null;
        for (Path dir = root; dir != null; dir = dir.getParent()) {
            var j = dir.resolve("src/main/java/com/securityexpert/nexus/ui2/service/policy/OfflineCsv.java");
            if (java == null && Files.exists(j)) java = j;
            var f = dir.resolve("frontend/src/product-modules/policy/offlineCsv.ts");
            if (frontend == null && Files.exists(f)) frontend = f;
            var d = dir.resolve("docs/design");
            if (design == null && Files.isDirectory(d)) design = d;
        }
        assertNotNull(java, "the mapping code (OfflineCsv.java) is the test's evidence");
        assertNotNull(design, "docs/design holds the measurement records");
        var files = new ArrayList<Path>(List.of(java, java.resolveSibling("OfflineAnalysis.java"), java.resolveSibling("OfflineAnalysisService.java")));
        if (frontend != null) { files.add(frontend); var tab = frontend.resolveSibling("PolicyOfflineTab.tsx"); if (Files.exists(tab)) files.add(tab); }
        var citation = Pattern.compile("docs/design/(ROU_[A-Z0-9_]+_MEASUREMENT_\\d{4}_\\d{2}_\\d{2}\\.md)");
        boolean presetNamed = false; var cited = new ArrayList<String>();
        for (Path file : files) {
            String raw = Files.readString(file), text = raw.toLowerCase(Locale.ROOT);
            // No preset without a record: the Check Point Logs & Monitor and Palo Alto traffic exports have none yet.
            for (String word : List.of("logs & monitor", "traffic csv export")) assertFalse(text.contains(word), file.getFileName() + " mentions an unmeasured vendor preset: " + word);
            presetNamed |= text.contains("preset");
            citation.matcher(raw).results().map(m -> m.group(1)).forEach(cited::add);
        }
        if (presetNamed) assertFalse(cited.isEmpty(), "the mapping code names a vendor preset without citing its measurement record");
        for (String record : cited) assertTrue(Files.exists(design.resolve(record)), "the mapping code cites a missing measurement record: " + record);
    }

    // ---------------------------------------------------------------- 7. ROU-2: the log names the rule
    /** Rules ra (source 192.0.2.8, any, service "port"), rb and rc (any/any/any). The one row has source 203.0.113.8, so the lookup engine decides rb and never ra. */
    static Case logCase(String loggedRule) {
        var c = new Case(1, true);
        c.objects.putAll(PolicyHygieneTest.objects()); c.model.put("any", new MObj(true, List.of(), null));
        c.addLeaf("src", "address", Set.of(8), "ipv4-address: 192.0.2.8");
        c.objects.put("port", PolicyHygieneTest.object("port", "service", "protocol: tcp", "port: 443"));
        c.refs.add(List.of(List.of("src"), List.of("any"), List.of("port"))); c.refs.add(List.of(List.of("any"), List.of("any"), List.of("any"))); c.refs.add(List.of(List.of("any"), List.of("any"), List.of("any")));
        c.chosen = 0; c.identifier = "ra";
        c.rows.add(new Row(Kind.FLOW, "203.0.113.8", "198.51.100.8", "443", "tcp", "4", loggedRule, -2, -1, 443, 4));
        return c;
    }
    static Map<String, Object> usageEntry(Map<String, Object> result, String objectId) {
        return usageOf(result).stream().filter(e -> e.get("objectId").equals(objectId)).findFirst().orElseThrow();
    }
    @Test void logNamingTheRuleForFlowsNoIntervalCanBeBuiltForNeverLeavesNotSeen() throws Exception {
        // The log gives the flow to the chosen rule, but the row is IPv6 or a protocol that is not tcp/udp: there is no interval to add, so nothing is attributed
        // and no member that could have carried it may be called NOT_SEEN (ROU-4).
        for (Row row : List.of(new Row(Kind.V6, "2001:db8::5", "198.51.100.8", "443", "tcp", "4", "ra", 0, 0, 0, 4),
                               new Row(Kind.PROTO, "203.0.113.8", "198.51.100.8", "53", "icmp", "4", "uuid-ra", 0, 0, 0, 4))) {
            var c = logCase("ra"); c.rows.clear(); c.rows.add(row);
            var result = c.run(true);
            assertEquals(0L, result.get("attributedFlows")); assertEquals(0L, result.get("otherRuleRows")); assertEquals(4L, result.get("comparisonUnknownCount"));
            var usage = usageOf(result);
            assertTrue(usage.stream().noneMatch(e -> e.get("state").equals("NOT_SEEN")), usage.toString());
            assertEquals("UNKNOWN", usageEntry(result, "port").get("state")); assertEquals(LOG_GAP, usageEntry(result, "port").get("reason"));
            assertTrue(usage.stream().filter(e -> e.get("state").equals("UNKNOWN")).allMatch(e -> !e.get("reason").toString().isBlank()));
            // The same row given to another rule is set aside and leaves the chosen rule's members alone.
            var other = logCase("rb"); other.rows.clear(); other.rows.add(new Row(row.kind, row.src, row.dst, row.port, row.proto, row.count, "rb", 0, 0, 0, 4));
            var set = other.run(true);
            assertEquals(4L, set.get("otherRuleRows")); assertEquals(0L, set.get("attributedFlows")); assertEquals("NOT_SEEN", usageEntry(set, "port").get("state"));
        }
    }
    @Test void aRowTheLogGivesNoUsableAnswerForStaysWithTheLookupEngine() throws Exception {
        // The log gives no answer (empty, a name no rule answers to, a name two rules share): the engine decides rb, the row is set aside, as before ROU-2.
        for (String none : List.of("", "zz-no-such-rule", "RA", "OBJ-RULE-TWO")) {
            var untouched = usageOf(logCase(none).run(true));
            assertTrue(untouched.stream().anyMatch(e -> e.get("state").equals("NOT_SEEN")), none + " " + untouched);
            var result = logCase(none).run(true); assertEquals(4L, result.get("otherRuleRows")); assertEquals(0L, result.get("attributedFlows"));
        }
        // ... and with a row the engine decides for the chosen rule, the same four values attribute it, whatever the unusable value was.
        for (String none : List.of("", "zz-no-such-rule", "RA", "OBJ-RULE-TWO")) {
            var c = logCase(none); c.rows.clear(); c.rows.add(new Row(Kind.FLOW, "192.0.2.8", "198.51.100.8", "443", "tcp", "4", none, 8, -1, 443, 4));
            var result = c.run(true);
            assertEquals(4L, result.get("attributedFlows"), none); assertEquals(0L, result.get("otherRuleRows"), none);
            assertEquals("USED", usageEntry(result, "src").get("state"), none);
        }
    }
    @Test void logAttributionDisagreementsAreCountedNeverResolved() throws Exception {
        // Log says the chosen rule, engine decides rb: attributed, counted as a disagreement.
        var against = logCase("ra").run(true);
        assertEquals(4L, against.get("attributedFlows")); assertEquals(4L, against.get("disagreementCount")); assertEquals(0L, against.get("agreementCount")); assertEquals(0L, against.get("comparisonUnknownCount"));
        // Log says rb, engine decides rb: agreement, set aside, still counted (set-aside rows are counted too).
        var agree = logCase("rb").run(true);
        assertEquals(4L, agree.get("otherRuleRows")); assertEquals(4L, agree.get("agreementCount")); assertEquals(0L, agree.get("disagreementCount"));
        // Log says rb, engine decides the chosen rule ra: the row is set aside against the engine, counted as a disagreement, and its members are not credited.
        var c = logCase("rb"); c.rows.clear(); c.rows.add(new Row(Kind.FLOW, "192.0.2.8", "198.51.100.8", "443", "tcp", "4", "rb", 8, -1, 443, 4));
        var result = c.run(true);
        assertEquals(0L, result.get("attributedFlows")); assertEquals(4L, result.get("otherRuleRows")); assertEquals(4L, result.get("disagreementCount")); assertEquals(0L, result.get("agreementCount"));
        // ROU-10: the objects the row could have hit are UNKNOWN with a reason, never NOT_SEEN and never USED.
        for (String id : List.of("src", "port")) { assertEquals("UNKNOWN", usageEntry(result, id).get("state")); assertEquals(engineOwnReason(4), usageEntry(result, id).get("reason")); assertEquals(0L, usageEntry(result, id).get("flowCount")); }
        assertEquals(4L, result.get("otherRuleRowsEngineThisRule"));
        // An unknown name does not answer: the engine attributes (ra here) and the value counts as a disagreement, as before.
        var unknownName = logCase("zz-no-such-rule"); unknownName.rows.clear(); unknownName.rows.add(new Row(Kind.FLOW, "192.0.2.8", "198.51.100.8", "443", "tcp", "4", "zz-no-such-rule", 8, -1, 443, 4));
        var u = unknownName.run(true); assertEquals(4L, u.get("attributedFlows")); assertEquals(4L, u.get("disagreementCount"));
    }
    @Test void aRowTheLookupCannotDecideIsAttributedByTheLogAndStillCountedUnknown() throws Exception {
        var c = logCase("ra"); c.failures = List.of(new CollectionFailure("layer", "reason", "name", 0, null));
        var result = c.run(true);
        assertEquals(4L, result.get("attributedFlows")); assertEquals(0L, result.get("otherRuleRows")); assertEquals(4L, result.get("comparisonUnknownCount"));
        assertEquals(List.of(Map.of("statReason", "snapshot collection incomplete", "count", 4L)), result.get("unknownStats"));
        assertEquals(4L, OfflineAnalysisTest.rules(result).get(0).get("flowCount"));
        // The snapshot is incomplete: every member stays UNKNOWN (ROU-4) even though a flow was attributed.
        assertTrue(usageOf(result).stream().allMatch(e -> e.get("state").equals("UNKNOWN") && e.get("reason").equals("snapshot collection incomplete")));
        // Without the log's answer the same row is not attributed.
        var blank = logCase(""); blank.failures = c.failures; var b = blank.run(true);
        assertEquals(0L, b.get("attributedFlows")); assertEquals(0L, b.get("otherRuleRows"));
        // Another rule's row is set aside.
        var other = logCase("rb"); other.failures = c.failures; assertEquals(4L, other.run(true).get("otherRuleRows"));
    }
    @Test void aMalformedRowIsNeverAttributedWhateverTheLogSays() throws Exception {
        var c = logCase("ra"); c.rows.clear();
        for (String port : List.of("70000", "abc", "")) c.rows.add(new Row(Kind.BAD_PORT, "192.0.2.8", "198.51.100.8", port, "tcp", "4", "ra", 0, 0, 0, 4));
        c.rows.add(new Row(Kind.BAD_COUNT, "192.0.2.8", "198.51.100.8", "443", "tcp", "0", "ra", 0, 0, 0, 4));
        c.rows.add(new Row(Kind.BAD_ADDR, "192.0.2.256", "198.51.100.8", "443", "tcp", "4", "ra", 0, 0, 0, 4));
        c.rows.add(new Row(Kind.SHORT, "192.0.2.8", "198.51.100.8", "", "", "", "ra", 0, 0, 0, 4));
        var result = c.run(true);
        assertEquals(6L, result.get("invalidRows")); assertEquals(0L, result.get("attributedFlows")); assertEquals(0L, result.get("otherRuleRows")); assertEquals(0L, result.get("flowCount"));
        assertEquals(0L, OfflineAnalysisTest.rules(result).get(0).get("flowCount"));
    }
    @Test void logAttributionFollowsTheRuleIdentityColumn() throws Exception {
        var c = logCase("ra");
        var result = c.run(true);
        assertEquals(4L, result.get("attributedFlows")); assertEquals(0L, result.get("otherRuleRows"));
        var port = usageOf(result).stream().filter(e -> e.get("objectId").equals("port")).findFirst().orElseThrow();
        assertEquals("USED", port.get("state")); assertEquals(4L, port.get("flowCount"));
        // The attributed row feeds the chosen rule's observed values exactly as an engine-attributed row does.
        var rule = OfflineAnalysisTest.rules(result).get(0);
        assertEquals(4L, rule.get("flowCount")); assertEquals(1, rule.get("distinctSources")); assertEquals(1, rule.get("distinctDestinations")); assertEquals(1, rule.get("distinctServices"));
        // Whole policy mode follows the log's answer too (ROU-8 as amended, L7): the engine would decide rb for the same row, the log says ra, so ra gets it
        // and both rules count the row (4 flows) as changed.
        var whole = c.run(false);
        assertEquals(4L, whole.get("attributedFlows"));
        for (var r : OfflineAnalysisTest.rules(whole)) {
            assertEquals(r.get("ruleId").equals("ra") ? 4L : 0L, r.get("flowCount"), r.get("ruleId").toString());
            assertEquals(r.get("ruleId").equals("rc") ? 0L : 4L, r.get("attributionChangedRows"), r.get("ruleId").toString());
        }
    }
    @Test void aRowTheLogGivesToAnotherRuleIsNotAttributed() throws Exception {
        var c = logCase("rb");
        c.rows.clear(); c.rows.add(new Row(Kind.FLOW, "192.0.2.8", "198.51.100.8", "443", "tcp", "4", "rb", 8, -1, 443, 4));
        var result = c.run(true);
        assertEquals(0L, result.get("attributedFlows")); assertEquals(4L, result.get("otherRuleRows"));
        var src = usageOf(result).stream().filter(e -> e.get("objectId").equals("src")).findFirst().orElseThrow();
        assertEquals("UNKNOWN", src.get("state")); assertEquals(engineOwnReason(4), src.get("reason"));
    }
}
