package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.*;
import org.junit.jupiter.api.Test;
import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.*;

/**
 * Seeded oracle evidence for the ACI cutover assessment ({@link CutoverAssessment}), step 1 of the ACI segmentation
 * support: PO decision record 2026-11-14 ({@code PO_DECISION_RECORD_2026_11_14_ACI_SEGMENTATION_SUPPORT.md}, RATIFIED) and
 * {@code ACI_SEGMENTATION_SUPPORT_DESIGN_2026_11_13.md} section 4, acceptance criteria ACI-5 (flow tuples and per-flow
 * decisions), ACI-6 (fail closed: a flow nobody proved allowed is never counted as allowed) and ACI-7 (limits refuse, never
 * truncate), which {@code CutoverAcceptanceCriteriaTest} pins by example. This class adds the evidence the examples cannot:
 * random inputs against a plain brute-force model written independently of the production code.
 *
 * <p>What is proven, for fixed seeds ({@code seed=} and {@code case=} appear in every assertion message):
 * the interval set ({@code Intervals} merge and binary search, adjacent and nested blocks) against a per-address bit set,
 * its overlap test, and {@code Scope} acceptance and {@code SCOPE_OVERLAP}; then 200 generated CSV assessments against a
 * {@code Map}-per-tuple oracle: direction, tuple key and folded protocol, per-tuple counts, the "already dropped today"
 * rule, conservation of flow counts over in-scope, out-of-scope, IPv6 and invalid rows, the decision of every tuple (with
 * the protocol and non-evaluable branches), the decision counts, the readiness and headline, the coverage counts and their
 * absence at zero, the missing-rule groups with an old-path reference, and the ordering of the listed flows. The target
 * policy is a test double that decides from a pure hash of the tuple and zones, never the stored-policy engine.</p>
 *
 * <p>Out of scope here: IPv6 segment blocks (refused with {@code SEGMENT_BLOCK_INVALID}, PO 2026-11-30), the stored-policy
 * lookup (covered by the policy engine tests), time columns, and the HTTP and persistence layers.</p>
 */
class CutoverAssessmentOracleTest {
    static final String[] BASES = {"192.0.2.", "198.51.100.", "203.0.113."};
    static final long[] BASE_ADDRESS = {192L << 24 | 2L << 8, 198L << 24 | 51L << 16 | 100L << 8, 203L << 24 | 113L << 8};
    static final Set<String> DROPS = Set.of("drop", "deny", "reject", "block", "blocked", "dropped", "denied", "rejected");
    static final Set<String> ACCEPTS = Set.of("accept", "allow", "permit", "allowed");
    static final List<String> ORDER = List.of("WOULD_DROP", "NOT_DECIDED", "NOT_EVALUABLE", "WOULD_ALLOW");
    static final String HEADER = "src,dst,port,proto";

    // ---- brute-force model of a block list -------------------------------------------------------------------------

    /** Consecutive seeds give correlated first draws in {@link Random}; scramble them (deterministically) before use. */
    static Random rng(long seed) {
        long z = seed + 0x9E3779B97F4A7C15L;
        z = (z ^ (z >>> 30)) * 0xBF58476D1CE4E5B9L; z = (z ^ (z >>> 27)) * 0x94D049BB133111EBL;
        return new Random(z ^ (z >>> 31));
    }

    static long address(int index) { return BASE_ADDRESS[index / 256] + index % 256; }

    /** Every address of every block, as index {@code base * 256 + host}; parsed here, not with the production parser. */
    static BitSet members(List<String> blocks) {
        var bits = new BitSet(768);
        for (String block : blocks) {
            int slash = block.indexOf('/'), dot = block.lastIndexOf('.', slash);
            String prefixText = block.substring(0, dot + 1);
            int base = Arrays.asList(BASES).indexOf(prefixText), host = Integer.parseInt(block.substring(dot + 1, slash));
            int size = 1 << (32 - Integer.parseInt(block.substring(slash + 1)));
            bits.set(base * 256 + host, base * 256 + host + size);
        }
        return bits;
    }

    /** 0..max canonical blocks; {@code baseMask} bit i allows the i-th /24; sometimes adds the block right after another one. */
    static List<String> randomBlocks(Random random, int min, int max, int baseMask, int maxPrefix) {
        int minPrefix = 24;
        int wanted = min + random.nextInt(max - min + 1);
        var set = new LinkedHashSet<String>();
        for (int i = 0; i < wanted; i++) {
            int base; do base = random.nextInt(3); while ((baseMask >> base & 1) == 0);
            int prefix = minPrefix + random.nextInt(maxPrefix - minPrefix + 1), size = 1 << (32 - prefix);
            int host = random.nextInt(256 / size) * size;
            set.add(BASES[base] + host + "/" + prefix);
            if (random.nextInt(4) == 0 && host + 2 * size <= 256 && set.size() < max) set.add(BASES[base] + (host + size) + "/" + prefix);
        }
        var list = new ArrayList<>(set);
        Collections.shuffle(list, random);
        return list;
    }

    @Test void intervalsMatchBruteForceMembershipAndOverlap() {
        for (int c = 0; c < 2000; c++) {
            long seed = 11_000L + c; var random = rng(seed); String ctx = "seed=" + seed + " case=" + c;
            var a = randomBlocks(random, 0, 12, 7, 32); var b = randomBlocks(random, 0, 12, 7, 32);
            var intervals = new CutoverAssessment.Intervals(a); var other = new CutoverAssessment.Intervals(b);
            BitSet expected = members(a), expectedOther = members(b);
            for (int i = 0; i < 768; i++)
                assertEquals(expected.get(i), intervals.contains(address(i)), ctx + " blocks=" + a + " address=" + i);
            for (long edge : BASE_ADDRESS) {   // the neighbours of each /24 are never members
                assertFalse(intervals.contains(edge - 1), ctx + " below " + edge); assertFalse(intervals.contains(edge + 256), ctx + " above " + edge);
            }
            assertEquals(expected.intersects(expectedOther), intervals.overlaps(other), ctx + " a=" + a + " b=" + b);
            assertEquals(expected.intersects(expectedOther), other.overlaps(intervals), ctx + " symmetric a=" + a + " b=" + b);
        }
    }

    @Test void adjacentAndNestedBlocksMerge() {
        var adjacent = new CutoverAssessment.Intervals(List.of("192.0.2.128/25", "192.0.2.0/25"));
        for (int host = 0; host < 256; host++) assertTrue(adjacent.contains(address(host)), "adjacent halves cover host " + host);
        assertFalse(adjacent.contains(address(0) - 1)); assertFalse(adjacent.contains(address(255) + 1));
        var nested = new CutoverAssessment.Intervals(List.of("192.0.2.0/24", "192.0.2.64/26", "192.0.2.65/32", "192.0.2.200/29"));
        for (int host = 0; host < 256; host++) assertTrue(nested.contains(address(host)), "nested covers host " + host);
        var gap = new CutoverAssessment.Intervals(List.of("192.0.2.0/26", "192.0.2.65/32"));
        assertTrue(gap.contains(address(63))); assertFalse(gap.contains(address(64))); assertTrue(gap.contains(address(65))); assertFalse(gap.contains(address(66)));
        assertTrue(adjacent.overlaps(new CutoverAssessment.Intervals(List.of("192.0.2.127/32"))));
        assertFalse(gap.overlaps(new CutoverAssessment.Intervals(List.of("192.0.2.64/32", "192.0.2.66/31"))));
        assertFalse(new CutoverAssessment.Intervals(List.of()).contains(address(0)));
        assertFalse(new CutoverAssessment.Intervals(List.of()).overlaps(adjacent));
    }

    @Test void scopeOverlapIsRefusedExactlyWhenTheAddressSetsIntersect() {
        int refused = 0, kept = 0;
        for (int c = 0; c < 2000; c++) {
            long seed = 21_000L + c; var random = rng(seed); String ctx = "seed=" + seed + " case=" + c;
            int mode = c % 3;
            var a = randomBlocks(random, 1, 12, mode == 0 ? 7 : mode == 1 ? 3 : 1, 32);
            var b = randomBlocks(random, 1, 12, mode == 0 ? 7 : 6, 32);
            boolean overlap = members(a).intersects(members(b));
            if (overlap) {
                var error = assertThrows(IllegalArgumentException.class, () -> new CutoverAssessment.Scope(a, b), ctx + " a=" + a + " b=" + b);
                assertTrue(error.getMessage().startsWith("SCOPE_OVERLAP"), ctx + " " + error.getMessage()); refused++;
            } else {
                var scope = new CutoverAssessment.Scope(a, b);
                assertEquals(a, scope.segment(), ctx); assertEquals(b, scope.peers(), ctx); kept++;
            }
        }
        assertTrue(refused > 100 && kept > 100, "both outcomes are exercised: refused=" + refused + " kept=" + kept);
    }

    // ---- the test target policy ----------------------------------------------------------------------------------------

    /** Pure decision of a tuple: a mixed hash picks WOULD_DROP, NOT_DECIDED or WOULD_ALLOW with the configured percentages. */
    static String verdict(long salt, int dropPercent, int undecidedPercent, String source, String destination, String protocol, int port,
            String fromZone, String toZone) {
        long z = Objects.hash(salt, source, destination, protocol, port, fromZone, toZone) + 0x9E3779B97F4A7C15L;
        z = (z ^ (z >>> 30)) * 0xBF58476D1CE4E5B9L; z = (z ^ (z >>> 27)) * 0x94D049BB133111EBL; z ^= z >>> 31;
        int roll = (int) Math.floorMod(z, 100L);
        return roll < dropPercent ? "WOULD_DROP" : roll < dropPercent + undecidedPercent ? "NOT_DECIDED" : "WOULD_ALLOW";
    }

    static final class FakePolicy implements CutoverAssessment.FlowPolicy {
        final long salt; final int dropPercent, undecidedPercent; int calls;
        FakePolicy(long salt, int dropPercent, int undecidedPercent) { this.salt = salt; this.dropPercent = dropPercent; this.undecidedPercent = undecidedPercent; }
        String verdict(String s, String d, String p, int port, String f, String t) { return CutoverAssessmentOracleTest.verdict(salt, dropPercent, undecidedPercent, s, d, p, port, f, t); }
        @Override public CutoverAssessment.Decision decide(String s, String d, String p, int port, String f, String t) {
            calls++; String verdict = verdict(s, d, p, port, f, t); return new CutoverAssessment.Decision(verdict, "fake " + verdict, null, null, List.of());
        }
    }

    // ---- generated traffic -----------------------------------------------------------------------------------------------

    static final class Row {
        boolean valid, v6; int s, d, port; String proto, action = "", sourceZone = "", destinationZone = ""; long count = 1;
        List<String> cells;
    }

    static final class Config {
        boolean actions, counts, zones;
        PolicyKind policyKind; FakePolicy fake, old; String notEvaluableReason;
        CutoverAssessment.Scope scope; BitSet segment, peers; String segmentZone = "ZS", peerZone = "ZP";
        int uploads;
    }
    enum PolicyKind { FAKE, NOT_COLLECTED, NOT_EVALUABLE }

    static final String[][] PROTOCOLS = {{"tcp", "tcp"}, {"udp", "udp"}, {"6", "tcp"}, {"17", "udp"}, {"TCP", "tcp"}, {" udp ", "udp"},
        {"icmp", "icmp"}, {"gre", "gre"}};
    static final int[] COMMON_PORTS = {0, 22, 53, 80, 443, 8080, 65535};
    static final int[] HOSTS = {0, 1, 2, 3, 64, 65, 127, 128, 129, 200, 255};
    static final String[] ACTIONS = {"accept", "allow", "permit", "drop", "deny", "reject", "block", "blocked", "dropped", "denied", "rejected", "allowed", "DROP", " Deny ", " ALLOWED ", "Blocked", "other", "", "log", "monitored"};

    static String ipv4(int index) { return BASES[index / 256] + index % 256; }

    static Row randomRow(Random random, Config config) {
        var row = new Row(); row.valid = true;
        int kind = random.nextInt(100);
        row.s = random.nextInt(3) * 256 + HOSTS[random.nextInt(HOSTS.length)]; row.d = random.nextInt(3) * 256 + HOSTS[random.nextInt(HOSTS.length)];
        String source = ipv4(row.s), destination = ipv4(row.d);
        row.port = random.nextInt(4) == 0 ? random.nextInt(65536) : COMMON_PORTS[random.nextInt(COMMON_PORTS.length)];
        String port = Integer.toString(row.port);
        String[] protocol = PROTOCOLS[random.nextInt(PROTOCOLS.length)]; String protocolText = protocol[0]; row.proto = protocol[1];
        String action = config.actions ? rawAction(random, row) : "";
        String count = "";
        if (config.counts) { row.count = random.nextInt(10) == 0 ? 1_000_000_000L : 1 + random.nextInt(5); count = Long.toString(row.count); }
        row.sourceZone = config.zones ? new String[]{"", "ZA", "ZB"}[random.nextInt(3)] : ""; row.destinationZone = config.zones ? new String[]{"", "ZA", "ZB"}[random.nextInt(3)] : "";
        boolean short_ = false, long_ = false;
        if (kind < 4) { row.v6 = true; if (random.nextBoolean()) source = "2001:db8::" + random.nextInt(5); else destination = "2001:db8::" + random.nextInt(5); if (random.nextInt(3) == 0) { source = "2001:db8::1"; destination = "2001:db8::2"; } }
        else if (kind < 7) { port = new String[]{"70000", "abc", "", "65536", "-1"}[random.nextInt(5)]; row.valid = false; }
        else if (kind < 9) { if (random.nextBoolean()) source = new String[]{"bad", ""}[random.nextInt(2)]; else destination = new String[]{"bad", ""}[random.nextInt(2)]; row.valid = false; }
        else if (kind < 11) { protocolText = new String[]{"", "t!cp"}[random.nextInt(2)]; row.valid = false; }
        else if (kind < 13) { short_ = true; row.valid = false; }
        else if (kind < 14) { long_ = true; row.valid = false; }
        else if (kind < 16 && config.counts) { count = new String[]{"0", "x", "1000000001", "-3", ""}[random.nextInt(5)]; row.valid = false; }
        var cells = new ArrayList<>(List.of(source, destination, port, protocolText));
        if (config.actions) cells.add(action);
        if (config.counts) cells.add(count);
        if (config.zones) { cells.add(row.sourceZone); cells.add(row.destinationZone); }
        if (short_) cells.remove(cells.size() - 1);
        if (long_) cells.add("extra");
        row.cells = cells;
        return row;
    }
    /** The action text as written in the CSV (may carry spaces or capitals); the oracle keeps only its trimmed lower case form. */
    static String rawAction(Random random, Row row) {
        String text = ACTIONS[random.nextInt(ACTIONS.length)]; row.action = text.trim().toLowerCase(Locale.ROOT); return text;
    }

    static InputStream csv(String text) { return new ByteArrayInputStream(text.getBytes(StandardCharsets.UTF_8)); }

    static final class Tuple {
        String direction, source, destination, protocol; int port, s; long count, dropRows, otherRows; String sourceZone = "", destinationZone = "";
        String decision, reason, old;
        boolean alreadyDropped() { return dropRows > 0 && otherRows == 0; }
    }

    /** One generated assessment: its input, the oracle's expectation computed with plain maps, and the production result. */
    @Test void generatedAssessmentsMatchThePlainOracle() throws Exception {
        Set<String> readinessSeen = new TreeSet<>(); int withOld = 0, withMissing = 0;
        for (int c = 0; c < 200; c++) {
            long seed = 31_000L + c; var random = rng(seed); String ctx = "seed=" + seed + " case=" + c;
            var config = new Config();
            // scope: non-overlapping random blocks (fixed scope when the random draw overlaps)
            List<String> segmentBlocks, peerBlocks; int tries = 0;
            do {
                int widest = random.nextBoolean() ? 26 : 32;
                segmentBlocks = randomBlocks(random, 1, 3, 3, widest); peerBlocks = randomBlocks(random, 1, 3, 6, widest);
            } while (members(segmentBlocks).intersects(members(peerBlocks)) && ++tries < 50);
            if (tries >= 50) { segmentBlocks = List.of("192.0.2.0/24"); peerBlocks = List.of("198.51.100.0/24"); }
            config.scope = new CutoverAssessment.Scope(segmentBlocks, peerBlocks);
            config.segment = members(segmentBlocks); config.peers = members(peerBlocks);
            config.actions = random.nextBoolean(); config.counts = random.nextInt(3) == 0; config.zones = random.nextInt(10) < 3;
            int[] dropMix = {0, 5, 30, 100}, undecidedMix = {0, 10, 40};
            int pick = random.nextInt(10);
            config.policyKind = pick < 6 ? PolicyKind.FAKE : pick < 8 ? PolicyKind.NOT_COLLECTED : PolicyKind.NOT_EVALUABLE;
            config.fake = new FakePolicy(seed, dropMix[random.nextInt(dropMix.length)], undecidedMix[random.nextInt(undecidedMix.length)]);
            if (random.nextBoolean()) config.old = new FakePolicy(seed + 7, dropMix[random.nextInt(dropMix.length)], undecidedMix[random.nextInt(undecidedMix.length)]);
            if (config.old != null) withOld++;
            CutoverAssessment.FlowPolicy policy = switch (config.policyKind) {
                case FAKE -> config.fake;
                case NOT_COLLECTED -> CutoverAssessment.notEvaluable(CutoverAssessment.VENDOR_POLICY_NOT_COLLECTED);
                case NOT_EVALUABLE -> CutoverAssessment.notEvaluable(CutoverAssessment.VENDOR_POLICY_NOT_EVALUABLE);
            };
            String notEvaluableReason = switch (config.policyKind) {
                case FAKE -> null; case NOT_COLLECTED -> CutoverAssessment.VENDOR_POLICY_NOT_COLLECTED; case NOT_EVALUABLE -> CutoverAssessment.VENDOR_POLICY_NOT_EVALUABLE;
            };

            int rowCount = 1 + random.nextInt(60); var rows = new ArrayList<Row>();
            for (int i = 0; i < rowCount; i++) rows.add(randomRow(random, config));
            config.uploads = rowCount >= 2 ? 1 + random.nextInt(Math.min(3, rowCount)) : 1;

            // ---- the oracle, plain code ----
            long ipv6 = 0, invalid = 0, outOfScope = 0, inScope = 0, unrecognised = 0;
            Map<String, Tuple> expected = new LinkedHashMap<>();
            for (Row row : rows) {
                if (!row.valid) { invalid++; continue; }
                if (row.v6) { ipv6 += row.count; continue; }
                String direction = config.segment.get(row.s) && config.peers.get(row.d) ? "SEGMENT_TO_PEER"
                    : config.peers.get(row.s) && config.segment.get(row.d) ? "PEER_TO_SEGMENT" : null;
                if (direction == null) { outOfScope += row.count; continue; }
                inScope += row.count;
                String key = direction + "|" + ipv4(row.s) + "|" + ipv4(row.d) + "|" + row.proto + "|" + row.port;
                Tuple tuple = expected.computeIfAbsent(key, k -> {
                    var t = new Tuple(); t.direction = direction; t.source = ipv4(row.s); t.destination = ipv4(row.d); t.protocol = row.proto; t.port = row.port; t.s = row.s; return t;
                });
                tuple.count += row.count;
                if (tuple.sourceZone.isEmpty()) tuple.sourceZone = row.sourceZone;
                if (tuple.destinationZone.isEmpty()) tuple.destinationZone = row.destinationZone;
                if (config.actions && DROPS.contains(row.action)) tuple.dropRows += row.count;
                else { tuple.otherRows += row.count; if (config.actions && !ACCEPTS.contains(row.action)) unrecognised += row.count; }
            }
            long drops = 0, open = 0, already = 0; Map<String, Long> byDecision = new TreeMap<>();
            for (Tuple t : expected.values()) {
                boolean tcpUdp = t.protocol.equals("tcp") || t.protocol.equals("udp"), forward = t.direction.equals("SEGMENT_TO_PEER");
                if (notEvaluableReason != null) { t.decision = "NOT_EVALUABLE"; t.reason = notEvaluableReason; }
                else if (!tcpUdp) { t.decision = "NOT_EVALUABLE"; t.reason = "protocol unsupported"; }
                else {
                    t.decision = config.fake.verdict(t.source, t.destination, t.protocol, t.port, forward ? "ZS" : "ZP", forward ? "ZP" : "ZS");
                    t.reason = "fake " + t.decision;
                }
                if (config.old != null && tcpUdp) t.old = config.old.verdict(t.source, t.destination, t.protocol, t.port, t.sourceZone, t.destinationZone);
                byDecision.merge(t.decision, 1L, Long::sum);
                if (t.alreadyDropped()) { already++; continue; }
                if (t.decision.equals("WOULD_DROP")) drops++;
                else if (t.decision.equals("NOT_DECIDED") || t.decision.equals("NOT_EVALUABLE")) open++;
            }
            int total = expected.size();
            String readiness = total == 0 ? "NO_EVIDENCE" : drops > 0 ? "BLOCKERS_FOUND" : open > 0 ? "NOT_DECIDED" : "NO_BLOCKERS_IN_EVALUATED_FLOWS";
            String headline = switch (readiness) {
                case "BLOCKERS_FOUND" -> drops + " of " + total + " evaluated flows would be dropped by the target policy.";
                case "NOT_DECIDED" -> "No flow is proven dropped, but " + open + " of " + total + " flows are not decided or not evaluable.";
                case "NO_BLOCKERS_IN_EVALUATED_FLOWS" -> "No blocking flow found among " + total + " evaluated flows. Coverage is incomplete: read the coverage list.";
                default -> "No flow in the uploaded logs falls in this segment's redirect scope.";
            };
            readinessSeen.add(readiness);

            // ---- production ----
            var mapping = new HashMap<>(Map.of("source", "src", "destination", "dst", "port", "port", "protocol", "proto"));
            String header = HEADER;
            if (config.actions) { mapping.put("action", "act"); header += ",act"; }
            if (config.counts) { mapping.put("count", "cnt"); header += ",cnt"; }
            if (config.zones) { mapping.put("sourceZone", "sz"); mapping.put("destinationZone", "dz"); header += ",sz,dz"; }
            var target = new CutoverAssessment.Target(policy, "ZS", "ZP", false, false);
            var run = CutoverAssessment.start(config.scope, target, config.old);
            long fileRows = 0;
            for (int u = 0; u < config.uploads; u++) {
                int from = rows.size() * u / config.uploads, to = rows.size() * (u + 1) / config.uploads;
                var text = new StringBuilder(header).append('\n');
                for (Row row : rows.subList(from, to)) text.append(String.join(",", row.cells)).append('\n');
                run.read(csv(text.toString()), mapping); fileRows += to - from;
            }
            var result = run.finish(Instant.now().plusSeconds(600));

            // ---- compare ----
            assertEquals("COMPLETE", result.status(), ctx);
            assertEquals(readiness, result.readiness(), ctx + " readiness drops=" + drops + " open=" + open + " tuples=" + total);
            assertEquals(readiness, result.summary().get("readiness"), ctx);
            assertEquals(headline, result.summary().get("headline"), ctx);
            var counts = counts(result);
            assertEquals((long) total, num(counts, "tuples"), ctx + " tuple count"); assertEquals(inScope, num(counts, "flows"), ctx + " in-scope flow count");
            assertEquals(already, num(counts, "alreadyDroppedTuples"), ctx); assertEquals(drops, num(counts, "blockingTuples"), ctx); assertEquals(open, num(counts, "openTuples"), ctx);
            long decisionSum = 0;
            for (String decision : ORDER) { assertEquals(byDecision.getOrDefault(decision, 0L), num(counts, decision), ctx + " " + decision); decisionSum += num(counts, decision); }
            assertEquals((long) total, decisionSum, ctx + " decisions add up to tuples");
            assertEquals(total, result.flows().size(), ctx);
            var uploads = uploads(result);
            assertEquals(config.uploads, uploads.size(), ctx);
            assertEquals(fileRows, uploads.stream().mapToLong(u -> num(u, "rowCount")).sum(), ctx + " data rows read");
            assertEquals(invalid, uploads.stream().mapToLong(u -> num(u, "invalidRows")).sum(), ctx + " invalid rows per upload");
            assertEquals(inScope, uploads.stream().mapToLong(u -> num(u, "inScopeFlows")).sum(), ctx + " in-scope flows per upload");
            assertEquals(inScope + outOfScope + ipv6, rows.stream().filter(r -> r.valid).mapToLong(r -> r.count).sum(), ctx + " valid flows are conserved");
            var coverage = coverage(result);
            assertCoverage(coverage, "OUT_OF_SCOPE_FLOWS", outOfScope, ctx); assertCoverage(coverage, "IPV6_FLOWS_SET_ASIDE", ipv6, ctx);
            assertCoverage(coverage, "INVALID_ROWS", invalid, ctx); assertCoverage(coverage, "ACTION_VALUES_UNRECOGNISED", unrecognised, ctx);

            int lastDecision = 0; long lastCount = Long.MAX_VALUE; Set<String> seen = new HashSet<>();
            for (var flow : result.flows()) {
                String key = flow.get("direction") + "|" + flow.get("flowSource") + "|" + flow.get("flowDestination") + "|" + flow.get("protocol") + "|" + flow.get("port");
                assertTrue(seen.add(key), ctx + " duplicate tuple " + key);
                Tuple t = expected.get(key); assertNotNull(t, ctx + " unexpected tuple " + key);
                assertEquals(t.count, num(flow, "flowCount"), ctx + " flowCount " + key);
                assertEquals(t.decision, flow.get("decision"), ctx + " decision " + key); assertEquals(t.reason, flow.get("decisionReason"), ctx + " reason " + key);
                if (!t.decision.equals("WOULD_ALLOW")) assertNotEquals("WOULD_ALLOW", flow.get("decision"), ctx + " fail closed " + key);
                var flags = new ArrayList<String>();
                if (t.alreadyDropped()) flags.add("ALREADY_DROPPED_TODAY");
                if (t.old != null) flags.add(switch (t.old) { case "WOULD_ALLOW" -> "OLD_PATH_ALLOWED"; case "WOULD_DROP" -> "OLD_PATH_DROPPED"; default -> "OLD_PATH_NOT_DECIDED"; });
                assertEquals(flags, flow.get("flags"), ctx + " flags " + key);
                assertEquals(t.old, flow.get("oldPathDecision"), ctx + " old path " + key);
                int index = ORDER.indexOf(t.decision);
                assertTrue(index >= lastDecision, ctx + " flows are listed in decision order " + key);
                if (index == lastDecision) assertTrue(num(flow, "flowCount") <= lastCount, ctx + " flows are listed by descending count " + key);
                else lastCount = Long.MAX_VALUE;
                lastDecision = index; lastCount = Math.min(lastCount, num(flow, "flowCount"));
            }

            // ---- missing rules ----
            Map<String, List<Tuple>> groups = new TreeMap<>();
            for (Tuple t : expected.values()) {
                if (!(t.decision.equals("WOULD_DROP") || t.decision.equals("NOT_DECIDED")) || t.alreadyDropped()) continue;
                if (t.old != null && !t.old.equals("WOULD_ALLOW")) continue;
                groups.computeIfAbsent(t.direction + "|" + t.destination + "|" + t.protocol + "|" + t.port, k -> new ArrayList<>()).add(t);
            }
            assertEquals((long) groups.size(), num(counts, "missingRuleGroups"), ctx + " missing rule group count");
            assertEquals(groups.size(), result.missingRules().size(), ctx + " missing rule groups");
            if (!groups.isEmpty()) withMissing++;
            long lastGroup = Long.MAX_VALUE;
            for (var group : result.missingRules()) {
                String key = group.get("direction") + "|" + group.get("flowDestination") + "|" + group.get("protocol") + "|" + group.get("port");
                var members = groups.get(key); assertNotNull(members, ctx + " unexpected missing-rule group " + key);
                assertEquals(members.stream().mapToLong(t -> t.count).sum(), num(group, "flowCount"), ctx + " group flows " + key);
                var sources = new TreeMap<Integer, String>(); members.forEach(t -> sources.put(t.s, t.source));
                assertEquals((long) sources.size(), num(group, "sourceCount"), ctx + " group sources " + key);
                assertEquals(new ArrayList<>(sources.values()), group.get("flowSources"), ctx + " group source list " + key);
                Map<String, Long> decisions = new TreeMap<>(); members.forEach(t -> decisions.merge(t.decision, 1L, Long::sum));
                Map<String, Long> actual = new TreeMap<>();
                for (var entry : cast(group.get("decisionCounts"))) actual.put((String) entry.get("decision"), num(entry, "count"));
                assertEquals(decisions, actual, ctx + " group decisions " + key);
                assertTrue(num(group, "flowCount") <= lastGroup, ctx + " group order"); lastGroup = num(group, "flowCount");
            }
        }
        assertEquals(Set.of("NO_EVIDENCE", "BLOCKERS_FOUND", "NOT_DECIDED", "NO_BLOCKERS_IN_EVALUATED_FLOWS"), readinessSeen, "every readiness value is generated");
        assertTrue(withOld > 40 && withMissing > 20, "old-path and missing-rule cases are exercised: old=" + withOld + " missing=" + withMissing);
    }

    // ---- structured cases ----------------------------------------------------------------------------------------------------

    static final CutoverAssessment.Scope SCOPE = new CutoverAssessment.Scope(List.of("192.0.2.0/24"), List.of("198.51.100.0/24"));
    static final Map<String, String> MAPPING = Map.of("source", "src", "destination", "dst", "port", "port", "protocol", "proto", "action", "act");

    @Test void aDeadlineInThePastLeavesEveryEvaluatedTupleNotDecided() throws Exception {
        var policy = new FakePolicy(5, 0, 0); var old = new FakePolicy(6, 0, 0);
        var run = CutoverAssessment.start(SCOPE, new CutoverAssessment.Target(policy, "ZS", "ZP", false, false), old);
        run.read(csv(HEADER + ",act\n192.0.2.1,198.51.100.1,443,tcp,accept\n192.0.2.2,198.51.100.1,443,tcp,drop\n"
            + "192.0.2.3,198.51.100.1,53,udp,accept\n192.0.2.4,198.51.100.1,0,icmp,accept\n"), MAPPING);
        var result = run.finish(Instant.EPOCH);
        assertEquals("INCOMPLETE", result.status()); assertEquals("NOT_DECIDED", result.readiness());
        assertEquals(0, policy.calls, "the policy is not asked after the deadline"); assertEquals(0, old.calls, "the old path is not asked after the deadline");
        for (var flow : result.flows()) {
            boolean icmp = "icmp".equals(flow.get("protocol"));
            assertEquals(icmp ? "NOT_EVALUABLE" : "NOT_DECIDED", flow.get("decision"), String.valueOf(flow));
            assertEquals(icmp ? CutoverAssessment.PROTOCOL : CutoverAssessment.TIME_LIMIT, flow.get("decisionReason"), String.valueOf(flow));
            assertFalse(((List<?>) flow.get("flags")).stream().anyMatch(f -> String.valueOf(f).startsWith("OLD_PATH")), String.valueOf(flow));
        }
        var counts = counts(result);
        assertEquals(4L, num(counts, "tuples")); assertEquals(3L, num(counts, "NOT_DECIDED")); assertEquals(1L, num(counts, "NOT_EVALUABLE"));
        assertEquals(1L, num(counts, "alreadyDroppedTuples")); assertEquals(3L, num(counts, "openTuples")); assertEquals(0L, num(counts, "WOULD_ALLOW"));
        assertTrue(result.missingRules().isEmpty());
        assertCoverage(coverage(result), "ASSESSMENT_INCOMPLETE", 2, "past deadline");   // the two tcp/udp tuples not dropped today

        // Only tuples dropped today: still INCOMPLETE and never a "no blockers" verdict.
        var dropped = CutoverAssessment.start(SCOPE, new CutoverAssessment.Target(policy, "ZS", "ZP", false, false), null);
        dropped.read(csv(HEADER + ",act\n192.0.2.2,198.51.100.1,443,tcp,drop\n"), MAPPING);
        var droppedResult = dropped.finish(Instant.EPOCH);
        assertEquals("INCOMPLETE", droppedResult.status()); assertEquals("NOT_DECIDED", droppedResult.readiness());

        // A target that is not evaluable decides nothing and spends no time: COMPLETE, NOT_EVALUABLE.
        var none = CutoverAssessment.start(SCOPE, new CutoverAssessment.Target(CutoverAssessment.notEvaluable(CutoverAssessment.VENDOR_POLICY_NOT_EVALUABLE), "", "", false, false), null);
        none.read(csv(HEADER + "\n192.0.2.1,198.51.100.1,443,tcp\n"), Map.of("source", "src", "destination", "dst", "port", "port", "protocol", "proto"));
        var noneResult = none.finish(Instant.EPOCH);
        assertEquals("COMPLETE", noneResult.status()); assertEquals("NOT_DECIDED", noneResult.readiness());
        assertEquals(CutoverAssessment.VENDOR_POLICY_NOT_EVALUABLE, noneResult.flows().get(0).get("decisionReason"));
    }

    @Test void moreThanTheTupleLimitIsRefusedAndExactlyTheLimitIsAssessed() throws Exception {
        var allow = new CutoverAssessment.Target(new FakePolicy(9, 0, 0), "ZS", "ZP", false, false);
        var rows = new StringBuilder(HEADER).append('\n');
        for (int i = 0; i < CutoverAssessment.MAX_TUPLES; i++) rows.append("192.0.2.8,198.51.100.8,").append(i).append(",tcp\n");
        var exact = CutoverAssessment.start(SCOPE, allow, null);
        exact.read(csv(rows.toString()), Map.of("source", "src", "destination", "dst", "port", "port", "protocol", "proto"));
        var result = exact.finish(Instant.now().plusSeconds(600));
        assertEquals((long) CutoverAssessment.MAX_TUPLES, num(counts(result), "tuples")); assertEquals("NO_BLOCKERS_IN_EVALUATED_FLOWS", result.readiness());
        rows.append("192.0.2.8,198.51.100.8,").append(CutoverAssessment.MAX_TUPLES).append(",tcp\n");   // the 50,001st distinct tuple
        var over = CutoverAssessment.start(SCOPE, allow, null);
        var error = assertThrows(IllegalArgumentException.class, () -> over.read(csv(rows.toString()), Map.of("source", "src", "destination", "dst", "port", "port", "protocol", "proto")));
        assertTrue(error.getMessage().startsWith("TUPLE_LIMIT"), error.getMessage());
        // The same flow again is not a new tuple: 50,000 distinct plus a repeat is within the limit.
        var repeat = new StringBuilder(rows.substring(0, rows.lastIndexOf("192.0.2.8,198.51.100.8," + CutoverAssessment.MAX_TUPLES))).append("192.0.2.8,198.51.100.8,0,tcp\n");
        var again = CutoverAssessment.start(SCOPE, allow, null);
        again.read(csv(repeat.toString()), Map.of("source", "src", "destination", "dst", "port", "port", "protocol", "proto"));
        var repeated = again.finish(Instant.now().plusSeconds(600));
        assertEquals((long) CutoverAssessment.MAX_TUPLES, num(counts(repeated), "tuples")); assertEquals(CutoverAssessment.MAX_TUPLES + 1L, num(counts(repeated), "flows"));
    }

    @Test void missingRuleGroupListsFiftySourcesAndSummarisesMore() throws Exception {
        var drop = new CutoverAssessment.Target(new FakePolicy(3, 100, 0), "ZS", "ZP", false, false);
        for (int sources : new int[]{50, 51}) {
            var text = new StringBuilder(HEADER).append('\n');
            for (int i = 0; i < sources; i++) text.append("192.0.2.").append(i).append(",198.51.100.8,443,tcp\n");
            var run = CutoverAssessment.start(SCOPE, drop, null);
            run.read(csv(text.toString()), Map.of("source", "src", "destination", "dst", "port", "port", "protocol", "proto"));
            var result = run.finish(Instant.now().plusSeconds(600));
            assertEquals(1, result.missingRules().size(), "sources=" + sources);
            var group = result.missingRules().get(0);
            assertEquals((long) sources, num(group, "sourceCount")); assertEquals((long) sources, num(group, "flowCount"));
            if (sources == 50) { assertEquals(50, ((List<?>) group.get("flowSources")).size()); assertFalse(group.containsKey("sourceRange")); }
            else { assertFalse(group.containsKey("flowSources")); assertEquals("192.0.2.0-192.0.2.50", group.get("sourceRange")); }
        }
    }

    // ---- helpers -------------------------------------------------------------------------------------------------------------

    static long num(Map<String, Object> map, String key) { return ((Number) Objects.requireNonNull(map.get(key), key)).longValue(); }
    @SuppressWarnings("unchecked") static Map<String, Object> counts(CutoverAssessment.Result result) { return (Map<String, Object>) result.summary().get("counts"); }
    @SuppressWarnings("unchecked") static List<Map<String, Object>> coverage(CutoverAssessment.Result result) { return (List<Map<String, Object>>) result.summary().get("coverage"); }
    @SuppressWarnings("unchecked") static List<Map<String, Object>> uploads(CutoverAssessment.Result result) { return (List<Map<String, Object>>) result.summary().get("uploads"); }
    @SuppressWarnings("unchecked") static List<Map<String, Object>> cast(Object value) { return (List<Map<String, Object>>) value; }

    /** The coverage entry {@code code} carries {@code expected} when positive and is absent when zero. */
    static void assertCoverage(List<Map<String, Object>> coverage, String code, long expected, String ctx) {
        var entries = coverage.stream().filter(c -> code.equals(c.get("code"))).toList();
        if (expected == 0) assertTrue(entries.isEmpty(), ctx + " " + code + " must be absent at zero");
        else { assertEquals(1, entries.size(), ctx + " " + code); assertEquals(expected, num(entries.get(0), "count"), ctx + " " + code); }
    }
}
