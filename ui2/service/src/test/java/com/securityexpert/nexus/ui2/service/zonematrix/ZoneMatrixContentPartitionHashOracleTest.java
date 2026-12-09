package com.securityexpert.nexus.ui2.service.zonematrix;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneBlock.Family;
import com.securityexpert.nexus.ui2.service.zonematrix.ZonePartition.Placed;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.UUID;
import java.util.function.Function;
import org.junit.jupiter.api.Test;

/**
 * Seeded differential oracle for the zone partition and the version content hash of the Zone matrix
 * ({@code ZonePartition}, {@code ZoneBlock}, {@code ZoneMatrixContent}), contract
 * {@code docs/design/ZONE_MATRIX_CONTRACT.md} (FROZEN, rev 2) sections 3.1, 3.2, 3.3, 3.5, 4 and 4.1, acceptance rows
 * ZM-1 (partition exactness, duplicate blocks refused) and ZM-3 (the hash recomputes from stored content).
 *
 * <p><b>The references</b> are written here from the contract text and share no code with production: the partition
 * model cuts the address space at every block edge and asks "the longest containing prefix" of each elementary
 * interval by brute force ({@link #modelSegments}); the canonical bytes are written by {@link #independentJson} from a
 * plain data model with its own sort, its own RFC 5952 address writer and its own string escaping; the effective
 * statement model is {@link #modelEffective}. Fixed seeds {@code 20261129} and {@code 7}.</p>
 *
 * <p>Names starting {@code OBSERVED_} pin today's answer where the contract is silent; each is a question for the
 * Product Owner, not a decision. Automated validation only; no real-environment claim.</p>
 */
class ZoneMatrixContentPartitionHashOracleTest {
    private static final long[] SEEDS = {20261129L, 7L};
    private static final int ROUNDS = 300;
    private static final BigInteger V6_BASE = new BigInteger("20010db8", 16).shiftLeft(96);
    private static final long[] V4_ROOTS = {0xC0000200L, 0xC6336400L};
    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final List<String> MY_STATEMENTS = List.of("DENY_ALL", "ALLOW_LISTED", "ALLOW_ANY");
    private static final List<String> MY_SEVERITIES = List.of("LOW", "MEDIUM", "HIGH", "CRITICAL");
    private static final List<String> VOCAB = List.of("tcp/443", "tcp/8000-8099", "udp/53", "icmp/8", "icmp/8/0",
            "icmp6/128", "ipproto/50", "app:pan:ssl");
    private static final String UNASSIGNED = "UNASSIGNED";

    enum Mode { V4, V6, MIXED }

    // ------------------------------------------------------------------------------------------------------------
    // Block and partition generation
    // ------------------------------------------------------------------------------------------------------------

    private static ZoneBlock masked(Family family, BigInteger start, int prefix) {
        BigInteger host = BigInteger.ONE.shiftLeft(family.bits - prefix).subtract(BigInteger.ONE);
        return new ZoneBlock(family, start.andNot(host), prefix);
    }

    private static BigInteger randomBelow(Random random, BigInteger bound) {
        return new BigInteger(bound.bitLength() + 8, random).mod(bound);
    }

    /** A child of {@code parent} with a longer prefix, or null when the parent is a single address. */
    private static ZoneBlock child(Random random, ZoneBlock parent) {
        int room = parent.family().bits - parent.prefix();
        if (room == 0) return null;
        int prefix = parent.prefix() + 1 + random.nextInt(Math.min(room, random.nextInt(4) == 0 ? room : 5));
        BigInteger start = parent.start().add(randomBelow(random, parent.size()));
        return masked(parent.family(), start, prefix);
    }

    private static ZoneBlock genV4(Random random, List<ZoneBlock> existing) {
        if (!existing.isEmpty() && random.nextInt(100) < 45) {
            ZoneBlock c = child(random, existing.get(random.nextInt(existing.size())));
            if (c != null) return c;
        }
        long root = V4_ROOTS[random.nextInt(V4_ROOTS.length)];
        int roll = random.nextInt(100);
        if (roll < 4) {
            int[] wide = {0, 8, 16, 20};
            return masked(Family.IPV4, BigInteger.valueOf(root), wide[random.nextInt(wide.length)]);
        }
        int prefix = 24 + random.nextInt(9);
        return masked(Family.IPV4, BigInteger.valueOf(root + random.nextInt(256)), prefix);
    }

    private static ZoneBlock genV6(Random random, List<ZoneBlock> existing) {
        if (!existing.isEmpty() && random.nextInt(100) < 55) {
            ZoneBlock c = child(random, existing.get(random.nextInt(existing.size())));
            if (c != null) return c;
        }
        int roll = random.nextInt(100);
        if (roll < 3) return masked(Family.IPV6, V6_BASE, 32);
        if (roll < 4) return masked(Family.IPV6, BigInteger.ZERO, 0);
        int prefix = 48 + random.nextInt(81);
        return masked(Family.IPV6, V6_BASE.add(new BigInteger(96, random)), prefix);
    }

    private static String uuid(Random random) { return new UUID(random.nextLong(), random.nextLong()).toString(); }

    record Scenario(List<Placed> placed, List<String> zones) {}

    private static Scenario genScenario(Random random, Mode mode) {
        int zoneCount = 1 + random.nextInt(5);
        List<String> zones = new ArrayList<>();
        for (int i = 0; i < zoneCount; i++) zones.add(uuid(random));
        List<Placed> placed = new ArrayList<>();
        Map<ZoneBlock, String> holders = new HashMap<>();
        List<ZoneBlock> v4 = new ArrayList<>(), v6 = new ArrayList<>();
        int n = 1 + random.nextInt(14);
        for (int i = 0; i < n; i++) {
            if (!placed.isEmpty() && random.nextInt(100) < 8) {
                Placed q = placed.get(random.nextInt(placed.size()));
                placed.add(new Placed(q.zoneId(), q.block()));
                continue;
            }
            boolean six = mode == Mode.V6 || (mode == Mode.MIXED && random.nextBoolean());
            ZoneBlock block = six ? genV6(random, v6) : genV4(random, v4);
            String zone = zones.get(random.nextInt(zones.size()));
            String holder = holders.get(block);
            if (holder != null) zone = holder; else holders.put(block, zone);
            placed.add(new Placed(zone, block));
            (six ? v6 : v4).add(block);
        }
        Collections.shuffle(placed, random);
        return new Scenario(placed, zones);
    }

    /** The scenario after a plausible edit: blocks dropped, moved to another zone, and new blocks added. */
    private static Scenario mutateScenario(Random random, Scenario before, Mode mode) {
        List<String> zones = new ArrayList<>(before.zones());
        if (random.nextInt(4) == 0) zones.add(uuid(random));
        List<Placed> placed = new ArrayList<>();
        Map<ZoneBlock, String> holders = new HashMap<>();
        List<ZoneBlock> v4 = new ArrayList<>(), v6 = new ArrayList<>();
        for (Placed p : before.placed()) {
            if (random.nextInt(100) < 20) continue;
            String zone = random.nextInt(100) < 30 ? zones.get(random.nextInt(zones.size())) : p.zoneId();
            String holder = holders.get(p.block());
            if (holder != null) zone = holder; else holders.put(p.block(), zone);
            placed.add(new Placed(zone, p.block()));
            (p.block().family() == Family.IPV6 ? v6 : v4).add(p.block());
        }
        int extra = random.nextInt(5);
        for (int i = 0; i < extra; i++) {
            boolean six = mode == Mode.V6 || (mode == Mode.MIXED && random.nextBoolean());
            ZoneBlock block = six ? genV6(random, v6) : genV4(random, v4);
            String zone = zones.get(random.nextInt(zones.size()));
            String holder = holders.get(block);
            if (holder != null) zone = holder; else holders.put(block, zone);
            placed.add(new Placed(zone, block));
            (six ? v6 : v4).add(block);
        }
        Collections.shuffle(placed, random);
        return new Scenario(placed, zones);
    }

    // ------------------------------------------------------------------------------------------------------------
    // The partition reference model
    // ------------------------------------------------------------------------------------------------------------

    record Seg(BigInteger start, BigInteger end, String zone) {}

    private static BigInteger endOf(ZoneBlock b) {
        return b.start().add(BigInteger.ONE.shiftLeft(b.family().bits - b.prefix())).subtract(BigInteger.ONE);
    }

    private static BigInteger maxOf(Family f) { return BigInteger.ONE.shiftLeft(f.bits).subtract(BigInteger.ONE); }

    private static boolean holds(ZoneBlock b, Family f, BigInteger a) {
        return b.family() == f && a.compareTo(b.start()) >= 0 && a.compareTo(endOf(b)) <= 0;
    }

    /** Longest containing prefix over every block of the family, by brute force; null is UNASSIGNED. */
    private static String ownerOf(List<Placed> placed, Family f, BigInteger a) {
        String zone = null;
        int best = -1;
        for (Placed p : placed)
            if (holds(p.block(), f, a) && p.block().prefix() > best) { best = p.block().prefix(); zone = p.zoneId(); }
        return zone;
    }

    private static List<Seg> modelSegments(List<Placed> placed, Family f) {
        TreeSet<BigInteger> cuts = new TreeSet<>();
        cuts.add(BigInteger.ZERO);
        for (Placed p : placed) {
            if (p.block().family() != f) continue;
            cuts.add(p.block().start());
            if (endOf(p.block()).compareTo(maxOf(f)) < 0) cuts.add(endOf(p.block()).add(BigInteger.ONE));
        }
        List<BigInteger> list = new ArrayList<>(cuts);
        List<Seg> out = new ArrayList<>();
        for (int k = 0; k < list.size(); k++) {
            BigInteger lo = list.get(k), hi = k + 1 < list.size() ? list.get(k + 1).subtract(BigInteger.ONE) : maxOf(f);
            String owner = ownerOf(placed, f, lo);
            if (!out.isEmpty() && java.util.Objects.equals(out.get(out.size() - 1).zone(), owner))
                out.set(out.size() - 1, new Seg(out.get(out.size() - 1).start(), hi, owner));
            else out.add(new Seg(lo, hi, owner));
        }
        return out;
    }

    private static Map<String, Map<Family, BigInteger>> modelSizes(List<Placed> placed) {
        Map<String, Map<Family, BigInteger>> sizes = new HashMap<>();
        for (Family f : Family.values())
            for (Seg s : modelSegments(placed, f))
                sizes.computeIfAbsent(s.zone(), k -> new java.util.EnumMap<>(Family.class))
                        .merge(f, s.end().subtract(s.start()).add(BigInteger.ONE), BigInteger::add);
        return sizes;
    }

    /** Blocks fully inside another block of the same zone: (zone, block, nearest same-zone container) with multiplicity. */
    private static Map<String, Integer> modelRedundant(List<Placed> placed) {
        Map<String, Integer> copies = new HashMap<>();
        for (Placed p : placed) copies.merge(p.zoneId() + "|" + p.block(), 1, Integer::sum);
        Map<String, Integer> out = new TreeMap<>();
        for (var entry : copies.entrySet()) {
            String[] parts = entry.getKey().split("\\|", 2);
            ZoneBlock block = ZoneBlock.parse(parts[1]);
            ZoneBlock ancestor = null;
            for (Placed q : placed) {
                if (!q.zoneId().equals(parts[0]) || q.block().family() != block.family()) continue;
                if (q.block().prefix() < block.prefix() && holds(q.block(), block.family(), block.start())
                        && (ancestor == null || q.block().prefix() > ancestor.prefix())) ancestor = q.block();
            }
            if (ancestor != null) out.merge(parts[0] + "|" + block + "|" + ancestor, 1, Integer::sum);
            if (entry.getValue() > 1) out.merge(parts[0] + "|" + block + "|" + block, entry.getValue() - 1, Integer::sum);
        }
        return out;
    }

    private static Map<String, Integer> actualRedundant(ZonePartition partition) {
        Map<String, Integer> out = new TreeMap<>();
        for (var r : partition.redundant()) out.merge(r.zoneId() + "|" + r.block() + "|" + r.within(), 1, Integer::sum);
        return out;
    }

    private static boolean strictlyNestedAcrossZones(List<Placed> placed) {
        for (Placed p : placed) for (Placed q : placed)
            if (!p.zoneId().equals(q.zoneId()) && p.block().family() == q.block().family()
                    && p.block().prefix() < q.block().prefix() && holds(p.block(), q.block().family(), q.block().start())) return true;
        return false;
    }

    private static boolean nestedViaOtherZone(List<Placed> placed) {
        for (Placed a : placed) for (Placed c : placed) {
            if (!a.zoneId().equals(c.zoneId()) || a.block().family() != c.block().family()
                    || a.block().prefix() >= c.block().prefix() || !holds(a.block(), c.block().family(), c.block().start())) continue;
            for (Placed b : placed)
                if (!b.zoneId().equals(a.zoneId()) && b.block().family() == a.block().family()
                        && a.block().prefix() < b.block().prefix() && b.block().prefix() < c.block().prefix()
                        && holds(a.block(), a.block().family(), b.block().start()) && holds(b.block(), c.block().family(), c.block().start()))
                    return true;
        }
        return false;
    }

    private static List<BigInteger> probes(Random random, List<Placed> placed, Family f) {
        List<BigInteger> out = new ArrayList<>();
        out.add(BigInteger.ZERO);
        out.add(maxOf(f));
        for (Placed p : placed) {
            if (p.block().family() != f) continue;
            BigInteger s = p.block().start(), e = endOf(p.block());
            out.add(s); out.add(e);
            if (s.signum() > 0) out.add(s.subtract(BigInteger.ONE));
            if (e.compareTo(maxOf(f)) < 0) out.add(e.add(BigInteger.ONE));
            out.add(s.add(randomBelow(random, p.block().size())));
        }
        for (int i = 0; i < 24; i++)
            out.add(f == Family.IPV6 ? (i < 16 ? V6_BASE.add(new BigInteger(96, random)) : new BigInteger(128, random))
                    : BigInteger.valueOf(V4_ROOTS[random.nextInt(2)] + random.nextInt(256)));
        return out;
    }

    // ------------------------------------------------------------------------------------------------------------
    // 1. Partition exactness (ZM-1)
    // ------------------------------------------------------------------------------------------------------------

    @Test void partitionEqualsBruteForceLongestPrefixForIpv4Ipv6AndMixedVersions() {
        int rounds = 0, v6Rounds = 0, mixedRounds = 0, nested = 0, sameZoneRedundant = 0, viaOtherZone = 0, wideBlocks = 0;
        for (long seed : SEEDS) {
            Random random = new Random(seed);
            for (int round = 0; round < ROUNDS; round++) {
                Mode mode = Mode.values()[round % 3];
                Scenario sc = genScenario(random, mode);
                List<Placed> placed = sc.placed();
                ZonePartition partition = ZonePartition.of(placed);
                String ctx = "seed " + seed + " round " + round + " " + placed;
                rounds++;
                boolean hasV4 = placed.stream().anyMatch(p -> p.block().family() == Family.IPV4);
                boolean hasV6 = placed.stream().anyMatch(p -> p.block().family() == Family.IPV6);
                if (hasV6) v6Rounds++;
                if (hasV4 && hasV6) mixedRounds++;
                if (strictlyNestedAcrossZones(placed)) nested++;
                if (nestedViaOtherZone(placed)) viaOtherZone++;
                if (placed.stream().anyMatch(p -> p.block().prefix() < (p.block().family() == Family.IPV4 ? 24 : 48))) wideBlocks++;

                for (Family f : Family.values()) {
                    List<ZonePartition.Segment> actual = partition.segments(f);
                    List<Seg> expected = modelSegments(placed, f);
                    assertEquals(expected.size(), actual.size(), ctx);
                    for (int k = 0; k < expected.size(); k++) {
                        assertEquals(expected.get(k).start(), actual.get(k).start(), ctx);
                        assertEquals(expected.get(k).end(), actual.get(k).end(), ctx);
                        assertEquals(expected.get(k).zone(), actual.get(k).zoneId(), ctx);
                        assertEquals(f, actual.get(k).family(), ctx);
                    }
                    // sorted, non-overlapping, gap-free from 0 to the family maximum
                    assertEquals(BigInteger.ZERO, actual.get(0).start(), ctx);
                    assertEquals(maxOf(f), actual.get(actual.size() - 1).end(), ctx);
                    for (int k = 1; k < actual.size(); k++) {
                        assertEquals(actual.get(k - 1).end().add(BigInteger.ONE), actual.get(k).start(), ctx);
                        assertNotEquals(actual.get(k - 1).zoneId(), actual.get(k).zoneId(), "maximal runs: " + ctx);
                    }
                    for (BigInteger a : probes(random, placed, f))
                        assertEquals(ownerOf(placed, f, a), partition.zoneOf(new ZoneBlock(f, a, f.bits)), ctx + " at " + a);
                }
                // every address of the two documentation windows, by brute force
                for (long root : V4_ROOTS)
                    for (int i = 0; i < 256; i++) {
                        BigInteger a = BigInteger.valueOf(root + i);
                        assertEquals(ownerOf(placed, Family.IPV4, a), partition.zoneOf(new ZoneBlock(Family.IPV4, a, 32)), ctx);
                    }
                assertEquals(modelSizes(placed), partition.effectiveSizes(), ctx);
                Map<String, Integer> redundant = modelRedundant(placed);
                if (!redundant.isEmpty()) sameZoneRedundant++;
                assertEquals(redundant, actualRedundant(partition), ctx);

                // the order of the input never matters
                List<Placed> reversed = new ArrayList<>(placed);
                Collections.reverse(reversed);
                ZonePartition other = ZonePartition.of(reversed);
                for (Family f : Family.values()) assertEquals(partition.segments(f), other.segments(f), ctx);
                assertEquals(actualRedundant(partition), actualRedundant(other), ctx);
            }
        }
        System.out.println("ZM-1 partition oracle: seeds=" + java.util.Arrays.toString(SEEDS) + " rounds=" + rounds + " ipv6=" + v6Rounds
                + " mixed=" + mixedRounds + " nestedAcrossZones=" + nested + " viaOtherZone=" + viaOtherZone
                + " redundantRounds=" + sameZoneRedundant + " wide=" + wideBlocks);
        assertEquals(SEEDS.length * ROUNDS, rounds);
        assertTrue(v6Rounds >= 300, "ipv6 floor " + v6Rounds);
        assertTrue(mixedRounds >= 150, "mixed floor " + mixedRounds);
        assertTrue(nested >= 250, "nested floor " + nested);
        assertTrue(sameZoneRedundant >= 100, "redundant floor " + sameZoneRedundant);
        assertTrue(viaOtherZone >= 10, "A(z1) > B(z2) > C(z1) floor " + viaOtherZone);
        assertTrue(wideBlocks >= 30, "wide block floor " + wideBlocks);
    }

    /** Named permanent regression: a block nested in a same-zone block through a block of another zone is redundant too. */
    @Test void regression_redundantBlockNestedInSameZoneBlockThroughAnotherZoneIsReported() {
        var p = ZonePartition.of(List.of(placed("a", "192.0.2.0/24"), placed("b", "192.0.2.0/25"), placed("a", "192.0.2.0/26")));
        assertEquals("a", p.zoneOf(ZoneBlock.address("192.0.2.1")));
        assertEquals(List.of(new ZonePartition.RedundantBlock("a", "192.0.2.0/26", "192.0.2.0/24")), p.redundant());
        var v6 = ZonePartition.of(List.of(placed("a", "2001:db8::/32"), placed("b", "2001:db8:1::/48"), placed("a", "2001:db8:1::/64")));
        assertEquals(List.of(new ZonePartition.RedundantBlock("a", "2001:db8:1::/64", "2001:db8::/32")), v6.redundant());
    }

    @Test void emptyVersionHasEveryAddressUnassigned() {
        ZonePartition empty = ZonePartition.of(List.of());
        for (Family f : Family.values()) {
            assertEquals(1, empty.segments(f).size());
            assertEquals(BigInteger.ZERO, empty.segments(f).get(0).start());
            assertEquals(maxOf(f), empty.segments(f).get(0).end());
            assertNull(empty.segments(f).get(0).zoneId());
        }
        assertTrue(empty.redundant().isEmpty());
        assertEquals(BigInteger.ONE.shiftLeft(128), empty.effectiveSizes().get(null).get(Family.IPV6));
        assertNull(empty.zoneOf(ZoneBlock.address("192.0.2.1")));
        assertTrue(ZonePartition.moves(empty, empty).isEmpty());
        assertNull(ZoneMatrixContent.empty().validate().segments(Family.IPV4).get(0).zoneId());
    }

    @Test void familiesNeverMix() {
        ZonePartition v4Only = ZonePartition.of(List.of(placed("a", "0.0.0.0/0")));
        assertEquals("a", v4Only.zoneOf(ZoneBlock.address("192.0.2.1")));
        assertNull(v4Only.zoneOf(ZoneBlock.address("::1")));
        assertNull(v4Only.zoneOf(ZoneBlock.address("2001:db8::1")));
        assertEquals(1, v4Only.segments(Family.IPV6).size());
        assertNull(v4Only.segments(Family.IPV6).get(0).zoneId());
        assertFalse(v4Only.effectiveSizes().containsKey(null) && v4Only.effectiveSizes().get(null).containsKey(Family.IPV4));
        ZonePartition v6Only = ZonePartition.of(List.of(placed("b", "::/0")));
        assertEquals("b", v6Only.zoneOf(ZoneBlock.address("2001:db8::1")));
        assertNull(v6Only.zoneOf(ZoneBlock.address("0.0.0.1")));
        // the same numeric value in the two families is two different addresses
        ZonePartition both = ZonePartition.of(List.of(placed("a", "0.0.0.0/8"), placed("b", "::/104")));
        assertEquals("a", both.zoneOf(ZoneBlock.address("0.0.0.1")));
        assertEquals("b", both.zoneOf(ZoneBlock.address("::1")));
        assertNull(both.zoneOf(ZoneBlock.address("1.0.0.0")));
        // an equal block in two families is not a duplicate
        ZonePartition.of(List.of(placed("a", "0.0.0.0/32"), placed("b", "::/128")));
    }

    @Test void aBlockInTwoZonesIsRefusedNamingBothZonesAndOnlyThen() {
        int duplicates = 0, ipv6Duplicates = 0, nestedDuplicates = 0, cleanRounds = 0;
        for (long seed : SEEDS) {
            Random random = new Random(seed ^ 0x5DEECE66DL);
            for (int round = 0; round < ROUNDS; round++) {
                Mode mode = Mode.values()[round % 3];
                Scenario sc = genScenario(random, mode);
                String ctx = "seed " + seed + " round " + round;
                // a version with no cross-zone duplicate is never refused (and the content validates)
                ZonePartition.of(sc.placed());
                assertNoDuplicateAcrossZones(sc.placed());
                cleanRounds++;
                // now give one block of the version to a second zone as well
                List<Placed> dup = new ArrayList<>(sc.placed());
                Placed victim = dup.get(random.nextInt(dup.size()));
                Set<String> holding = new TreeSet<>();
                for (Placed p : dup) if (p.block().equals(victim.block())) holding.add(p.zoneId());
                String extra = null;
                for (String z : sc.zones()) if (!holding.contains(z)) { extra = z; break; }
                if (extra == null) extra = uuid(random);
                dup.add(new Placed(extra, victim.block()));
                Collections.shuffle(dup, random);
                List<Placed> input = dup;
                var ex = assertThrows(ZonePartition.DuplicateBlock.class, () -> ZonePartition.of(input), ctx);
                assertEquals("ZONE_BLOCK_DUPLICATE", ex.getMessage());
                // the model: first family in enum order, then the smallest (start, prefix) held by two zones
                Map<ZoneBlock, TreeSet<String>> holders = new HashMap<>();
                for (Placed p : input) holders.computeIfAbsent(p.block(), k -> new TreeSet<>()).add(p.zoneId());
                ZoneBlock expected = holders.entrySet().stream().filter(e -> e.getValue().size() > 1).map(Map.Entry::getKey)
                        .min(java.util.Comparator.comparing((ZoneBlock b) -> b.family()).thenComparing(ZoneBlock::start)
                                .thenComparingInt(ZoneBlock::prefix)).orElseThrow();
                List<String> zonesOfBlock = new ArrayList<>(holders.get(expected));
                assertEquals(expected.toString(), ex.block, ctx);
                assertEquals(zonesOfBlock.get(0), ex.firstZoneId, ctx);
                assertEquals(zonesOfBlock.get(1), ex.secondZoneId, ctx);
                assertNotEquals(ex.firstZoneId, ex.secondZoneId, ctx);
                duplicates++;
                if (victim.block().family() == Family.IPV6) ipv6Duplicates++;
                if (input.stream().anyMatch(p -> !p.block().equals(victim.block()) && p.block().prefix() < victim.block().prefix()
                        && holds(p.block(), victim.block().family(), victim.block().start()))) nestedDuplicates++;
                // the same refusal through the version content
                Map<String, List<ZoneBlock>> byZone = new LinkedHashMap<>();
                for (Placed p : input) byZone.computeIfAbsent(p.zoneId(), k -> new ArrayList<>()).add(p.block());
                ZoneMatrixContent content = contentOf(byZone);
                var viaContent = assertThrows(ZonePartition.DuplicateBlock.class, content::validate, ctx);
                assertEquals(ex.block, viaContent.block);
                assertEquals(ex.firstZoneId, viaContent.firstZoneId);
                assertEquals(ex.secondZoneId, viaContent.secondZoneId);
                // and the clean scenario validates and gives the same partition as the direct call
                Map<String, List<ZoneBlock>> cleanByZone = new LinkedHashMap<>();
                for (Placed p : sc.placed()) cleanByZone.computeIfAbsent(p.zoneId(), k -> new ArrayList<>()).add(p.block());
                ZonePartition viaValidate = contentOf(cleanByZone).validate();
                for (Family f : Family.values()) assertEquals(ZonePartition.of(sc.placed()).segments(f), viaValidate.segments(f), ctx);
            }
        }
        System.out.println("ZM-1 duplicate oracle: clean=" + cleanRounds + " duplicates=" + duplicates + " ipv6=" + ipv6Duplicates
                + " nested=" + nestedDuplicates);
        assertTrue(duplicates >= 500, "duplicate floor " + duplicates);
        assertTrue(ipv6Duplicates >= 150, "ipv6 duplicate floor " + ipv6Duplicates);
        assertTrue(nestedDuplicates >= 60, "nested duplicate floor " + nestedDuplicates);
    }

    private static void assertNoDuplicateAcrossZones(List<Placed> placed) {
        Map<ZoneBlock, String> holders = new HashMap<>();
        for (Placed p : placed) assertEquals(p.zoneId(), holders.computeIfAbsent(p.block(), k -> p.zoneId()), "generator contract");
    }

    private static ZoneMatrixContent contentOf(Map<String, List<ZoneBlock>> byZone) {
        List<ZoneMatrixContent.Zone> zones = new ArrayList<>();
        int i = 0;
        for (var e : byZone.entrySet()) zones.add(new ZoneMatrixContent.Zone(e.getKey(), "zone-" + i++, "", null, e.getValue()));
        return new ZoneMatrixContent(zones);
    }

    // ------------------------------------------------------------------------------------------------------------
    // 2. moves (ZM-29)
    // ------------------------------------------------------------------------------------------------------------

    private static Map<String, BigInteger> modelMoves(List<Placed> before, List<Placed> after) {
        Map<String, BigInteger> out = new TreeMap<>();
        for (Family f : Family.values()) {
            TreeSet<BigInteger> cuts = new TreeSet<>();
            cuts.add(BigInteger.ZERO);
            for (List<Placed> side : List.of(before, after))
                for (Placed p : side) {
                    if (p.block().family() != f) continue;
                    cuts.add(p.block().start());
                    if (endOf(p.block()).compareTo(maxOf(f)) < 0) cuts.add(endOf(p.block()).add(BigInteger.ONE));
                }
            List<BigInteger> list = new ArrayList<>(cuts);
            for (int k = 0; k < list.size(); k++) {
                BigInteger lo = list.get(k), hi = k + 1 < list.size() ? list.get(k + 1).subtract(BigInteger.ONE) : maxOf(f);
                String a = ownerOf(before, f, lo), b = ownerOf(after, f, lo);
                if (!java.util.Objects.equals(a, b)) out.merge(a + ">" + b + "@" + f, hi.subtract(lo).add(BigInteger.ONE), BigInteger::add);
            }
        }
        return out;
    }

    private static Map<String, BigInteger> actualMoves(List<ZonePartition.Move> moves, boolean reverse) {
        Map<String, BigInteger> out = new TreeMap<>();
        for (var m : moves) {
            assertTrue(m.addresses().signum() > 0, "no empty move");
            assertNotEquals(m.fromZoneId(), m.toZoneId(), "no move to the same owner");
            String key = reverse ? m.toZoneId() + ">" + m.fromZoneId() + "@" + m.family() : m.fromZoneId() + ">" + m.toZoneId() + "@" + m.family();
            assertNull(out.put(key, m.addresses()), "one move per (from, to, family)");
        }
        return out;
    }

    @Test void movesEqualTheBruteForcePerAddressDifferenceSumAndDirection() {
        int rounds = 0, withMoves = 0, v6Moves = 0, toUnassigned = 0, fromUnassigned = 0;
        for (long seed : SEEDS) {
            Random random = new Random(seed + 101);
            for (int round = 0; round < ROUNDS; round++) {
                Mode mode = Mode.values()[round % 3];
                Scenario before = genScenario(random, mode);
                Scenario after = random.nextInt(5) == 0 ? genScenario(random, mode) : mutateScenario(random, before, mode);
                ZonePartition a = ZonePartition.of(before.placed()), b = ZonePartition.of(after.placed());
                String ctx = "seed " + seed + " round " + round;
                Map<String, BigInteger> expected = modelMoves(before.placed(), after.placed());
                var moves = ZonePartition.moves(a, b);
                assertEquals(expected, actualMoves(moves, false), ctx);
                // the opposite direction is the same set read backwards
                assertEquals(expected, actualMoves(ZonePartition.moves(b, a), true), ctx);
                assertTrue(ZonePartition.moves(a, a).isEmpty(), ctx);
                rounds++;
                if (!expected.isEmpty()) withMoves++;
                if (expected.keySet().stream().anyMatch(k -> k.endsWith("@IPV6"))) v6Moves++;
                if (expected.keySet().stream().anyMatch(k -> k.contains(">null@"))) toUnassigned++;
                if (expected.keySet().stream().anyMatch(k -> k.startsWith("null>"))) fromUnassigned++;
            }
        }
        System.out.println("ZM-29 moves oracle: rounds=" + rounds + " withMoves=" + withMoves + " ipv6=" + v6Moves
                + " toUnassigned=" + toUnassigned + " fromUnassigned=" + fromUnassigned);
        assertTrue(withMoves >= 400, "moves floor " + withMoves);
        assertTrue(v6Moves >= 150, "ipv6 moves floor " + v6Moves);
        assertTrue(toUnassigned >= 100 && fromUnassigned >= 100, "unassigned floors " + toUnassigned + "/" + fromUnassigned);
    }

    // ------------------------------------------------------------------------------------------------------------
    // 3. Canonical JSON and hash (ZM-3): the independent writer
    // ------------------------------------------------------------------------------------------------------------

    record RB(boolean v6, BigInteger start, int prefix) {}
    record RZ(String id, String name, String desc, String role, List<RB> blocks) {}
    record RC(String src, String dst, String stmt, List<String> services, String sev, String rationale, String reg,
              String refStatus, String by, String at) {}
    record RS(String name, List<String> entries) {}
    record RM(String defStmt, String defSev, String originName, String originRev, List<RS> sets, List<RC> cells) {}
    record RX(List<RZ> zones, RM m) {}

    private static RB rb(ZoneBlock b) { return new RB(b.family() == Family.IPV6, b.start(), b.prefix()); }

    private static String v4Text(BigInteger v) {
        long x = v.longValueExact();
        return ((x >> 24) & 255) + "." + ((x >> 16) & 255) + "." + ((x >> 8) & 255) + "." + (x & 255);
    }

    /** RFC 5952: lower case, no leading zeros, the first longest run of two or more zero groups becomes "::". */
    private static String v6Text(BigInteger v) {
        int[] g = new int[8];
        for (int i = 0; i < 8; i++) g[i] = v.shiftRight(16 * (7 - i)).intValue() & 0xffff;
        int bestAt = -1, bestLen = 0;
        for (int i = 0; i < 8; ) {
            if (g[i] != 0) { i++; continue; }
            int j = i;
            while (j < 8 && g[j] == 0) j++;
            if (j - i > bestLen) { bestAt = i; bestLen = j - i; }
            i = j;
        }
        if (bestLen < 2) bestAt = -1;
        StringBuilder head = new StringBuilder(), tail = new StringBuilder();
        int headEnd = bestAt < 0 ? 8 : bestAt;
        for (int i = 0; i < headEnd; i++) head.append(i > 0 ? ":" : "").append(Integer.toHexString(g[i]));
        if (bestAt < 0) return head.toString();
        for (int i = bestAt + bestLen; i < 8; i++) tail.append(i > bestAt + bestLen ? ":" : "").append(Integer.toHexString(g[i]));
        return head + "::" + tail;
    }

    private static String blockText(RB b) { return (b.v6() ? v6Text(b.start()) : v4Text(b.start())) + "/" + b.prefix(); }

    /** The contract's string rule as written today: quote, backslash, newline short; other C0 controls as lower-case u00xx. */
    private static String js(String s) {
        if (s == null) return "null";
        StringBuilder b = new StringBuilder("\"");
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '"') b.append("\\\"");
            else if (c == '\\') b.append("\\\\");
            else if (c == '\n') b.append("\\n");
            else if (c < 0x20) b.append("\\u").append(String.format("%04x", (int) c));
            else b.append(c);
        }
        return b.append('"').toString();
    }

    private static String jsArray(List<String> values) {
        StringBuilder b = new StringBuilder("[");
        for (int i = 0; i < values.size(); i++) b.append(i > 0 ? "," : "").append(js(values.get(i)));
        return b.append(']').toString();
    }

    private static List<String> distinctSorted(List<String> values) { return new ArrayList<>(new TreeSet<>(values)); }

    /** The canonical bytes of the contract: keys fixed, zones by id, blocks sorted, sets by name, cells by pair, no whitespace. */
    private static String independentJson(RX x) {
        StringBuilder b = new StringBuilder("{\"schema\":2,\"zones\":[");
        List<RZ> zones = new ArrayList<>(x.zones());
        zones.sort(java.util.Comparator.comparing(RZ::id));
        for (int i = 0; i < zones.size(); i++) {
            RZ z = zones.get(i);
            List<RB> blocks = new ArrayList<>(z.blocks());
            blocks.sort(java.util.Comparator.comparing((RB k) -> k.v6() ? 1 : 0).thenComparing(RB::start).thenComparingInt(RB::prefix));
            b.append(i > 0 ? "," : "").append("{\"id\":").append(js(z.id())).append(",\"name\":").append(js(z.name()))
                    .append(",\"description\":").append(js(z.desc() == null ? "" : z.desc()))
                    .append(",\"role\":").append(js(z.role())).append(",\"blocks\":")
                    .append(jsArray(blocks.stream().map(ZoneMatrixContentPartitionHashOracleTest::blockText).toList())).append('}');
        }
        RM m = x.m();
        b.append("],\"matrix\":{\"default_statement\":").append(js(m.defStmt())).append(",\"default_severity\":").append(js(m.defSev()))
                .append(",\"template_origin\":");
        if (m.originName() == null && m.originRev() == null) b.append("null");
        else b.append("{\"name\":").append(js(m.originName())).append(",\"revision\":").append(js(m.originRev())).append('}');
        b.append(",\"service_sets\":[");
        List<RS> sets = new ArrayList<>(m.sets());
        sets.sort(java.util.Comparator.comparing(RS::name));
        for (int i = 0; i < sets.size(); i++)
            b.append(i > 0 ? "," : "").append("{\"name\":").append(js(sets.get(i).name())).append(",\"entries\":")
                    .append(jsArray(distinctSorted(sets.get(i).entries()))).append('}');
        b.append("],\"cells\":[");
        List<RC> cells = new ArrayList<>(m.cells());
        cells.sort(java.util.Comparator.comparing((RC c) -> c.src() + "->" + c.dst()));
        for (int i = 0; i < cells.size(); i++) {
            RC c = cells.get(i);
            b.append(i > 0 ? "," : "").append("{\"source\":").append(js(c.src())).append(",\"destination\":").append(js(c.dst()))
                    .append(",\"statement\":").append(js(c.stmt())).append(",\"services\":").append(jsArray(distinctSorted(c.services())))
                    .append(",\"severity\":").append(js(c.sev())).append(",\"rationale\":").append(js(c.rationale()))
                    .append(",\"regulation_reference\":").append(js(c.reg() == null ? "" : c.reg()))
                    .append(",\"reference_status\":").append(js(c.refStatus())).append(",\"confirmed_by\":").append(js(c.by()))
                    .append(",\"confirmed_at\":").append(js(c.at())).append('}');
        }
        return b.append("]}}").toString();
    }

    private static String sha(String text) {
        try { return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(text.getBytes(StandardCharsets.UTF_8))); }
        catch (java.security.NoSuchAlgorithmException e) { throw new IllegalStateException(e); }
    }

    private static ZoneMatrixContent toContent(RX x) {
        List<ZoneMatrixContent.Zone> zones = new ArrayList<>();
        for (RZ z : x.zones())
            zones.add(new ZoneMatrixContent.Zone(z.id(), z.name(), z.desc(), z.role(),
                    z.blocks().stream().map(b -> new ZoneBlock(b.v6() ? Family.IPV6 : Family.IPV4, b.start(), b.prefix())).toList()));
        List<ZoneMatrixContent.ServiceSet> sets = x.m().sets().stream().map(s -> new ZoneMatrixContent.ServiceSet(s.name(), s.entries())).toList();
        List<ZoneMatrixContent.Cell> cells = x.m().cells().stream().map(c -> new ZoneMatrixContent.Cell(c.src(), c.dst(), c.stmt(), c.services(),
                c.sev(), c.rationale(), c.reg(), c.refStatus(), c.by(), c.at())).toList();
        var origin = x.m().originName() == null && x.m().originRev() == null ? null
                : new ZoneMatrixContent.TemplateOrigin(x.m().originName(), x.m().originRev());
        return new ZoneMatrixContent(zones, new ZoneMatrixContent.Matrix(x.m().defStmt(), x.m().defSev(), origin, sets, cells));
    }

    // ------------------------------------------------------------------------------------------------------------
    // Content generation
    // ------------------------------------------------------------------------------------------------------------

    private static final List<String> TEXT_POOL = List.of("", "plain", "with \"quote\"", "back\\slash", "line\nbreak", "ünïcode",
            "日本語", "emoji 😀 pair", "sep here", "para here", "nbsp x", "a/b?c=d&e");
    private static final List<String> NAME_POOL = List.of("Z-APP", "dmz", "Zône é", "name \"q\"", "back\\slash",
            "日本語-ゾーン", "emoji😀", "sep x");
    private static final List<String> SET_NAMES = List.of("web", "Dns_1", "a.b-c", "Mgmt");

    private static <T> T pick(Random random, List<T> list) { return list.get(random.nextInt(list.size())); }

    private static RX genRaw(Random random, boolean allowEmpty) {
        int zoneCount = allowEmpty ? random.nextInt(6) : 2 + random.nextInt(4);
        Map<String, String> holders = new HashMap<>();
        List<ZoneBlock> v4 = new ArrayList<>(), v6 = new ArrayList<>();
        List<RZ> zones = new ArrayList<>();
        for (int i = 0; i < zoneCount; i++) {
            String id = uuid(random);
            List<RB> blocks = new ArrayList<>();
            int count = random.nextInt(6);
            for (int j = 0; j < count; j++) {
                boolean six = random.nextBoolean();
                ZoneBlock b = six ? genV6(random, v6) : genV4(random, v4);
                String holder = holders.get(b.toString());
                if (holder != null && !holder.equals(id)) continue;
                holders.put(b.toString(), id);
                (six ? v6 : v4).add(b);
                blocks.add(rb(b));
            }
            String role = random.nextInt(3) == 0 ? null : pick(random, new ArrayList<>(new TreeSet<>(ZoneMatrixContent.ROLES)));
            zones.add(new RZ(id, i + ":" + pick(random, NAME_POOL), pick(random, TEXT_POOL), role, blocks));
        }
        List<String> endpoints = new ArrayList<>(zones.stream().map(RZ::id).toList());
        endpoints.add(UNASSIGNED);
        List<RS> sets = new ArrayList<>();
        for (String name : SET_NAMES) {
            if (random.nextInt(100) >= 50) continue;
            List<String> entries = new ArrayList<>();
            for (int k = 1 + random.nextInt(4); k > 0; k--) entries.add(pick(random, VOCAB));
            sets.add(new RS(name, entries));
        }
        List<RC> cells = new ArrayList<>();
        for (String s : endpoints) for (String d : endpoints) {
            if (random.nextInt(100) >= 30) continue;
            String stmt = pick(random, MY_STATEMENTS);
            List<String> services = new ArrayList<>();
            if (stmt.equals("ALLOW_LISTED")) {
                for (int k = random.nextInt(4); k > 0; k--) services.add(pick(random, VOCAB));
                if (!sets.isEmpty() && random.nextBoolean()) services.add("set:" + pick(random, sets).name());
            }
            String reg = random.nextInt(100) < 40 ? "BDDK-" + random.nextInt(100) : "";
            String status = reg.isEmpty() ? "EMPTY" : random.nextBoolean() ? "PROPOSED" : "CONFIRMED";
            boolean confirmed = status.equals("CONFIRMED");
            cells.add(new RC(s, d, stmt, services, pick(random, MY_SEVERITIES), random.nextBoolean() ? null : pick(random, TEXT_POOL), reg,
                    status, confirmed ? "compliance-1" : null, confirmed ? "2026-11-29T10:00:00Z" : null));
        }
        boolean origin = random.nextBoolean();
        RM m = new RM(random.nextBoolean() ? "DENY_ALL" : "ALLOW_LISTED", pick(random, MY_SEVERITIES), origin ? "BDDK-baseline" : null,
                origin ? "rev-" + random.nextInt(9) : null, sets, cells);
        return new RX(zones, m);
    }

    private static <T> List<T> shuffled(Random random, List<T> list) {
        List<T> copy = new ArrayList<>(list);
        Collections.shuffle(copy, random);
        return copy;
    }

    /** The same data with every list in another order and every service list and set repeated in another order. */
    private static RX permuted(Random random, RX x) {
        List<RZ> zones = new ArrayList<>();
        for (RZ z : shuffled(random, x.zones())) zones.add(new RZ(z.id(), z.name(), z.desc(), z.role(), shuffled(random, z.blocks())));
        List<RS> sets = new ArrayList<>();
        for (RS s : shuffled(random, x.m().sets())) sets.add(new RS(s.name(), shuffled(random, s.entries())));
        List<RC> cells = new ArrayList<>();
        for (RC c : shuffled(random, x.m().cells()))
            cells.add(new RC(c.src(), c.dst(), c.stmt(), shuffled(random, c.services()), c.sev(), c.rationale(), c.reg(), c.refStatus(), c.by(), c.at()));
        RM m = x.m();
        return new RX(zones, new RM(m.defStmt(), m.defSev(), m.originName(), m.originRev(), sets, cells));
    }

    @Test void generatedContentIsValidSoTheHashOracleRunsOnRealisticVersions() {
        for (long seed : SEEDS) {
            Random random = new Random(seed + 3);
            for (int round = 0; round < ROUNDS; round++) toContent(genRaw(random, true)).validate();
        }
    }

    // ------------------------------------------------------------------------------------------------------------
    // 3a. permutation, round trip, recompute
    // ------------------------------------------------------------------------------------------------------------

    @Test void canonicalJsonAndHashAreOrderIndependentRoundTripAndEqualTheIndependentWriter() {
        int contents = 0, withCells = 0, withSets = 0, withOrigin = 0, withV6 = 0, withZones = 0;
        for (long seed : SEEDS) {
            Random random = new Random(seed + 11);
            for (int round = 0; round < ROUNDS; round++) {
                RX raw = genRaw(random, true);
                ZoneMatrixContent content = toContent(raw);
                String ctx = "seed " + seed + " round " + round;
                String bytes = independentJson(raw);
                assertEquals(bytes, content.canonicalJson(), ctx);
                assertEquals(sha(bytes), content.sha256(), ctx);
                assertEquals(content.sha256(), content.sha256(), "stable on repeat");
                for (int k = 0; k < 4; k++) {
                    ZoneMatrixContent other = toContent(permuted(random, raw));
                    assertEquals(bytes, other.canonicalJson(), ctx);
                    assertEquals(content.sha256(), other.sha256(), ctx);
                    assertEquals(content, other, ctx);
                }
                ZoneMatrixContent parsed = ZoneMatrixContent.parse(content.canonicalJson(), MAPPER);
                assertEquals(content.canonicalJson(), parsed.canonicalJson(), ctx);
                assertEquals(content.sha256(), parsed.sha256(), ctx);
                assertEquals(content, parsed, ctx);
                ZoneMatrixContent twice = ZoneMatrixContent.parse(parsed.canonicalJson(), MAPPER);
                assertEquals(content.canonicalJson(), twice.canonicalJson(), ctx);
                // no whitespace outside strings
                assertFalse(java.util.regex.Pattern.compile("\\s").matcher(outsideStrings(content.canonicalJson())).find(), ctx);
                contents++;
                if (!raw.m().cells().isEmpty()) withCells++;
                if (!raw.m().sets().isEmpty()) withSets++;
                if (raw.m().originName() != null) withOrigin++;
                if (raw.zones().stream().anyMatch(z -> z.blocks().stream().anyMatch(RB::v6))) withV6++;
                if (!raw.zones().isEmpty()) withZones++;
            }
        }
        System.out.println("ZM-3 hash oracle: contents=" + contents + " cells=" + withCells + " sets=" + withSets + " origin=" + withOrigin
                + " ipv6=" + withV6 + " zones=" + withZones);
        assertTrue(withCells >= 400 && withSets >= 250 && withOrigin >= 200 && withV6 >= 250 && withZones >= 450,
                "non-vacuity " + withCells + "/" + withSets + "/" + withOrigin + "/" + withV6 + "/" + withZones);
    }

    private static String outsideStrings(String json) {
        StringBuilder out = new StringBuilder();
        boolean in = false;
        for (int i = 0; i < json.length(); i++) {
            char c = json.charAt(i);
            if (in) { if (c == '\\') i++; else if (c == '"') in = false; }
            else if (c == '"') in = true;
            else out.append(c);
        }
        return out.toString();
    }

    /** The stored bytes of a version must keep recomputing: a fixed document and its fixed digest. */
    @Test void aFixedVersionKeepsItsBytesAndItsDigest() {
        ZoneMatrixContent content = new ZoneMatrixContent(List.of(new ZoneMatrixContent.Zone("00000000-0000-4000-8000-000000000001", "Z-APP",
                null, "APPLICATION", List.of(ZoneBlock.parse("2001:db8::/32"), ZoneBlock.parse("192.0.2.0/24")))));
        String expected = "{\"schema\":2,\"zones\":[{\"id\":\"00000000-0000-4000-8000-000000000001\",\"name\":\"Z-APP\",\"description\":\"\","
                + "\"role\":\"APPLICATION\",\"blocks\":[\"192.0.2.0/24\",\"2001:db8::/32\"]}],\"matrix\":{\"default_statement\":\"DENY_ALL\","
                + "\"default_severity\":\"MEDIUM\",\"template_origin\":null,\"service_sets\":[],\"cells\":[]}}";
        assertEquals(expected, content.canonicalJson());
        assertEquals("47ac4d600278e6948dee33b47cc1aaa8b05aa5be2e8683ec10fe1749795a7ef1", content.sha256());
    }

    @Test void aSchemaOneDocumentIsReadAndWrittenBackAsSchemaTwoWithTheInitialMatrix() {
        Random random = new Random(20261129);
        for (int round = 0; round < 60; round++) {
            RX raw = genRaw(random, true);
            RX zonesOnly = new RX(raw.zones(), new RM("DENY_ALL", "MEDIUM", null, null, List.of(), List.of()));
            StringBuilder doc = new StringBuilder("{\"schema\":1,\"zones\":[");
            List<RZ> shuffledZones = shuffled(random, raw.zones());
            for (int i = 0; i < shuffledZones.size(); i++) {
                RZ z = shuffledZones.get(i);
                doc.append(i > 0 ? "," : "").append("{\"id\":").append(js(z.id())).append(",\"name\":").append(js(z.name()))
                        .append(",\"description\":").append(js(z.desc())).append(",\"role\":").append(js(z.role())).append(",\"blocks\":")
                        .append(jsArray(shuffled(random, z.blocks()).stream().map(ZoneMatrixContentPartitionHashOracleTest::blockText).toList())).append('}');
            }
            doc.append("]}");
            ZoneMatrixContent read = ZoneMatrixContent.parse(doc.toString(), MAPPER);
            assertEquals(ZoneMatrixContent.Matrix.initial(), read.matrix());
            assertEquals(independentJson(zonesOnly), read.canonicalJson());
            assertEquals(sha(independentJson(zonesOnly)), read.sha256());
            assertTrue(read.canonicalJson().startsWith("{\"schema\":2,"));
        }
    }

    @Test void OBSERVED_unknownOrMissingSchemaAndUnreadableTextAreRefusedAsIllegalState() {
        assertThrows(IllegalStateException.class, () -> ZoneMatrixContent.parse("{\"schema\":3,\"zones\":[]}", MAPPER));
        assertThrows(IllegalStateException.class, () -> ZoneMatrixContent.parse("{\"schema\":0,\"zones\":[]}", MAPPER));
        assertThrows(IllegalStateException.class, () -> ZoneMatrixContent.parse("{\"zones\":[]}", MAPPER));
        assertThrows(IllegalStateException.class, () -> ZoneMatrixContent.parse("{not json", MAPPER));
        // a stored non-canonical block is refused, not rewritten
        String bad = "{\"schema\":1,\"zones\":[{\"id\":\"00000000-0000-4000-8000-000000000001\",\"name\":\"Z\",\"description\":\"\","
                + "\"role\":null,\"blocks\":[\"192.0.2.7/24\"]}]}";
        assertThrows(IllegalArgumentException.class, () -> ZoneMatrixContent.parse(bad, MAPPER));
    }

    // ------------------------------------------------------------------------------------------------------------
    // 3b. strings round trip exactly
    // ------------------------------------------------------------------------------------------------------------

    private static final List<String> WILD = List.of("quote\"inside", "back\\slash", "\\\"", "\"\\\"\\", "line\nbreak", "tab\there", "cr\r\nlf",
            "nul\u0000nul", "\u0001\u001f", "del\u007f", "c1\u0085", "sep x", "para x", "nbsp ", "bmpé", "non-bmp 😀🧪",
            "日本語", "null", "", " ", "{\"schema\":1}", "\\u0041", "slash/solidus");

    @Test void stringsWithQuotesBackslashesControlCharactersNonBmpAndLineSeparatorsRoundTripExactly() throws Exception {
        for (String s : WILD) {
            RX raw = new RX(List.of(new RZ("00000000-0000-4000-8000-000000000001", s, s, s, List.of(rb(ZoneBlock.parse("192.0.2.0/24"))))),
                    new RM("DENY_ALL", "MEDIUM", s, s, List.of(new RS(s, List.of(s))),
                            List.of(new RC("00000000-0000-4000-8000-000000000001", UNASSIGNED, "ALLOW_LISTED", List.of(s), "HIGH", s, s, "CONFIRMED", s, s))));
            ZoneMatrixContent content = toContent(raw);
            String ctx = "string #" + WILD.indexOf(s);
            assertEquals(independentJson(raw), content.canonicalJson(), ctx);
            ZoneMatrixContent parsed = ZoneMatrixContent.parse(content.canonicalJson(), MAPPER);
            assertEquals(content, parsed, ctx);
            assertEquals(content.canonicalJson(), parsed.canonicalJson(), ctx);
            assertEquals(content.sha256(), parsed.sha256(), ctx);
            assertEquals(s, parsed.zones().get(0).name(), ctx);
            assertEquals(s, parsed.matrix().cells().get(0).rationale(), ctx);
            assertEquals(s, parsed.matrix().templateOrigin().revision(), ctx);
            // the document is strict JSON: a second parser reads it back to the same text
            assertEquals(s, MAPPER.readTree(content.canonicalJson()).path("zones").get(0).path("name").asText(), ctx);
        }
        // pinned escape choices (today's bytes, kept stable): short form only for quote, backslash and newline
        ZoneMatrixContent probe = new ZoneMatrixContent(List.of(new ZoneMatrixContent.Zone("00000000-0000-4000-8000-000000000001",
                "a\"b\\c\nd\te\u0001\u007f 😀", "", null, List.of())));
        assertTrue(probe.canonicalJson().contains("\"name\":\"a\\\"b\\\\c\\nd\\u0009e\\u0001\u007f 😀\""), probe.canonicalJson());
    }

    /**
     * A lone surrogate cannot be written as UTF-8, so a name holding one is refused at the edit boundary (reading sheet
     * Z-22; test in ZoneMatrixDraftEditSequenceOracleTest). A valid surrogate pair is written faithfully: a name with a
     * supplementary-plane letter never hashes like the same name with a question mark.
     */
    @Test void aValidSurrogatePairHashesFaithfully() {
        String id = "00000000-0000-4000-8000-000000000001";
        String letter = new String(Character.toChars(0x1D4D0));
        var pair = new ZoneMatrixContent(List.of(new ZoneMatrixContent.Zone(id, "x" + letter + "y", "", null, List.of())));
        var mark = new ZoneMatrixContent(List.of(new ZoneMatrixContent.Zone(id, "x?y", "", null, List.of())));
        assertNotEquals(mark.sha256(), pair.sha256());
        pair.validate();
    }

    /**
     * Sheet Z-22 (contract 3.1, 3.5): unpaired UTF-16 surrogates cannot be encoded faithfully as UTF-8 and would hash
     * like {@code ?}, so validation refuses them in every free-text field that enters the canonical content hash except
     * zone names (refused at the edit boundary only); valid surrogate pairs (such as emojis) are accepted and hash distinctly from
     * {@code ?}.
     */
    @Test void unpairedSurrogatesInFreeTextAreRefusedAtValidationWhileValidSurrogatePairsAreAcceptedAndHashDistinctly() {
        String id = "00000000-0000-4000-8000-000000000001";
        var mark = new ZoneMatrixContent(List.of(new ZoneMatrixContent.Zone(id, "x?y", "", null, List.of())));
        mark.validate();
        var emoji = new ZoneMatrixContent(List.of(new ZoneMatrixContent.Zone(id, "x\uD83D\uDE00y", "", null, List.of())));
        emoji.validate();
        assertNotEquals(mark.canonicalJson(), emoji.canonicalJson());
        assertNotEquals(mark.sha256(), emoji.sha256());

        // Every other free-text field (not zone names: those are refused at the edit boundary only, so a stored version stays readable)
        // that enters the canonical content hash also refuses unpaired surrogates and accepts valid surrogate pairs.
        RZ z = valid().zones().get(0);
        RC c = cell();
        RM m = valid().m();
        for (String bad : List.of("x\uD800y", "x\uDC00y", "x\uDC00\uD800y")) {
            refuses("INVALID_DESCRIPTION", zone0(new RZ(z.id(), z.name(), bad, z.role(), z.blocks())));
            refuses("INVALID_SERVICE_SET", new RX(valid().zones(), withSets(m, add(m.sets(), new RS(bad, List.of("tcp/1"))))));
            refuses("INVALID_SERVICES", new RX(valid().zones(), withSets(m, add(m.sets(), new RS("app", List.of("app:pan:" + bad))))));
            refuses("INVALID_SERVICES", cell0(new RC(c.src(), c.dst(), "ALLOW_LISTED", List.of("app:pan:" + bad), c.sev(), c.rationale(), c.reg(), c.refStatus(), c.by(), c.at())));
            refuses("INVALID_RATIONALE", cell0(new RC(c.src(), c.dst(), c.stmt(), c.services(), c.sev(), bad, c.reg(), c.refStatus(), c.by(), c.at())));
            refuses("INVALID_REFERENCE", cell0(new RC(c.src(), c.dst(), c.stmt(), c.services(), c.sev(), c.rationale(), bad, "PROPOSED", null, null)));
            refuses("INVALID_TEMPLATE_ORIGIN", new RX(valid().zones(), new RM(m.defStmt(), m.defSev(), bad, m.originRev(), m.sets(), m.cells())));
            refuses("INVALID_TEMPLATE_ORIGIN", new RX(valid().zones(), new RM(m.defStmt(), m.defSev(), m.originName(), bad, m.sets(), m.cells())));
            refuses("INVALID_REFERENCE_STATUS", cell0(new RC(c.src(), c.dst(), c.stmt(), c.services(), c.sev(), c.rationale(), c.reg(), "CONFIRMED", bad, "2026-11-29T10:00:00Z")));
            refuses("INVALID_REFERENCE_STATUS", cell0(new RC(c.src(), c.dst(), c.stmt(), c.services(), c.sev(), c.rationale(), c.reg(), "CONFIRMED", "compliance-1", bad)));
        }

        String good = "x\uD83D\uDE00y";
        toContent(zone0(new RZ(z.id(), good, good, z.role(), z.blocks()))).validate();
        toContent(new RX(valid().zones(), withSets(m, add(m.sets(), new RS("app", List.of("app:pan:" + good)))))).validate();
        toContent(cell0(new RC(c.src(), c.dst(), "ALLOW_LISTED", List.of("app:pan:" + good), c.sev(), good, good, "PROPOSED", null, null))).validate();
        toContent(new RX(valid().zones(), new RM(m.defStmt(), m.defSev(), good, good, m.sets(), m.cells()))).validate();
    }

    // ------------------------------------------------------------------------------------------------------------
    // 3c. a change of any single field changes the hash
    // ------------------------------------------------------------------------------------------------------------

    private static String flipLast(String id) {
        char last = id.charAt(id.length() - 1);
        return id.substring(0, id.length() - 1) + (last == '0' ? '1' : '0');
    }

    private static String pickOther(List<String> list, String current) {
        for (String s : list) if (!s.equals(current)) return s;
        throw new IllegalStateException();
    }

    private static <T> List<T> replace(List<T> list, int index, T value) {
        List<T> copy = new ArrayList<>(list);
        copy.set(index, value);
        return copy;
    }

    private static <T> List<T> remove(List<T> list, int index) {
        List<T> copy = new ArrayList<>(list);
        copy.remove(index);
        return copy;
    }

    private static <T> List<T> add(List<T> list, T value) {
        List<T> copy = new ArrayList<>(list);
        copy.add(value);
        return copy;
    }

    private static RX withZone(RX x, int i, RZ z) { return new RX(replace(x.zones(), i, z), x.m()); }
    private static RX withCell(RX x, int i, RC c) { return new RX(x.zones(), withCells(x.m(), replace(x.m().cells(), i, c))); }
    private static RM withCells(RM m, List<RC> cells) { return new RM(m.defStmt(), m.defSev(), m.originName(), m.originRev(), m.sets(), cells); }
    private static RM withSets(RM m, List<RS> sets) { return new RM(m.defStmt(), m.defSev(), m.originName(), m.originRev(), sets, m.cells()); }

    /** Every one-field mutation applicable to {@code x}; each is a real change of the canonical content. */
    private static Map<String, RX> mutations(RX x) {
        Map<String, RX> out = new LinkedHashMap<>();
        RM m = x.m();
        for (int i = 0; i < x.zones().size(); i++) {
            RZ z = x.zones().get(i);
            out.put("zone" + i + ".id", withZone(x, i, new RZ(flipLast(z.id()), z.name(), z.desc(), z.role(), z.blocks())));
            out.put("zone" + i + ".name", withZone(x, i, new RZ(z.id(), z.name() + "x", z.desc(), z.role(), z.blocks())));
            out.put("zone" + i + ".description", withZone(x, i, new RZ(z.id(), z.name(), (z.desc() == null ? "" : z.desc()) + "x", z.role(), z.blocks())));
            out.put("zone" + i + ".role", withZone(x, i, new RZ(z.id(), z.name(), z.desc(), z.role() == null ? "DMZ" : null, z.blocks())));
            if (z.role() != null)
                out.put("zone" + i + ".role-other", withZone(x, i, new RZ(z.id(), z.name(), z.desc(),
                        pickOther(new ArrayList<>(new TreeSet<>(ZoneMatrixContent.ROLES)), z.role()), z.blocks())));
            for (int j = 0; j < z.blocks().size(); j++) {
                RB b = z.blocks().get(j);
                if (z.blocks().indexOf(b) < j) continue; // a repeated block: changing either copy is the same change
                BigInteger bit = b.prefix() == 0 ? null : BigInteger.ONE.shiftLeft((b.v6() ? 128 : 32) - b.prefix());
                RB flipped = bit == null ? new RB(b.v6(), b.start(), 1) : new RB(b.v6(), b.start().xor(bit), b.prefix());
                if (b.prefix() > 0)
                    out.put("zone" + i + ".block" + j + ".bit", withZone(x, i, new RZ(z.id(), z.name(), z.desc(), z.role(), replace(z.blocks(), j, flipped))));
                if (b.prefix() < (b.v6() ? 128 : 32))
                    out.put("zone" + i + ".block" + j + ".prefix", withZone(x, i, new RZ(z.id(), z.name(), z.desc(), z.role(),
                            replace(z.blocks(), j, new RB(b.v6(), b.start(), b.prefix() + 1)))));
                out.put("zone" + i + ".block" + j + ".removed", withZone(x, i, new RZ(z.id(), z.name(), z.desc(), z.role(), remove(z.blocks(), j))));
            }
            out.put("zone" + i + ".block.added", withZone(x, i, new RZ(z.id(), z.name(), z.desc(), z.role(),
                    add(z.blocks(), new RB(false, BigInteger.valueOf(0xCB007101L), 32)))));
            out.put("zone" + i + ".removed", new RX(remove(x.zones(), i), m));
        }
        out.put("zone.added", new RX(add(x.zones(), new RZ("ffffffff-0000-4000-8000-00000000ffff", "added", "", null, List.of())), m));
        out.put("default.statement", new RX(x.zones(), new RM(m.defStmt().equals("DENY_ALL") ? "ALLOW_LISTED" : "DENY_ALL", m.defSev(), m.originName(), m.originRev(), m.sets(), m.cells())));
        out.put("default.severity", new RX(x.zones(), new RM(m.defStmt(), pickOther(MY_SEVERITIES, m.defSev()), m.originName(), m.originRev(), m.sets(), m.cells())));
        if (m.originName() == null) out.put("origin.set", new RX(x.zones(), new RM(m.defStmt(), m.defSev(), "BDDK-baseline", "rev-1", m.sets(), m.cells())));
        else {
            out.put("origin.name", new RX(x.zones(), new RM(m.defStmt(), m.defSev(), m.originName() + "x", m.originRev(), m.sets(), m.cells())));
            out.put("origin.revision", new RX(x.zones(), new RM(m.defStmt(), m.defSev(), m.originName(), m.originRev() + "x", m.sets(), m.cells())));
            out.put("origin.cleared", new RX(x.zones(), new RM(m.defStmt(), m.defSev(), null, null, m.sets(), m.cells())));
        }
        for (int i = 0; i < m.sets().size(); i++) {
            RS s = m.sets().get(i);
            out.put("set" + i + ".name", new RX(x.zones(), withSets(m, replace(m.sets(), i, new RS(s.name() + "x", s.entries())))));
            out.put("set" + i + ".entry-added", new RX(x.zones(), withSets(m, replace(m.sets(), i, new RS(s.name(), add(s.entries(), "udp/9999"))))));
            out.put("set" + i + ".entry-changed", new RX(x.zones(), withSets(m, replace(m.sets(), i, new RS(s.name(), List.of("udp/9999"))))));
            out.put("set" + i + ".removed", new RX(x.zones(), withSets(m, remove(m.sets(), i))));
        }
        out.put("set.added", new RX(x.zones(), withSets(m, add(m.sets(), new RS("added-set", List.of("udp/9999"))))));
        for (int i = 0; i < m.cells().size(); i++) {
            RC c = m.cells().get(i);
            out.put("cell" + i + ".source", withCell(x, i, new RC(c.src().equals(UNASSIGNED) ? flipLast(c.dst()) : UNASSIGNED, c.dst(), c.stmt(), c.services(), c.sev(), c.rationale(), c.reg(), c.refStatus(), c.by(), c.at())));
            out.put("cell" + i + ".destination", withCell(x, i, new RC(c.src(), c.dst().equals(UNASSIGNED) ? flipLast(c.src()) : UNASSIGNED, c.stmt(), c.services(), c.sev(), c.rationale(), c.reg(), c.refStatus(), c.by(), c.at())));
            out.put("cell" + i + ".statement", withCell(x, i, new RC(c.src(), c.dst(), pickOther(MY_STATEMENTS, c.stmt()), c.services(), c.sev(), c.rationale(), c.reg(), c.refStatus(), c.by(), c.at())));
            out.put("cell" + i + ".severity", withCell(x, i, new RC(c.src(), c.dst(), c.stmt(), c.services(), pickOther(MY_SEVERITIES, c.sev()), c.rationale(), c.reg(), c.refStatus(), c.by(), c.at())));
            out.put("cell" + i + ".service-added", withCell(x, i, new RC(c.src(), c.dst(), c.stmt(), add(c.services(), "tcp/9999"), c.sev(), c.rationale(), c.reg(), c.refStatus(), c.by(), c.at())));
            if (!c.services().isEmpty())
                out.put("cell" + i + ".service-removed", withCell(x, i, new RC(c.src(), c.dst(), c.stmt(), remove(distinctSortedList(c.services()), 0), c.sev(), c.rationale(), c.reg(), c.refStatus(), c.by(), c.at())));
            out.put("cell" + i + ".rationale", withCell(x, i, new RC(c.src(), c.dst(), c.stmt(), c.services(), c.sev(), c.rationale() == null ? "r" : c.rationale() + "x", c.reg(), c.refStatus(), c.by(), c.at())));
            if (c.rationale() != null)
                out.put("cell" + i + ".rationale-null", withCell(x, i, new RC(c.src(), c.dst(), c.stmt(), c.services(), c.sev(), null, c.reg(), c.refStatus(), c.by(), c.at())));
            out.put("cell" + i + ".reference", withCell(x, i, new RC(c.src(), c.dst(), c.stmt(), c.services(), c.sev(), c.rationale(), c.reg() + "x", c.refStatus(), c.by(), c.at())));
            out.put("cell" + i + ".reference-status", withCell(x, i, new RC(c.src(), c.dst(), c.stmt(), c.services(), c.sev(), c.rationale(), c.reg(), pickOther(List.of("EMPTY", "PROPOSED", "CONFIRMED"), c.refStatus()), c.by(), c.at())));
            out.put("cell" + i + ".confirmed-by", withCell(x, i, new RC(c.src(), c.dst(), c.stmt(), c.services(), c.sev(), c.rationale(), c.reg(), c.refStatus(), c.by() == null ? "u" : c.by() + "x", c.at())));
            out.put("cell" + i + ".confirmed-at", withCell(x, i, new RC(c.src(), c.dst(), c.stmt(), c.services(), c.sev(), c.rationale(), c.reg(), c.refStatus(), c.by(), c.at() == null ? "t" : c.at() + "x")));
            out.put("cell" + i + ".removed", new RX(x.zones(), withCells(m, remove(m.cells(), i))));
        }
        out.put("cell.added", new RX(x.zones(), withCells(m, add(m.cells(), new RC("ffffffff-0000-4000-8000-00000000ffff", UNASSIGNED, "DENY_ALL", List.of(), "LOW", null, "", "EMPTY", null, null)))));
        return out;
    }

    private static List<String> distinctSortedList(List<String> values) { return distinctSorted(values); }

    @Test void changingAnyOneFieldOfAnyZoneBlockCellOrServiceSetChangesTheHash() {
        int bases = 0, mutated = 0;
        Set<String> kinds = new TreeSet<>();
        for (long seed : SEEDS) {
            Random random = new Random(seed + 29);
            for (int round = 0; round < 40; round++) {
                RX base = genRaw(random, false);
                ZoneMatrixContent baseContent = toContent(base);
                String baseBytes = independentJson(base);
                assertEquals(baseBytes, baseContent.canonicalJson());
                Map<String, String> seen = new HashMap<>();
                seen.put(baseContent.sha256(), "base");
                bases++;
                for (var e : mutations(base).entrySet()) {
                    String ctx = "seed " + seed + " round " + round + " " + e.getKey();
                    RX changed = e.getValue();
                    String bytes = independentJson(changed);
                    assertNotEquals(baseBytes, bytes, "the mutation must change the canonical content: " + ctx);
                    ZoneMatrixContent content = toContent(changed);
                    assertEquals(bytes, content.canonicalJson(), ctx);
                    assertEquals(sha(bytes), content.sha256(), ctx);
                    assertNotEquals(baseContent.sha256(), content.sha256(), ctx);
                    String clash = seen.put(content.sha256(), e.getKey());
                    assertNull(clash, "two different one-field changes hash alike: " + ctx + " vs " + clash);
                    mutated++;
                    kinds.add(e.getKey().replaceAll("\\d+", "N"));
                }
            }
        }
        System.out.println("ZM-3 single-field oracle: bases=" + bases + " mutations=" + mutated + " kinds=" + kinds.size());
        assertTrue(mutated >= 5000, "mutation floor " + mutated);
        for (String required : List.of("zoneN.name", "zoneN.role", "zoneN.blockN.bit", "zoneN.blockN.prefix", "zoneN.description", "zoneN.id",
                "cellN.statement", "cellN.severity", "cellN.service-added", "cellN.rationale", "cellN.reference-status", "cellN.confirmed-by",
                "cellN.confirmed-at", "setN.name", "setN.entry-changed", "default.statement", "default.severity", "origin.set", "origin.name", "origin.revision"))
            assertTrue(kinds.contains(required), "kind exercised: " + required + " in " + kinds);
    }

    // ------------------------------------------------------------------------------------------------------------
    // 4. validate(): the refusal matrix (sections 3.1, 3.5, 4)
    // ------------------------------------------------------------------------------------------------------------

    private static final String Z1 = "00000000-0000-4000-8000-000000000001", Z2 = "00000000-0000-4000-8000-000000000002";

    private static RX valid() {
        List<RZ> zones = List.of(
                new RZ(Z1, "Z-APP", "", "APPLICATION", List.of(rb(ZoneBlock.parse("192.0.2.0/24")), rb(ZoneBlock.parse("2001:db8::/48")))),
                new RZ(Z2, "Z-DB", "", "DATABASE", List.of(rb(ZoneBlock.parse("198.51.100.0/24")))));
        RC cell = new RC(Z1, Z2, "ALLOW_LISTED", List.of("tcp/443", "set:web"), "HIGH", "why", "BDDK-1", "PROPOSED", null, null);
        return new RX(zones, new RM("DENY_ALL", "MEDIUM", "BDDK-baseline", "rev-1", List.of(new RS("web", List.of("tcp/80", "tcp/443"))), List.of(cell)));
    }

    private static void refuses(String code, RX x) {
        var e = assertThrows(ZoneMatrixContent.Invalid.class, () -> toContent(x).validate(), code);
        assertEquals(code, e.code);
    }

    private static RX zone0(RZ z) { return withZone(valid(), 0, z); }
    private static RX cell0(RC c) { return withCell(valid(), 0, c); }
    private static RC cell() { return valid().m().cells().get(0); }

    @Test void theValidBaselineAndEveryRoleAreAccepted() {
        toContent(valid()).validate();
        for (String role : ZoneMatrixContent.ROLES) {
            RZ z = valid().zones().get(0);
            toContent(zone0(new RZ(z.id(), z.name(), z.desc(), role, z.blocks()))).validate();
        }
        assertEquals(List.of("DENY_ALL", "ALLOW_LISTED", "ALLOW_ANY"), ZoneMatrixContent.STATEMENTS);
        assertEquals(List.of("LOW", "MEDIUM", "HIGH", "CRITICAL"), ZoneMatrixContent.SEVERITIES);
        assertEquals(Set.of("INTERNET_UNTRUSTED", "DMZ", "USER", "APPLICATION", "DATABASE", "MANAGEMENT", "PARTNER", "NON_PRODUCTION"), ZoneMatrixContent.ROLES);
        assertEquals(Set.of("EMPTY", "PROPOSED", "CONFIRMED"), ZoneMatrixContent.REFERENCE_STATUSES);
        assertEquals(500, ZoneMatrixContent.MAX_ZONES);
        assertEquals(10_000, ZoneMatrixContent.MAX_BLOCKS_PER_ZONE);
        assertEquals(200_000, ZoneMatrixContent.MAX_BLOCKS_TOTAL);
        assertEquals(64, ZoneMatrixContent.MAX_NAME);
        assertEquals(500, ZoneMatrixContent.MAX_DESCRIPTION);
        assertEquals(2_000, ZoneMatrixContent.MAX_TEXT);
        assertEquals(50_000, ZoneMatrixContent.MAX_CELLS);
        assertEquals(1_000, ZoneMatrixContent.MAX_SERVICES_PER_CELL);
        assertEquals(200, ZoneMatrixContent.MAX_SERVICE_SETS);
        assertEquals(1_000, ZoneMatrixContent.MAX_ENTRIES_PER_SET);
    }

    @Test void zoneRefusals() {
        RZ z = valid().zones().get(0);
        for (String id : java.util.Arrays.asList("", "not-a-uuid", "00000000-0000-4000-8000-00000000000g", Z1.toUpperCase().replace("0", "A")))
            refuses("INVALID_ZONE_ID", zone0(new RZ(id, z.name(), z.desc(), z.role(), z.blocks())));
        refuses("INVALID_ZONE_ID", withZone(valid(), 0, new RZ(Z2, z.name(), z.desc(), z.role(), z.blocks())));
        for (String name : java.util.Arrays.asList(null, "", " ", "x".repeat(65), "tab\tin", "nul\u0000", "c1\u0085", "UNASSIGNED", "unassigned", "UnAssigned"))
            refuses("INVALID_ZONE_NAME", zone0(new RZ(z.id(), name, z.desc(), z.role(), z.blocks())));
        toContent(zone0(new RZ(z.id(), "x".repeat(64), z.desc(), z.role(), z.blocks()))).validate();
        toContent(zone0(new RZ(z.id(), "日".repeat(64), z.desc(), z.role(), z.blocks()))).validate();
        refuses("ZONE_NAME_DUPLICATE", withZone(valid(), 1, new RZ(Z2, "z-app", "", "DATABASE", List.of())));
        refuses("ZONE_NAME_DUPLICATE", withZone(valid(), 1, new RZ(Z2, "Z-APP", "", "DATABASE", List.of())));
        refuses("ZONE_NAME_DUPLICATE", withZone(valid(), 1, new RZ(Z2, "Z-App", "", null, List.of())));
        for (String description : List.of("x".repeat(501), "nul\u0000", "tab\t", "c1\u0085"))
            refuses("INVALID_DESCRIPTION", zone0(new RZ(z.id(), z.name(), description, z.role(), z.blocks())));
        toContent(zone0(new RZ(z.id(), z.name(), "x".repeat(500), z.role(), z.blocks()))).validate();
        toContent(zone0(new RZ(z.id(), z.name(), "line\nnext", z.role(), z.blocks()))).validate();
        for (String role : List.of("", "dmz", "ADMIN", "DMZ "))
            refuses("INVALID_ROLE", zone0(new RZ(z.id(), z.name(), z.desc(), role, z.blocks())));
    }

    /** Questions for the Product Owner: today's answer where the contract text is silent. */
    @Test void OBSERVED_nameRulesBeyondTheContractText() {
        RZ z = valid().zones().get(0);
        // outer spaces are refused (the contract says only "no control characters")
        refuses("INVALID_ZONE_NAME", zone0(new RZ(z.id(), " lead", z.desc(), z.role(), z.blocks())));
        refuses("INVALID_ZONE_NAME", zone0(new RZ(z.id(), "trail ", z.desc(), z.role(), z.blocks())));
        // a no-break space at the edge is accepted
        toContent(zone0(new RZ(z.id(), "edge ", z.desc(), z.role(), z.blocks()))).validate();
        // two names that differ only by Unicode normalization read alike but are accepted as different names
        toContent(withZone(valid(), 1, new RZ(Z2, "café", "", null, List.of()))).validate();
        RX both = new RX(List.of(new RZ(Z1, "café", "", null, List.of()), new RZ(Z2, "café", "", null, List.of())), valid().m());
        toContent(new RX(both.zones(), new RM("DENY_ALL", "MEDIUM", null, null, List.of(), List.of()))).validate();
        // upper-case hex in a zone id is refused although a UUID may be written that way
        refuses("INVALID_ZONE_ID", zone0(new RZ("0000000A-0000-4000-8000-000000000001", z.name(), z.desc(), z.role(), z.blocks())));
        // a zero-length zone list and a zone without blocks are accepted
        ZoneMatrixContent.empty().validate();
        toContent(new RX(List.of(new RZ(Z1, "empty", "", null, List.of())), new RM("DENY_ALL", "MEDIUM", null, null, List.of(), List.of()))).validate();
        // a block listed twice in one zone, and a service listed twice in one cell, are collapsed or reported, not refused
        toContent(zone0(new RZ(z.id(), z.name(), z.desc(), z.role(), add(z.blocks(), z.blocks().get(0))))).validate();
        RC c = cell();
        toContent(cell0(new RC(c.src(), c.dst(), c.stmt(), List.of("tcp/443", "tcp/443"), c.sev(), c.rationale(), c.reg(), c.refStatus(), c.by(), c.at()))).validate();
        assertEquals(List.of("tcp/443"), toContent(cell0(new RC(c.src(), c.dst(), c.stmt(), List.of("tcp/443", "tcp/443"), c.sev(), c.rationale(), c.reg(), c.refStatus(), c.by(), c.at()))).matrix().cells().get(0).services());
    }

    @Test void blocksAreRefusedNotCorrected() {
        for (String bad : List.of("192.0.2.7/24", "192.0.2.1/31", "198.51.100.128/24", "2001:db8::1/32", "2001:db8:0:1::/32", "192.0.2.0/33",
                "2001:db8::/129", "192.0.2.0", "2001:db8::", "192.0.2.0/024", "192.0.2.0/-1", "192.0.2.0/", "/24", "192.0.2.0/24/24", "192.0.2/24",
                "192.0.2.0.1/24", "192.0.2.00/24", "2001:db8::/32 ", " 192.0.2.0/24", "2001:db8:::/48", "::ffff:192.0.2.1/128", "fe80::1%eth0/128",
                "2001:0db8:0000:0000:0000:0000:0000:00000/32", "g::/16", "x".repeat(60)))
            assertThrows(IllegalArgumentException.class, () -> ZoneBlock.parse(bad), bad);
        assertThrows(IllegalArgumentException.class, () -> new ZoneBlock(Family.IPV4, BigInteger.valueOf(0xC0000207L), 24));
        assertThrows(IllegalArgumentException.class, () -> new ZoneBlock(Family.IPV4, BigInteger.ZERO, 33));
        assertThrows(IllegalArgumentException.class, () -> new ZoneBlock(Family.IPV4, BigInteger.ZERO, -1));
        // OBSERVED_ (question): the record constructor checks host bits and the prefix, not that start lies inside the family
        new ZoneBlock(Family.IPV4, BigInteger.ONE.shiftLeft(32), 32);
        // accepted spellings are written back in one form
        assertEquals("2001:db8::/32", ZoneBlock.parse("2001:0DB8:0:0:0:0:0:0/32").toString());
        assertEquals("2001:db8:0:1:1:1:1:1/128", ZoneBlock.parse("2001:DB8:0:1:1:1:1:1/128").toString());
        assertEquals("2001:db8::1:0:0:1/128", ZoneBlock.parse("2001:db8:0:0:1:0:0:1/128").toString());
        assertEquals("::/0", ZoneBlock.parse("0:0:0:0:0:0:0:0/0").toString());
        assertEquals("::1/128", ZoneBlock.parse("::1/128").toString());
        assertEquals("1::/16", ZoneBlock.parse("1:0:0:0:0:0:0:0/16").toString());
    }

    @Test void everyBlockOfTheUniversesRoundTripsThroughTextAndMatchesTheIndependentWriter() {
        Random random = new Random(20261129);
        List<ZoneBlock> v4 = new ArrayList<>(), v6 = new ArrayList<>();
        for (int i = 0; i < 4000; i++) {
            ZoneBlock a = genV4(random, v4), b = genV6(random, v6);
            v4.add(a); v6.add(b);
            for (ZoneBlock x : List.of(a, b)) {
                assertEquals(blockText(rb(x)), x.toString());
                assertEquals(x, ZoneBlock.parse(x.toString()));
            }
        }
    }

    @Test void blockBoundsAreRefusedJustOverAndNeverTruncated() {
        // zones
        List<RZ> manyZones = new ArrayList<>();
        for (int i = 0; i < ZoneMatrixContent.MAX_ZONES; i++) manyZones.add(new RZ(numberedUuid(i), "zone-" + i, "", null, List.of()));
        RM plain = new RM("DENY_ALL", "MEDIUM", null, null, List.of(), List.of());
        toContent(new RX(manyZones, plain)).validate();
        refuses("TOO_MANY_ZONES", new RX(add(manyZones, new RZ(numberedUuid(ZoneMatrixContent.MAX_ZONES), "zone-over", "", null, List.of())), plain));
        // blocks per zone: exactly the bound is accepted, one more is refused
        List<RB> blocks = new ArrayList<>();
        for (int i = 0; i < ZoneMatrixContent.MAX_BLOCKS_PER_ZONE; i++) blocks.add(new RB(false, BigInteger.valueOf(i), 32));
        toContent(new RX(List.of(new RZ(Z1, "full", "", null, blocks)), plain)).validate();
        var perZone = assertThrows(ZoneMatrixContent.Invalid.class, () -> toContent(new RX(List.of(new RZ(Z1, "over",
                "", null, add(blocks, new RB(false, BigInteger.valueOf(ZoneMatrixContent.MAX_BLOCKS_PER_ZONE), 32)))), plain)).validate());
        assertEquals("TOO_MANY_BLOCKS", perZone.code);
        assertTrue(perZone.getMessage().contains("in a zone"), perZone.getMessage());
        // total blocks: 20 full zones are exactly the bound, one block more is refused as a version-wide excess
        List<RZ> zones = new ArrayList<>();
        for (int z = 0; z < 20; z++) {
            List<RB> list = new ArrayList<>();
            for (int i = 0; i < ZoneMatrixContent.MAX_BLOCKS_PER_ZONE; i++) list.add(new RB(false, BigInteger.valueOf((long) z * ZoneMatrixContent.MAX_BLOCKS_PER_ZONE + i), 32));
            zones.add(new RZ(numberedUuid(z), "total-" + z, "", null, list));
        }
        ZoneMatrixContent atBound = toContent(new RX(zones, plain));
        assertEquals(ZoneMatrixContent.MAX_BLOCKS_TOTAL, atBound.blockCount());
        atBound.validate();
        var total = assertThrows(ZoneMatrixContent.Invalid.class, () -> toContent(new RX(add(zones, new RZ(numberedUuid(99), "total-over", "",
                null, List.of(new RB(true, V6_BASE, 128)))), plain)).validate());
        assertEquals("TOO_MANY_BLOCKS", total.code);
        assertTrue(total.getMessage().contains("in a version"), total.getMessage());
    }

    private static String numberedUuid(int i) { return String.format("00000000-0000-4000-8000-%012x", i + 1); }

    @Test void matrixRefusals() {
        RX v = valid();
        RM m = v.m();
        // the version default
        for (String bad : java.util.Arrays.asList("ALLOW_ANY", "allow_any", "", null, "DENY", "ALLOW_LISTED "))
            refuses("INVALID_DEFAULT", new RX(v.zones(), new RM(bad, m.defSev(), m.originName(), m.originRev(), m.sets(), m.cells())));
        toContent(new RX(v.zones(), new RM("ALLOW_LISTED", m.defSev(), m.originName(), m.originRev(), m.sets(), m.cells()))).validate();
        for (String bad : java.util.Arrays.asList("SEVERE", "low", "", null))
            refuses("INVALID_SEVERITY", new RX(v.zones(), new RM(m.defStmt(), bad, m.originName(), m.originRev(), m.sets(), m.cells())));
        // cells
        RC c = cell();
        refuses("CELL_ZONE_NOT_FOUND", cell0(new RC("ffffffff-0000-4000-8000-00000000ffff", c.dst(), c.stmt(), c.services(), c.sev(), c.rationale(), c.reg(), c.refStatus(), c.by(), c.at())));
        refuses("CELL_ZONE_NOT_FOUND", cell0(new RC(c.src(), "ffffffff-0000-4000-8000-00000000ffff", c.stmt(), c.services(), c.sev(), c.rationale(), c.reg(), c.refStatus(), c.by(), c.at())));
        refuses("CELL_ZONE_NOT_FOUND", cell0(new RC("unassigned", c.dst(), c.stmt(), c.services(), c.sev(), c.rationale(), c.reg(), c.refStatus(), c.by(), c.at())));
        toContent(cell0(new RC(UNASSIGNED, UNASSIGNED, "DENY_ALL", List.of(), "LOW", null, "", "EMPTY", null, null))).validate();
        toContent(cell0(new RC(UNASSIGNED, c.dst(), "ALLOW_ANY", List.of(), "LOW", null, "", "EMPTY", null, null))).validate();
        refuses("CELL_DUPLICATE", new RX(v.zones(), new RM(m.defStmt(), m.defSev(), m.originName(), m.originRev(), m.sets(), List.of(c, c))));
        toContent(new RX(v.zones(), new RM(m.defStmt(), m.defSev(), m.originName(), m.originRev(), m.sets(),
                List.of(c, new RC(c.dst(), c.src(), "DENY_ALL", List.of(), "LOW", null, "", "EMPTY", null, null))))).validate();
        for (String bad : java.util.Arrays.asList("ALLOW", "deny_all", "", null))
            refuses("INVALID_STATEMENT", cell0(new RC(c.src(), c.dst(), bad, List.of(), c.sev(), c.rationale(), "", "EMPTY", null, null)));
        for (String bad : java.util.Arrays.asList("SEVERE", "high", "", null))
            refuses("INVALID_SEVERITY", cell0(new RC(c.src(), c.dst(), c.stmt(), c.services(), bad, c.rationale(), c.reg(), c.refStatus(), c.by(), c.at())));
        // services only on an ALLOW_LISTED cell
        for (String stmt : List.of("DENY_ALL", "ALLOW_ANY"))
            refuses("SERVICES_NOT_ALLOWED", cell0(new RC(c.src(), c.dst(), stmt, List.of("tcp/443"), c.sev(), c.rationale(), c.reg(), c.refStatus(), c.by(), c.at())));
        for (String bad : List.of("tcp/0443", "TCP/443", "tcp/443-443", "tcp/70000", "tcp/9-1", "tcp/", "udp/65536", "icmp/256", "icmp/8/256",
                "ipproto/256", "app:pan:", "app:pan:has space", "foo", "set:", "set:bad name", " tcp/443", "tcp/443 "))
            refuses("INVALID_SERVICES", cell0(new RC(c.src(), c.dst(), c.stmt(), List.of(bad), c.sev(), c.rationale(), c.reg(), c.refStatus(), c.by(), c.at())));
        refuses("SERVICE_SET_NOT_FOUND", cell0(new RC(c.src(), c.dst(), c.stmt(), List.of("set:missing"), c.sev(), c.rationale(), c.reg(), c.refStatus(), c.by(), c.at())));
        refuses("SERVICE_SET_NOT_FOUND", cell0(new RC(c.src(), c.dst(), c.stmt(), List.of("set:WEB"), c.sev(), c.rationale(), c.reg(), c.refStatus(), c.by(), c.at())));
        for (String ok : List.of("tcp/0", "tcp/65535", "tcp/1-65535", "udp/53", "icmp/8", "icmp/8/0", "icmp6/128", "ipproto/50", "ipproto/0", "app:pan:ssl", "set:web"))
            toContent(cell0(new RC(c.src(), c.dst(), c.stmt(), List.of(ok), c.sev(), c.rationale(), c.reg(), c.refStatus(), c.by(), c.at()))).validate();
        // texts
        for (String bad : List.of("x".repeat(2001), "nul\u0000", "tab\t"))
            refuses("INVALID_RATIONALE", cell0(new RC(c.src(), c.dst(), c.stmt(), c.services(), c.sev(), bad, c.reg(), c.refStatus(), c.by(), c.at())));
        toContent(cell0(new RC(c.src(), c.dst(), c.stmt(), c.services(), c.sev(), "x".repeat(2000), c.reg(), c.refStatus(), c.by(), c.at()))).validate();
        for (String bad : List.of("x".repeat(2001), "nul\u0000"))
            refuses("INVALID_REFERENCE", cell0(new RC(c.src(), c.dst(), c.stmt(), c.services(), c.sev(), c.rationale(), bad, "PROPOSED", null, null)));
        refuses("INVALID_TEMPLATE_ORIGIN", new RX(v.zones(), new RM(m.defStmt(), m.defSev(), "x".repeat(2001), "rev", m.sets(), m.cells())));
        refuses("INVALID_TEMPLATE_ORIGIN", new RX(v.zones(), new RM(m.defStmt(), m.defSev(), "name", "nul\u0000", m.sets(), m.cells())));
    }

    @Test void referenceStatusMustMatchTheReferenceFields() {
        RC c = cell();
        String ref = "BDDK-1", by = "compliance-1", at = "2026-11-29T10:00:00Z";
        List<String[]> bad = List.of(
                new String[]{ref, "EMPTY", null, null}, new String[]{"", "PROPOSED", null, null}, new String[]{"", "CONFIRMED", by, at},
                new String[]{ref, "CONFIRMED", null, null}, new String[]{ref, "CONFIRMED", by, null}, new String[]{ref, "CONFIRMED", null, at},
                new String[]{ref, "PROPOSED", by, at}, new String[]{ref, "PROPOSED", by, null}, new String[]{ref, "PROPOSED", null, at},
                new String[]{"", "EMPTY", by, null}, new String[]{"", "EMPTY", null, at}, new String[]{ref, null, null, null},
                new String[]{ref, "DONE", null, null}, new String[]{ref, "confirmed", by, at}, new String[]{"  ", "PROPOSED", null, null},
                new String[]{"  ", "CONFIRMED", by, at});
        for (String[] f : bad)
            refuses("INVALID_REFERENCE_STATUS", cell0(new RC(c.src(), c.dst(), c.stmt(), c.services(), c.sev(), c.rationale(), f[0], f[1], f[2], f[3])));
        List<String[]> good = List.of(new String[]{"", "EMPTY", null, null}, new String[]{ref, "PROPOSED", null, null},
                new String[]{ref, "CONFIRMED", by, at}, new String[]{"  ", "EMPTY", null, null});
        for (String[] f : good)
            toContent(cell0(new RC(c.src(), c.dst(), c.stmt(), c.services(), c.sev(), c.rationale(), f[0], f[1], f[2], f[3]))).validate();
        // a null reference reads as the empty reference
        toContent(cell0(new RC(c.src(), c.dst(), c.stmt(), c.services(), c.sev(), c.rationale(), null, "EMPTY", null, null))).validate();
    }

    @Test void serviceSetRefusals() {
        RX v = valid();
        RM m = v.m();
        Function<List<RS>, RX> with = sets -> new RX(v.zones(), new RM(m.defStmt(), m.defSev(), m.originName(), m.originRev(), sets,
                List.of(new RC(Z1, Z2, "DENY_ALL", List.of(), "LOW", null, "", "EMPTY", null, null))));
        refuses("INVALID_SERVICE_SET", with.apply(List.of(new RS("inner", List.of("tcp/1")), new RS("outer", List.of("set:inner")))));
        refuses("INVALID_SERVICE_SET", with.apply(List.of(new RS("self", List.of("set:self")))));
        refuses("INVALID_SERVICE_SET", with.apply(List.of(new RS("empty", List.of()))));
        for (String bad : List.of("", "bad name", "-lead", "x".repeat(65), "café", "a/b"))
            refuses("INVALID_SERVICE_SET", with.apply(List.of(new RS(bad, List.of("tcp/1")))));
        toContent(with.apply(List.of(new RS("x".repeat(64), List.of("tcp/1"))))).validate();
        refuses("SERVICE_SET_DUPLICATE", with.apply(List.of(new RS("Web", List.of("tcp/1")), new RS("web", List.of("tcp/2")))));
        refuses("INVALID_SERVICES", with.apply(List.of(new RS("w", List.of("tcp/443-443")))));
        refuses("INVALID_SERVICES", with.apply(List.of(new RS("w", List.of("tcp/1", "bogus")))));
        // counts: exactly the bound is accepted, one more is refused
        List<RS> sets = new ArrayList<>();
        for (int i = 0; i < ZoneMatrixContent.MAX_SERVICE_SETS; i++) sets.add(new RS("set-" + i, List.of("tcp/" + (i + 1))));
        toContent(with.apply(sets)).validate();
        refuses("TOO_MANY_SERVICE_SETS", with.apply(add(sets, new RS("set-over", List.of("tcp/1")))));
        List<String> entries = new ArrayList<>();
        for (int i = 0; i < ZoneMatrixContent.MAX_ENTRIES_PER_SET; i++) entries.add("tcp/" + (i + 1));
        toContent(with.apply(List.of(new RS("full", entries)))).validate();
        refuses("INVALID_SERVICE_SET", with.apply(List.of(new RS("over", add(entries, "tcp/" + (ZoneMatrixContent.MAX_ENTRIES_PER_SET + 1))))));
    }

    @Test void cellAndServiceCountsAreRefusedJustOverAndNeverTruncated() {
        // services per cell
        List<String> services = new ArrayList<>();
        for (int i = 0; i < ZoneMatrixContent.MAX_SERVICES_PER_CELL; i++) services.add("tcp/" + (i + 1));
        RC c = cell();
        toContent(cell0(new RC(c.src(), c.dst(), "ALLOW_LISTED", services, c.sev(), c.rationale(), c.reg(), c.refStatus(), c.by(), c.at()))).validate();
        refuses("TOO_MANY_SERVICES", cell0(new RC(c.src(), c.dst(), "ALLOW_LISTED", add(services, "tcp/" + (ZoneMatrixContent.MAX_SERVICES_PER_CELL + 1)),
                c.sev(), c.rationale(), c.reg(), c.refStatus(), c.by(), c.at())));
        // cells: 300 zones give 301 x 301 distinct pairs
        List<RZ> zones = new ArrayList<>();
        for (int i = 0; i < 300; i++) zones.add(new RZ(numberedUuid(i), "cells-" + i, "", null, List.of()));
        List<String> ends = new ArrayList<>(zones.stream().map(RZ::id).toList());
        ends.add(UNASSIGNED);
        List<RC> cells = new ArrayList<>();
        outer:
        for (String s : ends) for (String d : ends) {
            if (cells.size() == ZoneMatrixContent.MAX_CELLS + 1) break outer;
            cells.add(new RC(s, d, "DENY_ALL", List.of(), "LOW", null, "", "EMPTY", null, null));
        }
        assertEquals(ZoneMatrixContent.MAX_CELLS + 1, cells.size());
        RM base = new RM("DENY_ALL", "MEDIUM", null, null, List.of(), List.of());
        toContent(new RX(zones, withCells(base, cells.subList(0, ZoneMatrixContent.MAX_CELLS)))).validate();
        refuses("TOO_MANY_CELLS", new RX(zones, withCells(base, cells)));
    }

    // ------------------------------------------------------------------------------------------------------------
    // 5. effective(source, destination) (sections 3.3, 4.1)
    // ------------------------------------------------------------------------------------------------------------

    private static ZoneMatrixContent.Effective modelEffective(RX x, String src, String dst) {
        RM m = x.m();
        for (RC c : m.cells())
            if (c.src().equals(src) && c.dst().equals(dst)) {
                TreeSet<String> expanded = new TreeSet<>();
                for (String entry : c.services()) {
                    if (entry.startsWith("set:")) {
                        for (RS s : m.sets()) if (s.name().equals(entry.substring(4))) { expanded.addAll(s.entries()); break; }
                    } else expanded.add(entry);
                }
                return new ZoneMatrixContent.Effective(c.stmt(), new ArrayList<>(expanded), c.sev(), true);
            }
        if (src.equals(UNASSIGNED) && dst.equals(UNASSIGNED)) return new ZoneMatrixContent.Effective("DENY_ALL", List.of(), m.defSev(), false);
        return new ZoneMatrixContent.Effective(m.defStmt(), List.of(), m.defSev(), false);
    }

    @Test void effectiveStatementEqualsTheIndependentModelForEveryOrderedPair() {
        int contents = 0, pairs = 0, explicit = 0, unassignedPairs = 0, setExpanded = 0, defaultAllowListed = 0, diagonal = 0;
        for (long seed : SEEDS) {
            Random random = new Random(seed + 41);
            for (int round = 0; round < 200; round++) {
                RX raw = genRaw(random, false);
                ZoneMatrixContent content = toContent(raw);
                content.validate();
                var statements = content.statements();
                List<String> ends = new ArrayList<>(content.endpoints());
                ends.add("ffffffff-0000-4000-8000-00000000ffff");
                assertEquals(raw.zones().size() + 1, content.endpoints().size());
                assertEquals(UNASSIGNED, content.endpoints().get(content.endpoints().size() - 1));
                for (String s : ends) for (String d : ends) {
                    var expected = modelEffective(raw, s, d);
                    String ctx = "seed " + seed + " round " + round + " " + s + "->" + d;
                    assertEquals(expected, content.effective(s, d), ctx);
                    assertEquals(expected, statements.of(s, d), ctx);
                    pairs++;
                    if (expected.explicit()) explicit++;
                    if (s.equals(UNASSIGNED) && d.equals(UNASSIGNED)) unassignedPairs++;
                    if (s.equals(d)) diagonal++;
                    if (!expected.explicit() && expected.statement().equals("ALLOW_LISTED")) defaultAllowListed++;
                }
                contents++;
                for (RC c : raw.m().cells()) if (c.services().stream().anyMatch(e -> e.startsWith("set:"))) setExpanded++;
            }
        }
        System.out.println("effective oracle: contents=" + contents + " pairs=" + pairs + " explicit=" + explicit + " unassignedDiagonal=" + unassignedPairs
                + " diagonal=" + diagonal + " setExpanded=" + setExpanded + " defaultAllowListed=" + defaultAllowListed);
        assertTrue(explicit >= 1500 && unassignedPairs >= 380 && setExpanded >= 50 && defaultAllowListed >= 500 && diagonal >= 1500,
                "non-vacuity " + explicit + "/" + unassignedPairs + "/" + setExpanded + "/" + defaultAllowListed + "/" + diagonal);
    }

    @Test void effectiveFixedCases() {
        RX raw = new RX(valid().zones(), new RM("ALLOW_LISTED", "HIGH", null, null, List.of(new RS("web", List.of("tcp/80", "tcp/443"))), List.of(
                new RC(Z1, Z2, "ALLOW_LISTED", List.of("tcp/443", "set:web", "udp/53"), "CRITICAL", null, "", "EMPTY", null, null),
                new RC(UNASSIGNED, UNASSIGNED, "ALLOW_ANY", List.of(), "LOW", null, "", "EMPTY", null, null))));
        ZoneMatrixContent c = toContent(raw);
        assertEquals(new ZoneMatrixContent.Effective("ALLOW_LISTED", List.of("tcp/443", "tcp/80", "udp/53"), "CRITICAL", true), c.effective(Z1, Z2));
        // the opposite direction is not the stored cell
        assertEquals(new ZoneMatrixContent.Effective("ALLOW_LISTED", List.of(), "HIGH", false), c.effective(Z2, Z1));
        // UNASSIGNED to UNASSIGNED without a cell is DENY_ALL whatever the default, but an explicit cell wins
        assertEquals(new ZoneMatrixContent.Effective("ALLOW_ANY", List.of(), "LOW", true), c.effective(UNASSIGNED, UNASSIGNED));
        RX noCell = new RX(raw.zones(), withCells(raw.m(), List.of()));
        assertEquals(new ZoneMatrixContent.Effective("DENY_ALL", List.of(), "HIGH", false), toContent(noCell).effective(UNASSIGNED, UNASSIGNED));
        assertEquals(new ZoneMatrixContent.Effective("ALLOW_LISTED", List.of(), "HIGH", false), toContent(noCell).effective(UNASSIGNED, Z1));
        assertEquals(new ZoneMatrixContent.Effective("ALLOW_LISTED", List.of(), "HIGH", false), toContent(noCell).effective(Z1, Z1));
        // a set that does not exist adds nothing (refused by validate, so only reachable on unvalidated content)
        RX missing = new RX(raw.zones(), withCells(raw.m(), List.of(new RC(Z1, Z2, "ALLOW_LISTED", List.of("set:gone", "tcp/1"), "LOW", null, "", "EMPTY", null, null))));
        assertEquals(List.of("tcp/1"), toContent(missing).effective(Z1, Z2).services());
    }

    // ------------------------------------------------------------------------------------------------------------

    private static Placed placed(String zone, String block) { return new Placed(zone, ZoneBlock.parse(block)); }
}
