package com.securityexpert.nexus.ui2.service.policy;

import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneZoneSupersetTest.zoned;
import static com.securityexpert.nexus.ui2.service.policy.PolicyHygienePartialPriorTest.pan;
import static org.junit.jupiter.api.Assertions.*;

import java.time.Duration;
import java.time.Instant;
import java.util.*;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.device.PanVsysZoneSet;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Metadata;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Target;

/**
 * Seeded brute-force oracle for the Palo Alto vsys zone universe and the lone-any zone decision, written from
 * PAN_VSYS_ZONE_UNIVERSE_2026_11_15.md (DECIDED 2026-11-15, section 6), not from the implementation:
 * <ul>
 * <li>a stored zone set may be at most 24 hours old, measured from the analysis time; an older, a missing, an empty set,
 * a Panorama target without a vsys context, a firewall neXus does not inventory and a snapshot without target are
 * UNKNOWN; an unknown target wins over a FALSE the other targets would give; empty zones are zones;</li>
 * <li>a list of names holds a lone {@code any} (TRUE) only if every target's zone set lies inside the list, does not
 * (FALSE) only if some target has a zone missing from it, and is UNKNOWN whenever any target's set is unknown;</li>
 * <li>everything else of {@code zoneHolds} (an earlier lone any holds everything, equal sets hold, a set mixing any with
 * names or an empty list is never interpreted) is the contract its javadoc states.</li>
 * </ul>
 * Part 1 builds universes (0 to 6 targets, every defect the note names), part 2 compares every list of zone names against
 * the per-target definition, part 3 compares hygiene verdicts of tiny rulebases against an evaluation of every concrete
 * (from zone, to zone) pair. Seeds are fixed; synthetic names only. Automated validation only: no device, no stored data.
 */
class ZoneUniverseDecisionOracleTest {
    static final long[] SEEDS = {20261129L, 7L};
    static final Instant NOW = Instant.parse("2026-11-29T12:00:00Z");
    static final String ANY = "any";
    static final List<String> ALPHABET = List.of("Z-ALPHA-01", "Z-BRAVO-02", "Z-CHARLIE-03", "Z-DELTA-04", "Z-ECHO-05", "Z-FOXTROT-06");
    static final String OUTSIDE = "Z-OUTSIDE-99";
    static final List<String> DEVICES = List.of("d1", "d2", "d3", "d4");
    static final List<String> CONTEXTS = List.of("vsys1", "vsys2", "vsys3");
    /** The ages the brief names for a stored read: 0 h, 23 h 59 min, exactly 24 h, 24 h 1 s, and long stale. */
    static final List<Duration> AGES = List.of(Duration.ZERO, Duration.ofHours(23).plusMinutes(59), Duration.ofHours(24),
        Duration.ofHours(24).plusSeconds(1), Duration.ofDays(5));

    // ---- the note's wording of the age bound ----

    /**
     * The note (section 6, answer 2) says: "The stored zone read may be at most 24 hours old". "At most" includes exactly
     * 24 hours, and the code agrees: MAX_AGE is 24 hours and only a read strictly older is unknown. No disagreement; the
     * boundary is pinned here as the note words it.
     */
    @Test void theAgeBoundIsAtMostTwentyFourHoursAsTheNoteWordsIt() {
        assertEquals(Duration.ofHours(24), ZoneUniverse.MAX_AGE);
        var snapshot = scenario("PAN", List.of(new Target("d1", "FW-TANGO-01", "vsys1", "IN_SYNC")));
        for (var age : AGES) {
            var stored = storedOf(new PanVsysZoneSet("d1", "vsys1", Set.of(ALPHABET.get(0)), NOW.minus(age)));
            boolean expected = age.compareTo(Duration.ofHours(24)) <= 0;
            assertEquals(expected, ZoneUniverse.of(snapshot, stored, NOW).known(), "age " + age);
        }
    }
    /** A null read time is not representable: the stored row refuses it, so a read without time never reaches the join. */
    @Test void aStoredSetWithoutAReadTimeCannotExist() {
        assertThrows(NullPointerException.class, () -> new PanVsysZoneSet("d1", "vsys1", Set.of(ALPHABET.get(0)), null));
    }

    // ---- part 1: universe construction ----

    /** One generated analysis situation: the snapshot, the stored sets, and what the note says the universe is. */
    record Scenario(String vendor, List<Target> targets, Map<String, Map<String, PanVsysZoneSet>> stored, PolicySnapshot snapshot) {
        /** The note, rule by rule. Empty when UNKNOWN; else the zone set of each target (in target order). */
        Optional<List<Set<String>>> perTarget() {
            if (!vendor.equals("PAN") || stored == null || targets.isEmpty()) return Optional.empty();
            List<Set<String>> out = new ArrayList<>();
            for (Target t : targets) {
                if (t.context() == null || t.context().isBlank()) return Optional.empty();           // Panorama target without a vsys context
                var row = stored.getOrDefault(t.deviceId(), Map.of()).get(t.context());
                if (row == null) return Optional.empty();                                           // not inventoried / no set stored
                if (Duration.between(row.readAt(), NOW).compareTo(Duration.ofHours(24)) > 0) return Optional.empty();   // older than 24 h
                if (row.zones().isEmpty()) return Optional.empty();                                 // a set with no zone is not a universe
                if (row.zones().contains(ANY)) return Optional.empty();                             // a zone named any is never interpreted
                out.add(row.zones());
            }
            return Optional.of(out);
        }
        Set<String> union() { var u = new TreeSet<String>(); perTarget().orElseThrow().forEach(u::addAll); return u; }
    }
    static PolicySnapshot scenario(String vendor, List<Target> targets) {
        return new PolicySnapshot(new Metadata("p1", "s1", "MGR-BRAVO-01", vendor, "c1", "DOM-TANGO-01", "POL-ALPHA-01", NOW.toString(), "a1",
            List.copyOf(targets)), List.of(), Map.of());
    }
    static Map<String, Map<String, PanVsysZoneSet>> storedOf(PanVsysZoneSet... rows) {
        Map<String, Map<String, PanVsysZoneSet>> out = new HashMap<>();
        for (var r : rows) out.computeIfAbsent(r.deviceId(), k -> new HashMap<>()).put(r.vsys(), r);
        return out;
    }
    static Set<String> subset(Random random, int min) {
        var all = new ArrayList<>(ALPHABET);
        Collections.shuffle(all, random);
        return new TreeSet<>(all.subList(0, min + random.nextInt(ALPHABET.size() - min + 1)));
    }
    /** About 40% clean situations (a known universe); the rest carry the defects the note names, each at a low rate. */
    static Scenario generate(Random random) {
        boolean clean = random.nextInt(100) < 40;
        int defect = clean ? 0 : 14;                                       // percent per target of a defect
        String vendor = !clean && random.nextInt(100) < 8 ? List.of("CP", "FGT", "ASA").get(random.nextInt(3)) : "PAN";
        boolean nullStored = !clean && random.nextInt(100) < 3;
        Map<String, Map<String, PanVsysZoneSet>> stored = new HashMap<>();
        for (String device : DEVICES) for (String vsys : CONTEXTS) {
            if (random.nextInt(100) < (clean ? 85 : 80)) {
                Set<String> zones = subset(random, 1);
                if (!clean) {
                    int r = random.nextInt(100);
                    if (r < 8) zones = new TreeSet<>();                                    // an empty stored zone set
                    else if (r < 14) { zones = new TreeSet<>(zones); zones.add(ANY); }       // the zone name any
                    else if (r < 17) zones = new TreeSet<>(Set.of(ANY));
                }
                Duration age = clean ? (random.nextBoolean() ? Duration.ZERO : Duration.ofHours(23).plusMinutes(59))
                    : AGES.get(random.nextInt(AGES.size()));
                stored.computeIfAbsent(device, k -> new HashMap<>()).put(vsys, new PanVsysZoneSet(device, vsys, zones, NOW.minus(age)));
            }
        }
        int count = random.nextInt(7);
        List<Target> targets = new ArrayList<>();
        for (int i = 0; i < count; i++) {
            String device = random.nextInt(100) < defect ? "d-uninventoried" : DEVICES.get(random.nextInt(DEVICES.size()));
            String context = CONTEXTS.get(random.nextInt(CONTEXTS.size()));
            int r = random.nextInt(100);
            if (r < defect / 2) context = random.nextBoolean() ? null : "";                  // Panorama named no vsys
            targets.add(new Target(device, "FW-TANGO-0" + (i + 1), context, "IN_SYNC"));
        }
        if (clean) {
            // a clean situation has only targets whose stored set exists: replace the ones that do not
            targets.removeIf(t -> !stored.getOrDefault(t.deviceId(), Map.of()).containsKey(t.context()));
            if (targets.isEmpty()) {
                for (String device : DEVICES) for (String vsys : CONTEXTS)
                    if (targets.isEmpty() && stored.getOrDefault(device, Map.of()).containsKey(vsys)) targets.add(new Target(device, "FW-TANGO-01", vsys, "IN_SYNC"));
            }
        }
        return new Scenario(vendor, targets, nullStored ? null : stored, scenario(vendor, targets));
    }

    @Test void theUniverseIsKnownExactlyWhenEveryRuleOfTheNoteHoldsAndThenIsTheUnion() {
        int known = 0, unknown = 0;
        for (long seed : SEEDS) {
            var random = new Random(seed);
            for (int i = 0; i < 6000; i++) {
                var s = generate(random);
                var u = ZoneUniverse.of(s.snapshot(), s.stored(), NOW);
                var expected = s.perTarget();
                String context = "seed " + seed + " #" + i + " " + s.vendor() + " " + s.targets();
                assertEquals(expected.isPresent(), u.known(), context);
                if (expected.isPresent()) { assertEquals(s.union(), u.zones(), context); known++; }
                else { assertNull(u.zones(), context); unknown++; }
            }
        }
        assertTrue(known >= 1000 && unknown >= 1000, "known " + known + " unknown " + unknown);
        // The collection form: a null or empty entry, an empty collection and a zone named any are unknown.
        var random = new Random(SEEDS[0]);
        for (int i = 0; i < 3000; i++) {
            List<Set<String>> sets = new ArrayList<>();
            int n = random.nextInt(5);
            for (int k = 0; k < n; k++) {
                int r = random.nextInt(100);
                sets.add(r < 8 ? null : r < 16 ? Set.of() : r < 22 ? Set.of(ANY, ALPHABET.get(0)) : subset(random, 1));
            }
            boolean oracleKnown = n > 0 && sets.stream().allMatch(z -> z != null && !z.isEmpty() && !z.contains(ANY));
            var u = ZoneUniverse.of(sets);
            assertEquals(oracleKnown, u.known(), sets.toString());
            if (oracleKnown) { var union = new TreeSet<String>(); sets.forEach(union::addAll); assertEquals(union, u.zones()); }
        }
    }

    // ---- part 2: the decision of a list of names against a lone any ----

    /** Lists: all 64 subsets of the alphabet (the empty one included), names outside it, a lone any, and any mixed with names. */
    static List<Set<String>> lists() {
        List<Set<String>> out = new ArrayList<>();
        for (int mask = 0; mask < 64; mask++) {
            var l = new TreeSet<String>();
            for (int b = 0; b < 6; b++) if ((mask & (1 << b)) != 0) l.add(ALPHABET.get(b));
            out.add(l);
        }
        out.add(new TreeSet<>(Set.of(OUTSIDE)));
        out.add(new TreeSet<>(Set.of(OUTSIDE, ALPHABET.get(0))));
        var all = new TreeSet<>(ALPHABET); all.add(OUTSIDE); out.add(all);
        out.add(new TreeSet<>(Set.of(ANY)));
        out.add(new TreeSet<>(Set.of(ANY, ALPHABET.get(0))));
        var anyAll = new TreeSet<>(ALPHABET); anyAll.add(ANY); out.add(anyAll);
        return out;
    }
    /** TRUE / FALSE / null (UNKNOWN) of "this list holds a lone any", from the note's per-target definition. */
    static Boolean expected(Set<String> list, Optional<List<Set<String>>> perTarget) {
        if (list.equals(Set.of(ANY))) return true;                              // an earlier lone any holds every zone, known or not
        if (list.isEmpty() || list.contains(ANY)) return null;                  // contract of zoneHolds: never interpreted
        if (perTarget.isEmpty()) return null;                                   // any unknown target: UNKNOWN, never TRUE or FALSE
        boolean everyTargetInside = perTarget.get().stream().allMatch(list::containsAll);
        boolean someTargetHasAZoneTheListLacks = perTarget.get().stream().anyMatch(z -> !list.containsAll(z));
        assertNotEquals(everyTargetInside, someTargetHasAZoneTheListLacks);
        return everyTargetInside ? Boolean.TRUE : someTargetHasAZoneTheListLacks ? Boolean.FALSE : null;
    }

    @Test void everyListIsDecidedAgainstTheTargetsExactlyAsTheNoteSays() {
        var lists = lists();
        for (long seed : SEEDS) {
            var random = new Random(seed);
            int trueCount = 0, falseCount = 0, unknownCount = 0;
            for (int i = 0; i < 4000; i++) {
                var s = generate(random);
                var u = ZoneUniverse.of(s.snapshot(), s.stored(), NOW);
                var perTarget = s.perTarget();
                for (var list : lists) {
                    var want = expected(list, perTarget);
                    String context = "seed " + seed + " #" + i + " list " + list + " targets " + s.targets();
                    var got = PolicyNormalization.zoneHolds(list, Set.of(ANY), u);
                    assertEquals(want, got, context);
                    assertEquals(Boolean.TRUE.equals(want), PolicyNormalization.zoneSuperset(list, Set.of(ANY), u), context);
                    if (!list.contains(ANY)) {
                        // The universe's own question, for a list of names only: unknown when the universe is, else per target.
                        Boolean holds = u.holdsEvery(list);
                        if (perTarget.isEmpty()) assertNull(holds, context);
                        else assertEquals(perTarget.get().stream().allMatch(list::containsAll), holds, context);
                    }
                    // never TRUE with a target zone outside the list; never decided with an unknown universe
                    if (Boolean.TRUE.equals(got) && !list.equals(Set.of(ANY))) {
                        assertTrue(perTarget.isPresent(), context);
                        for (var z : perTarget.get()) assertTrue(list.containsAll(z), context);
                    }
                    if (!list.equals(Set.of(ANY)) && perTarget.isEmpty()) assertNull(got, context);
                    if (got == null) unknownCount++; else if (got) trueCount++; else falseCount++;
                }
                // cover / cannot-cover over a lone any on both sides, from two sampled lists
                for (int k = 0; k < 4; k++) {
                    var from = lists.get(random.nextInt(lists.size())); var to = lists.get(random.nextInt(lists.size()));
                    var f = expected(from, perTarget); var t = expected(to, perTarget);
                    boolean cover = Boolean.TRUE.equals(f) && Boolean.TRUE.equals(t);
                    boolean cannot = Boolean.FALSE.equals(f) || Boolean.FALSE.equals(t);
                    String context = "seed " + seed + " #" + i + " from " + from + " to " + to;
                    assertEquals(cover, PolicyNormalization.zonesCover(from, to, Set.of(ANY), Set.of(ANY), false, u), context);
                    assertEquals(cover, PolicyNormalization.zonesCover(from, to, Set.of(ANY), Set.of(ANY), true, u), context + " intrazone");
                    assertEquals(cannot, PolicyNormalization.zonesCannotCover(from, to, Set.of(ANY), Set.of(ANY), u), context);
                    assertFalse(cover && cannot, context);
                }
            }
            assertTrue(trueCount >= 200 && falseCount >= 200 && unknownCount >= 200,
                "seed " + seed + ": TRUE " + trueCount + " FALSE " + falseCount + " UNKNOWN " + unknownCount);
            System.out.println("ZONE ORACLE decision seed " + seed + ": TRUE " + trueCount + " FALSE " + falseCount + " UNKNOWN " + unknownCount);
        }
    }
    /**
     * OBSERVED_: the note words the decision for a list of names; an empty list is not a rule shape (a rule always lists a
     * zone) and the zoneHolds javadoc states it is undecided. A known universe would give FALSE for it by the note's literal
     * definition (the list lacks every zone), so the engine is more cautious than the note. Fail-closed: pinned for the PO.
     */
    @Test void observedAnEmptyListAgainstALoneAnyIsUndecidedEvenWithAKnownUniverse() {
        var known = ZoneUniverse.of(List.of(Set.of(ALPHABET.get(0))));
        assertNull(PolicyNormalization.zoneHolds(Set.of(), Set.of(ANY), known));
        assertEquals(Boolean.FALSE, known.holdsEvery(Set.of()), "the universe itself answers by the note's definition");
        assertEquals(Boolean.TRUE, PolicyNormalization.zoneHolds(Set.of(), Set.of(), known), "equal sets always hold, empty included");
    }

    // ---- part 3: hygiene verdicts against every concrete zone pair ----

    /** Zones a rule matches on one target, one side: a lone any is every zone of the target, names are the names it has. */
    static Set<String> side(List<String> cell, Set<String> targetZones) {
        if (cell.equals(List.of(ANY))) return targetZones;
        var out = new TreeSet<>(cell); out.retainAll(targetZones); return out;
    }
    /** Every concrete (from, to) pair a universal rule matches on one target (an interzone-or-intrazone pair is a pair). */
    static Set<String> pairs(List<String> from, List<String> to, Set<String> targetZones) {
        var out = new TreeSet<String>();
        for (String f : side(from, targetZones)) for (String t : side(to, targetZones)) out.add(f + ">" + t);
        return out;
    }
    record R(String id, String action, List<String> from, List<String> to) {}
    /** The earlier rule covers the later one on every target: every pair the later one matches there, it matches too. */
    static boolean covers(R earlier, R later, List<Set<String>> targets) {
        for (var zones : targets)
            if (!pairs(earlier.from(), earlier.to(), zones).containsAll(pairs(later.from(), later.to(), zones))) return false;
        return true;
    }
    static boolean matchesSomething(R rule, List<Set<String>> targets) {
        for (var zones : targets) if (!pairs(rule.from(), rule.to(), zones).isEmpty()) return true;
        return false;
    }
    static PolicySnapshot rulebase(List<R> rules) {
        return pan(rules.stream().map(r -> zoned(r.id(), "net", r.action(), r.from(), r.to())).toArray(com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule[]::new));
    }
    static PolicyHygiene.Result analyze(PolicySnapshot snapshot, ZoneUniverse zones) {
        return PolicyHygiene.analyze(snapshot, 90, PolicyHygieneTest.NOW, 250000, snapshot.objects(), zones);
    }
    static List<String> side(Random random, List<String> names) {
        int r = random.nextInt(100);
        if (r < 30) return List.of(ANY);
        if (r < 55) return names;
        var pick = new ArrayList<>(names);
        Collections.shuffle(pick, random);
        return pick.subList(0, 1 + random.nextInt(pick.size())).stream().sorted().toList();
    }
    /** An unknown universe the engine is given through the real join, each way the note names. */
    static ZoneUniverse unknownBy(int way, List<Set<String>> targets) {
        var rows = new ArrayList<PanVsysZoneSet>(); var ts = new ArrayList<Target>();
        for (int i = 0; i < targets.size(); i++) {
            rows.add(new PanVsysZoneSet("d" + i, "vsys1", targets.get(i), NOW.minus(way == 0 && i == 0 ? Duration.ofHours(24).plusSeconds(1) : Duration.ofHours(1))));
            ts.add(new Target(way == 1 && i == 0 ? "d-uninventoried" : "d" + i, "FW-TANGO-0" + i, way == 2 && i == 0 ? "" : "vsys1", "IN_SYNC"));
        }
        if (way == 3) ts.clear();
        return ZoneUniverse.of(scenario("PAN", ts), storedOf(rows.toArray(PanVsysZoneSet[]::new)), NOW);
    }

    @Test void hygieneVerdictsAreTrueForEveryConcreteZonePairAndFormerWithAnUnknownUniverse() {
        for (long seed : SEEDS) {
            var random = new Random(seed ^ 0x5eedL);
            int redundant = 0, conflict = 0, notShadowed = 0, unknownVerdict = 0, newlyDecided = 0, unknownWorlds = 0, lone = 0;
            for (int i = 0; i < 5000; i++) {
                // The world: 1 to 3 targets, each with 2 to 6 zones; rules name zones that exist.
                int targetCount = 1 + random.nextInt(3);
                boolean sameZones = random.nextBoolean();
                List<Set<String>> targets = new ArrayList<>();
                var first = subset(random, 2);
                for (int t = 0; t < targetCount; t++) targets.add(sameZones || t == 0 ? first : subset(random, 2));
                var names = new ArrayList<String>(); { var u = new TreeSet<String>(); targets.forEach(u::addAll); names.addAll(u); }
                int n = 3 + random.nextInt(6);
                List<R> rules = new ArrayList<>();
                for (int k = 1; k <= n; k++) rules.add(new R("r" + k, random.nextBoolean() ? "allow" : "deny", side(random, names), side(random, names)));
                var snapshot = rulebase(rules);
                var known = ZoneUniverse.of(targets);
                assertTrue(known.known());
                var withUniverse = analyze(snapshot, known).rules();
                var withoutUniverse = analyze(snapshot, ZoneUniverse.UNKNOWN).rules();
                String context = "seed " + seed + " #" + i + " targets " + targets + " rules " + rules;

                for (int k = 0; k < n; k++) {
                    var rule = rules.get(k);
                    var got = withUniverse.get(rule.id());
                    if (rule.from().equals(List.of(ANY)) || rule.to().equals(List.of(ANY))) lone++;
                    boolean vacuous = !matchesSomething(rule, targets);
                    if (got.coveringRuleId() != null) {
                        // A proven verdict is true for every pair, on every target.
                        var cover = rules.stream().filter(r -> r.id().equals(got.coveringRuleId())).findFirst().orElseThrow();
                        assertTrue(rules.indexOf(cover) < k, context + " " + rule.id() + " named a later rule");
                        assertTrue(covers(cover, rule, targets), context + " " + rule.id() + " proven by " + cover.id() + " with a pair it does not match");
                        assertEquals(cover.action().equals(rule.action()) ? "REDUNDANT" : "CONFLICT", got.shadowStatus(), context + " " + rule.id());
                        if (got.shadowStatus().equals("REDUNDANT")) redundant++; else conflict++;
                    } else if (got.shadowStatus().equals("NOT_SHADOWED")) {
                        notShadowed++;
                        // A clean verdict is true: no single earlier rule covers every pair (checked where every target has the same
                        // zones, i.e. one pair universe; a rule matching no pair on any target is vacuous and left out).
                        if (sameZones && !vacuous)
                            for (int j = 0; j < k; j++) assertFalse(covers(rules.get(j), rule, targets), context + " " + rule.id() + " covered by " + rules.get(j).id());
                    } else {
                        fail(context + " " + rule.id() + " a known universe left a plain universal rule undecided: " + got);
                    }
                    // With every target's zones known and one pair universe, every cover that exists is found.
                    if (sameZones && !vacuous && got.coveringRuleId() == null)
                        for (int j = 0; j < k; j++) assertFalse(covers(rules.get(j), rule, targets), context + " missed cover of " + rule.id());

                    // Former behaviour with an unknown universe: the same verdict as the engine gave before zone sets existed,
                    // and a proven cover is a cover in every world (one target, any superset of the names used, one extra zone).
                    var former = withoutUniverse.get(rule.id());
                    var formerAgain = PolicyHygiene.analyze(snapshot, 90, PolicyHygieneTest.NOW, 250000).rules().get(rule.id());
                    assertEquals(formerAgain, former, context + " " + rule.id());
                    if (former.coveringRuleId() != null) {
                        var cover = rules.stream().filter(r -> r.id().equals(former.coveringRuleId())).findFirst().orElseThrow();
                        assertTrue(rules.indexOf(cover) < k, context);
                        var used = new TreeSet<String>();
                        rules.forEach(r -> { r.from().stream().filter(z -> !z.equals(ANY)).forEach(used::add); r.to().stream().filter(z -> !z.equals(ANY)).forEach(used::add); });
                        var free = new ArrayList<>(ALPHABET); free.removeAll(used); free.add(OUTSIDE);
                        for (int mask = 0; mask < (1 << free.size()); mask++) {
                            var world = new TreeSet<>(used);
                            for (int b = 0; b < free.size(); b++) if ((mask & (1 << b)) != 0) world.add(free.get(b));
                            if (world.isEmpty()) continue;
                            assertTrue(covers(cover, rule, List.of(world)), context + " " + rule.id() + " unknown-universe proof fails in world " + world);
                        }
                        // proof without the universe is a proof with it
                        assertNotNull(got.coveringRuleId(), context + " " + rule.id() + " a known universe removed a proof");
                    }
                    if (former.shadowStatus().equals("UNKNOWN")) unknownVerdict++;
                    if (former.shadowReason() != null && got.shadowReason() == null) newlyDecided++;
                }
                // An unknown universe reached through the real join (stale, not inventoried, no context, no target) is the former analysis.
                int way = random.nextInt(4);
                var unknown = unknownBy(way, targets);
                assertFalse(unknown.known(), context);
                assertEquals(withoutUniverse, analyze(snapshot, unknown).rules(), context + " way " + way);
                unknownWorlds++;
            }
            assertTrue(redundant >= 20 && conflict >= 20 && notShadowed >= 20 && unknownVerdict >= 20,
                "seed " + seed + ": REDUNDANT " + redundant + " CONFLICT " + conflict + " NOT_SHADOWED " + notShadowed + " UNKNOWN " + unknownVerdict);
            assertTrue(newlyDecided >= 20 && lone >= 200, "newly decided " + newlyDecided + " lone-any rules " + lone);
            System.out.println("ZONE ORACLE hygiene seed " + seed + ": REDUNDANT " + redundant + " CONFLICT " + conflict + " NOT_SHADOWED "
                + notShadowed + " UNKNOWN " + unknownVerdict + "; newly decided by the universe " + newlyDecided + "; unknown worlds " + unknownWorlds);
        }
    }
}
