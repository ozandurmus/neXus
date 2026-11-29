package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.*;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import java.time.Instant;
import java.util.*;
import org.junit.jupiter.api.Test;

/**
 * Brute-force oracle for the Cisco ASA and FortiGate shadow verdicts of {@link PolicyHygiene}, over seeded generated rule
 * tables (300 per vendor): the engine is run on the mapped snapshot and every rule's verdict is compared with an
 * enumeration of a tiny packet universe that shares no code with {@code PolicyHygiene} or {@code PolicyNormalization}.
 * Frozen semantics: {@code PATH_ANALYSIS_VENDOR_SEMANTICS_AMENDMENT_2026_11_14_ASA_FORTIGATE.md} A0-ASA-1 (an ACL is
 * walked top-down, one list), A0-ASA-8 (inactive disables an ACE; a time-range makes it UNKNOWN), A0-ASA-16a (a user,
 * user-group or security-group criterion only narrows: the ACE is never a full match), A0-FG-1 (sequence order of the
 * stored table, not policy id order), A0-FG-3 (implicit deny, not a rule), A0-FG-4 (a negate flag complements its cell),
 * A0-FG-5 (absent action is deny; status defaults to enabled; schedule has no default), A0-FG-12 (schedule, users and
 * groups leave the policy UNKNOWN). Left out of the generator on purpose: a VIP, a zone, an SD-WAN zone, the same-interface
 * case (A0-FG-9/11/18/19/20 are pinned elsewhere), and ASA global or outbound lists.
 *
 * <h3>The definition the oracle implements (read from {@code PolicyHygiene})</h3>
 * A rule is REDUNDANT when ONE earlier enabled, fully resolved rule of the same list matches every packet the rule
 * matches and has the same action, and CONFLICT when that single rule has the other action; the covering rule is the
 * earliest such rule. It is a single-rule cover, not a union: a rule whose packets are only jointly covered by several
 * earlier rules is NOT_SHADOWED (the union case belongs to the insight engine, PolicyUnionCover); this test counts those
 * ("union only") and does not claim them as hygiene findings. A rule with a criterion the model cannot evaluate (time
 * range, identity, schedule, user group) or a negated service is itself UNKNOWN and never covers; it is a partial prior
 * for later rules: it can only narrow what it matches, so a later rule that may share a packet with the dimensions it
 * resolves is UNKNOWN "earlier rule has unsupported constraints", and one that provably shares none is released.
 *
 * <h3>Assertions per rule</h3>
 * (a) SOUNDNESS: REDUNDANT/CONFLICT only with a covering rule that is earlier, enabled, decidable, matches a superset of
 * the rule's packets in the enumeration, and has the stated effect; (b) a decidable rule with an undecidable earlier
 * rule that may cover it (upper bound holds every packet of the rule) and no single cover is UNKNOWN, never NOT_SHADOWED; (c) where every earlier enabled rule
 * is decidable, the verdict equals the oracle's exactly, and the covering rule is the earliest one; a rule with its own
 * unevaluable criterion is UNKNOWN with a listed reason; (d) every verdict kind is reached at least 20 times per vendor.
 * Automated validation only; the fixtures are synthetic (documentation addresses).
 */
class AsaFortiGateHygieneShadowOracleTest {
    static final Instant NOW = Instant.parse("2026-11-29T12:00:00Z");
    static final int TABLES = 300;
    /**
     * Address points 0..7 are 192.0.2.0 .. 192.0.2.7, 8 is every other IPv4 address, 9 is IPv6 (the engine resolves no IPv6
     * object, so a negated cell holds it: A0-N1, which A0-FG-4 adopts; a FortiGate {@code all} is the IPv4 object 0.0.0.0/0
     * and does not, so an {@code all} rule never covers a rule with a negated address cell: conservative, never a false
     * cover). Service points: tcp 22/80/443/other, udp 22/80/443/other, other protocol.
     */
    static final int ADDRESSES = 10, SERVICES = 9, IPV6 = 9;
    static final Set<Integer> ALL_IPV4 = range(0, 8), ALL_ADDRESSES = range(0, 9), ALL_SERVICES = range(0, 8);

    /** One generated cell value: its text per vendor and the universe points it names. */
    record Opt(String asa, String asaTail, String fgt, Set<Integer> points, int weight) {}
    /** A cell as written on a rule: the option and the negate flag (FortiGate only). */
    record Cell(Opt opt, boolean negated) {
        boolean holds(int point) { return point == IPV6 && negated || !(point == IPV6) && negated != opt.points().contains(point); }
    }
    /**
     * A generated rule. {@code unknownCriterion}: a time range, identity, schedule or user group the model cannot evaluate;
     * it only narrows, so {@code src/dst/svc} stay the upper bound of what the rule matches.
     */
    record Gen(boolean enabled, boolean permit, Cell src, Cell dst, Cell svc, boolean unknownCriterion, boolean explicitAction) {
        boolean decidable() { return !unknownCriterion && !svc.negated(); }
        boolean matches(int s, int d, int v) { return src.holds(s) && dst.holds(d) && svc.holds(v); }
    }

    static Set<Integer> range(int from, int to) { var out = new TreeSet<Integer>(); for (int i = from; i <= to; i++) out.add(i); return out; }
    static Set<Integer> of(Integer... values) { return new TreeSet<>(Arrays.asList(values)); }

    // ---- the option universe --------------------------------------------------------------------------------------

    static final List<Opt> ASA_ADDRESSES = new ArrayList<>(), FGT_ADDRESSES = new ArrayList<>();
    static {
        ASA_ADDRESSES.add(new Opt("any", null, null, ALL_ADDRESSES, 14)); // ASA any holds every point
        FGT_ADDRESSES.add(new Opt(null, null, "all", ALL_IPV4, 14));      // FortiGate all is the IPv4 object 0.0.0.0/0
        for (List<Opt> list : List.of(ASA_ADDRESSES, FGT_ADDRESSES)) {
            for (int h = 0; h < 8; h++) list.add(new Opt("host 192.0.2." + h, null, "H" + h, of(h), 4));
            list.add(new Opt("192.0.2.0 255.255.255.252", null, "NET-A", range(0, 3), 7));
            list.add(new Opt("192.0.2.4 255.255.255.252", null, "NET-B", range(4, 7), 7));
            list.add(new Opt("object-group GRP-A", null, "GRP-A", of(1, 4, 5, 6, 7), 8));
        }
    }
    static final int[] PORTS = {22, 80, 443};
    static final List<Opt> ASA_SERVICES = new ArrayList<>(), FGT_SERVICES = new ArrayList<>();
    static {
        ASA_SERVICES.add(new Opt("ip", null, null, ALL_SERVICES, 8));
        ASA_SERVICES.add(new Opt("tcp", null, null, range(0, 3), 6));
        ASA_SERVICES.add(new Opt("udp", null, null, range(4, 7), 4));
        FGT_SERVICES.add(new Opt(null, null, "SVC-ANY", ALL_SERVICES, 8));
        FGT_SERVICES.add(new Opt(null, null, "SVC-TCP", range(0, 3), 6));
        FGT_SERVICES.add(new Opt(null, null, "SVC-UDP", range(4, 7), 4));
        for (int i = 0; i < 3; i++) {
            ASA_SERVICES.add(new Opt("tcp", "eq " + PORTS[i], null, of(i), 5));
            ASA_SERVICES.add(new Opt("udp", "eq " + PORTS[i], null, of(4 + i), 3));
            FGT_SERVICES.add(new Opt(null, null, "SVC-T" + PORTS[i], of(i), 5));
            FGT_SERVICES.add(new Opt(null, null, "SVC-U" + PORTS[i], of(4 + i), 3));
        }
        FGT_SERVICES.add(new Opt(null, null, "SVC-GRP-WEB", of(1, 2), 3));
        FGT_SERVICES.add(new Opt(null, null, "SVC-GRP-MIX", of(0, 4), 3));
    }

    static Opt pick(Random random, List<Opt> options) {
        int total = options.stream().mapToInt(Opt::weight).sum(), at = random.nextInt(total);
        for (Opt option : options) { at -= option.weight(); if (at < 0) return option; }
        throw new IllegalStateException();
    }

    static String describe(List<Gen> rules, boolean fgt) {
        StringBuilder out = new StringBuilder();
        for (int i = 0; i < rules.size(); i++) {
            Gen r = rules.get(i);
            out.append("\n  ").append(i).append(r.enabled() ? " " : " (off) ").append(r.permit() ? "permit " : "deny ")
                .append(r.src().negated() ? "!" : "").append(fgt ? r.src().opt().fgt() : r.src().opt().asa()).append(" -> ")
                .append(r.dst().negated() ? "!" : "").append(fgt ? r.dst().opt().fgt() : r.dst().opt().asa()).append(' ')
                .append(r.svc().negated() ? "!" : "").append(fgt ? r.svc().opt().fgt() : r.svc().opt().asa() + " " + r.svc().opt().asaTail())
                .append(r.unknownCriterion() ? " [unknown criterion]" : "");
        }
        return out.toString();
    }

    static List<Gen> table(Random random, boolean fgt) {
        int size = 3 + random.nextInt(10);
        List<Gen> rules = new ArrayList<>();
        for (int i = 0; i < size; i++) {
            var addresses = fgt ? FGT_ADDRESSES : ASA_ADDRESSES; var src = pick(random, addresses); var dst = pick(random, addresses); var svc = pick(random, fgt ? FGT_SERVICES : ASA_SERVICES);
            // A0-FG-4: a negate flag complements its cell. A negated "all" matches nothing and is not generated.
            boolean negSrc = fgt && !src.points().equals(ALL_IPV4) && random.nextInt(100) < 12;
            boolean negDst = fgt && !dst.points().equals(ALL_IPV4) && random.nextInt(100) < 12;
            boolean negSvc = fgt && !svc.points().equals(ALL_SERVICES) && random.nextInt(100) < 9;
            boolean unknown = random.nextInt(100) < (fgt ? 12 : 12);
            boolean enabled = random.nextInt(100) >= 10;
            rules.add(new Gen(enabled, random.nextBoolean(), new Cell(src, negSrc), new Cell(dst, negDst), new Cell(svc, negSvc), unknown, random.nextBoolean()));
        }
        return rules;
    }

    // ---- text ---------------------------------------------------------------------------------------------------

    static PolicySnapshot asaSnapshot(List<Gen> rules, Random random) {
        StringBuilder text = new StringBuilder("""
                object-group network GRP-A
                 network-object host 192.0.2.1
                 network-object 192.0.2.4 255.255.255.252
                """);
        for (Gen rule : rules) {
            text.append("access-list ACL-OUT extended ").append(rule.permit() ? "permit " : "deny ").append(rule.svc().opt().asa());
            boolean identity = rule.unknownCriterion() && random.nextBoolean();
            if (identity) text.append(" user-group LAB\\\\Ops");
            text.append(' ').append(rule.src().opt().asa()).append(' ').append(rule.dst().opt().asa());
            if (rule.svc().opt().asaTail() != null) text.append(' ').append(rule.svc().opt().asaTail());
            if (rule.unknownCriterion() && !identity) text.append(" time-range TR-1");
            if (!rule.enabled()) text.append(" inactive");
            text.append('\n');
        }
        text.append("access-group ACL-OUT in interface outside\n");
        return AsaPolicyEvaluationTest.asa(text.toString());
    }

    static final String FGT_OBJECTS = """
            config firewall address
                edit "H0"
                    set subnet 192.0.2.0 255.255.255.255
                next
                edit "H1"
                    set subnet 192.0.2.1 255.255.255.255
                next
                edit "H2"
                    set subnet 192.0.2.2 255.255.255.255
                next
                edit "H3"
                    set subnet 192.0.2.3 255.255.255.255
                next
                edit "H4"
                    set subnet 192.0.2.4 255.255.255.255
                next
                edit "H5"
                    set subnet 192.0.2.5 255.255.255.255
                next
                edit "H6"
                    set subnet 192.0.2.6 255.255.255.255
                next
                edit "H7"
                    set subnet 192.0.2.7 255.255.255.255
                next
                edit "NET-A"
                    set subnet 192.0.2.0 255.255.255.252
                next
                edit "NET-B"
                    set subnet 192.0.2.4 255.255.255.252
                next
            end
            config firewall addrgrp
                edit "GRP-A"
                    set member "H1" "NET-B"
                next
            end
            config firewall service custom
                edit "SVC-ANY"
                    set protocol ALL
                next
                edit "SVC-TCP"
                    set tcp-portrange 1-65535
                next
                edit "SVC-UDP"
                    set udp-portrange 1-65535
                next
                edit "SVC-T22"
                    set tcp-portrange 22
                next
                edit "SVC-T80"
                    set tcp-portrange 80
                next
                edit "SVC-T443"
                    set tcp-portrange 443
                next
                edit "SVC-U22"
                    set udp-portrange 22
                next
                edit "SVC-U80"
                    set udp-portrange 80
                next
                edit "SVC-U443"
                    set udp-portrange 443
                next
            end
            config firewall service group
                edit "SVC-GRP-WEB"
                    set member "SVC-T80" "SVC-T443"
                next
                edit "SVC-GRP-MIX"
                    set member "SVC-T22" "SVC-U22"
                next
            end
            config user group
                edit "GRP-OPS"
                next
            end
            """;

    static PolicySnapshot fgtSnapshot(List<Gen> rules, Random random) {
        // Policy ids in no particular order: the stored sequence is the order (A0-FG-1).
        List<Integer> ids = new ArrayList<>(); for (int i = 1; i <= rules.size(); i++) ids.add(i * 10);
        Collections.shuffle(ids, random);
        StringBuilder policies = new StringBuilder();
        for (int i = 0; i < rules.size(); i++) {
            Gen rule = rules.get(i);
            List<String> settings = new ArrayList<>(List.of("srcintf \"port1\"", "dstintf \"port2\""));
            settings.add("srcaddr \"" + rule.src().opt().fgt() + "\""); if (rule.src().negated()) settings.add("srcaddr-negate enable");
            settings.add("dstaddr \"" + rule.dst().opt().fgt() + "\""); if (rule.dst().negated()) settings.add("dstaddr-negate enable");
            settings.add("service \"" + rule.svc().opt().fgt() + "\""); if (rule.svc().negated()) settings.add("service-negate enable");
            boolean viaGroup = rule.unknownCriterion() && random.nextBoolean();
            settings.add("schedule \"" + (rule.unknownCriterion() && !viaGroup ? "WORKHOURS" : "always") + "\"");
            if (viaGroup) settings.add("groups \"GRP-OPS\"");
            // A0-FG-5: an absent action is deny.
            if (rule.permit()) settings.add("action accept"); else if (rule.explicitAction()) settings.add("action deny");
            if (!rule.enabled()) settings.add("status disable");
            policies.append(FortiGatePolicyEvaluationTest.policy(ids.get(i), settings.toArray(String[]::new)));
        }
        return FortiGatePolicyEvaluationTest.fgt(FGT_OBJECTS, policies.toString());
    }

    // ---- the oracle ---------------------------------------------------------------------------------------------

    /** Every universe point (source, destination, service) the rule's cells name; unknown criteria are not applied (upper bound). */
    static Set<Integer> points(Gen rule) {
        var out = new TreeSet<Integer>();
        for (int s = 0; s < ADDRESSES; s++) for (int d = 0; d < ADDRESSES; d++) for (int v = 0; v < SERVICES; v++)
            if (rule.matches(s, d, v)) out.add((s * ADDRESSES + d) * SERVICES + v);
        return out;
    }

    /** The oracle's answer for one rule: kind, the earliest single cover (index) when there is one, and the facts the assertions use. */
    record Answer(String kind, int cover, boolean allPriorsDecidable, boolean undecidedMayCover, boolean unionOnly) {}

    static Answer oracle(List<Gen> rules, int index) {
        Gen rule = rules.get(index);
        var mine = points(rule);
        boolean allDecidable = true, mayBeCovered = false;
        int cover = -1; var union = new TreeSet<Integer>();
        for (int j = 0; j < index; j++) {
            Gen prior = rules.get(j);
            if (!prior.enabled()) continue; // inactive / status disable: skipped (A0-ASA-8, A0-FG-5)
            var theirs = points(prior);
            if (!prior.decidable()) {
                allDecidable = false;
                if (theirs.containsAll(mine)) mayBeCovered = true; // the unevaluable criterion could still hold for every packet of the rule
                continue;
            }
            union.addAll(theirs);
            if (cover < 0 && theirs.containsAll(mine) && rule.decidable()) cover = j;
        }
        if (!rule.decidable()) return new Answer("OWN_UNKNOWN", -1, allDecidable, mayBeCovered, false);
        if (cover >= 0) return new Answer(rules.get(cover).permit() == rule.permit() ? "REDUNDANT" : "CONFLICT", cover, allDecidable, mayBeCovered, false);
        boolean unionOnly = union.containsAll(mine);
        if (mayBeCovered) return new Answer("UNKNOWN", -1, allDecidable, true, unionOnly);
        return new Answer("NOT_SHADOWED", -1, allDecidable, false, unionOnly);
    }

    // ---- the test -----------------------------------------------------------------------------------------------

    @Test void asaShadowVerdictsAreSoundAndExactOverGeneratedAccessLists() { run("ASA", false, 710_000L); }
    @Test void fortiGateShadowVerdictsAreSoundAndExactOverGeneratedPolicyTables() { run("FGT", true, 820_000L); }

    private void run(String vendor, boolean fgt, long seedBase) {
        Map<String, Integer> seen = new TreeMap<>(); int rulesChecked = 0, unionOnly = 0, releasedByDisjointPrior = 0, keptUnknown = 0, exact = 0;
        for (int t = 0; t < TABLES; t++) {
            long seed = seedBase + t; var random = new Random(seed);
            var rules = table(random, fgt);
            var snapshot = fgt ? fgtSnapshot(rules, random) : asaSnapshot(rules, random);
            String context = vendor + " seed " + seed;
            assertTrue(snapshot.failures().isEmpty(), context + " " + snapshot.failures());
            var section = snapshot.sections().get(0);
            assertEquals(rules.size(), section.rules().size(), context);
            var result = PolicyHygiene.analyze(snapshot, 90, NOW, PolicyHygiene.TOTAL_WORK);
            assertFalse(result.budgetReached(), context);
            Map<String, Integer> indexOf = new HashMap<>();
            for (int i = 0; i < rules.size(); i++) indexOf.put(section.rules().get(i).id(), i);
            for (int i = 0; i < rules.size(); i++) {
                var actual = result.rules().get(section.rules().get(i).id());
                var want = oracle(rules, i); var rule = rules.get(i);
                String where = context + " rule " + i + " " + want.kind() + " got " + actual.shadowStatus() + "/" + actual.shadowReason() + describe(rules, fgt);
                String status = actual.shadowStatus(), reason = actual.shadowReason();
                seen.merge(status + (reason == null ? "" : " / " + reason), 1, Integer::sum);
                rulesChecked++;
                assertTrue(List.of("NOT_SHADOWED", "REDUNDANT", "CONFLICT", "UNKNOWN").contains(status), where);
                if (status.equals("UNKNOWN")) {
                    assertNotNull(reason, where);
                    assertTrue(PolicyHygiene.REASONS.contains(reason), where); // a listed reason, never a bare UNKNOWN
                } else assertNull(reason, where);

                // (a) soundness of a cover: an earlier, enabled, decidable rule of the stated effect that matches every packet of this one.
                if (status.equals("REDUNDANT") || status.equals("CONFLICT")) {
                    assertTrue(rule.decidable(), where + " an undecidable rule is never reported covered");
                    Integer coverIndex = indexOf.get(actual.coveringRuleId());
                    assertNotNull(coverIndex, where);
                    assertTrue(coverIndex < i, where + " covering rule must be earlier");
                    Gen cover = rules.get(coverIndex);
                    assertTrue(cover.enabled() && cover.decidable(), where + " covering rule must be enabled and decidable");
                    assertTrue(points(cover).containsAll(points(rule)), where + " covering rule must match every packet of this rule");
                    assertEquals(cover.permit() == rule.permit() ? "REDUNDANT" : "CONFLICT", status, where);
                }
                // (a)/(b) a clean verdict only where no undecidable earlier rule may share a packet.
                if (status.equals("NOT_SHADOWED")) {
                    assertTrue(rule.decidable(), where);
                    assertFalse(want.undecidedMayCover(), where + " an undecided earlier rule may cover it");
                    assertEquals(-1, want.cover(), where + " a single earlier rule covers it");
                }
                // (c) exactness
                switch (want.kind()) {
                    case "OWN_UNKNOWN" -> assertEquals("UNKNOWN", status, where);
                    case "REDUNDANT", "CONFLICT" -> {
                        assertEquals(want.kind(), status, where);
                        assertEquals(section.rules().get(want.cover()).id(), actual.coveringRuleId(), where + " earliest covering rule");
                        exact++;
                    }
                    case "UNKNOWN" -> assertEquals("UNKNOWN", status, where); // (b)
                    case "NOT_SHADOWED" -> {
                        if (want.allPriorsDecidable()) { assertEquals("NOT_SHADOWED", status, where); exact++; }
                        else if (status.equals("NOT_SHADOWED")) releasedByDisjointPrior++;
                        else { assertEquals(PolicyHygiene.EARLIER_UNSUPPORTED, reason, where); keptUnknown++; }
                        if (want.unionOnly() && status.equals("NOT_SHADOWED")) unionOnly++;
                    }
                    default -> fail(where);
                }
                if (want.kind().equals("UNKNOWN")) assertEquals(PolicyHygiene.EARLIER_UNSUPPORTED, reason, where);
            }
        }
        System.out.println("ORACLE " + vendor + " " + TABLES + " tables, " + rulesChecked + " rules, " + exact + " exact: " + seen
            + "; union-only NOT_SHADOWED " + unionOnly + ", released past a disjoint undecided prior " + releasedByDisjointPrior + ", kept UNKNOWN " + keptUnknown);
        // (d) the generator reaches every verdict kind
        assertTrue(seen.getOrDefault("NOT_SHADOWED", 0) >= 20, seen.toString());
        assertTrue(seen.getOrDefault("REDUNDANT", 0) >= 20, seen.toString());
        assertTrue(seen.getOrDefault("CONFLICT", 0) >= 20, seen.toString());
        assertTrue(seen.getOrDefault("UNKNOWN / " + PolicyHygiene.EARLIER_UNSUPPORTED, 0) >= 20, seen.toString());
        assertTrue(seen.keySet().stream().filter(k -> k.startsWith("UNKNOWN / ") && !k.equals("UNKNOWN / " + PolicyHygiene.EARLIER_UNSUPPORTED)).mapToInt(seen::get).sum() >= 20, seen.toString());
        assertTrue(unionOnly >= 1, "the single-rule definition is exercised: a union-only rule is NOT_SHADOWED, not covered");
        assertTrue(releasedByDisjointPrior >= 20 && keptUnknown >= 20, "released " + releasedByDisjointPrior + " kept " + keptUnknown);
    }
}
