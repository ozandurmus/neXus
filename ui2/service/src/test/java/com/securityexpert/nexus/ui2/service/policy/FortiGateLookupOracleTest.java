package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.*;
import java.util.*;
import org.junit.jupiter.api.Test;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;

/**
 * FortiGate lookup against an independent brute-force oracle (backlog asa_fortigate_policy_model, P1).
 *
 * <p>Seeded generator: 400 tiny rulebases (two interfaces, 2 to 6 policies printed in a non-ascending ID order, six
 * hosts, two /30 networks, an address group with a nested group, tcp and udp services on three ports, a service group,
 * the all-protocol service). The oracle below keeps the generated policies as plain Java records and shares no code with
 * {@link PolicyLookup}. For every point (both interface pairs x source host x destination host x protocol and port) it
 * applies the amendment's rules only:
 * <ul>
 * <li>A0-FG-1/2: policies are checked in the printed (sequence) order, the first match decides, never the lowest ID;</li>
 * <li>A0-FG-3: a packet no policy matches is denied by the implicit deny;</li>
 * <li>A0-FG-5: an absent {@code action} is deny, an absent {@code status} is enable, {@code status disable} skips the
 * policy, an absent {@code schedule} has no default (the time criterion is unknown);</li>
 * <li>A0-FG-4: a {@code *-negate enable} cell, A0-FG-12: a user group, A0-FG-5: a schedule other than {@code always}
 * or none: the policy cannot be evaluated, so a later match is UNKNOWN unless the policy provably cannot match the
 * point (interface placement or a resolved, non-negated cell excludes it);</li>
 * <li>A0-FG-24/25/26: {@code all} covers every address, groups expand (nested too), a service group expands, the
 * {@code L4-ANY} service covers every port; the predefined {@code ALL} service is {@code protocol IP} without a number,
 * unresolved (A0-FG-26), so a policy naming it cannot be evaluated and its service bounds nothing.</li>
 * </ul>
 * Not generated, by design: virtual IPs (A0-FG-18/19/20 are UNKNOWN or code-pinned in {@code FortiGateA0ConformanceTest}),
 * zones and an intrazone allow (A0-FG-10, zone membership is not compared by name), a same-interface lookup,
 * internet-service policies (A0-FG-8), IPv6, source NAT.
 *
 * <p><b>Named limitation, counted:</b> {@link PolicyLookup} gives a FortiGate policy it cannot evaluate no partial bound
 * (an ASA ACE does get one, A0-ASA-16a): every such policy ahead of the match makes the answer UNKNOWN ("earlier rule
 * could match"), even when its interface placement or a resolved cell would exclude the point. The oracle decides those
 * points, the engine fails closed. Such a degradation is accepted only when the oracle passed over an undecidable policy
 * on the way to its decision, is counted, and must stay under {@link #MAX_DEGRADED_SHARE}.
 */
class FortiGateLookupOracleTest {
    static final int SEEDS = 400;
    static final String[] PAIR_IN = {"port1", "port2"}, PAIR_OUT = {"port2", "port1"};
    static final String[] PROTOS = {"tcp", "udp"};
    static final int[] PORTS = {22, 80, 443};
    /** Most of the points the oracle decides that the engine may answer UNKNOWN (the named limitation above). */
    static final double MAX_DEGRADED_SHARE = 0.15;

    static final String OBJECTS = """
            config firewall address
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
                edit "N-LO"
                    set subnet 192.0.2.0 255.255.255.252
                next
                edit "N-HI"
                    set subnet 192.0.2.4 255.255.255.252
                next
            end
            config firewall addrgrp
                edit "G-LO"
                    set member "H1" "H2"
                next
                edit "G-NEST"
                    set member "G-LO" "H6"
                next
            end
            config firewall service custom
                edit "HTTP"
                    set tcp-portrange 80
                next
                edit "UDP-22"
                    set udp-portrange 22
                next
                edit "UDP-80"
                    set udp-portrange 80
                next
                edit "UDP-443"
                    set udp-portrange 443
                next
                edit "L4-ANY"
                    set tcp-portrange 1-65535
                    set udp-portrange 1-65535
                next
            end
            config firewall service group
                edit "WEB"
                    set member "HTTP" "HTTPS"
                next
            end
            config user group
                edit "GRP-OPS"
                next
            end
            """;
    /** Address names with the hosts they cover (bit i = 192.0.2.(i+1)); {@code all} is defined without a subnet (A0-FG-24). */
    static final Map<String, Integer> ADDRESSES = new LinkedHashMap<>();
    /** Service names with the (protocol, port) points they cover: bits 0-2 tcp 22/80/443, bits 3-5 udp 22/80/443. */
    static final Map<String, Integer> SERVICES = new LinkedHashMap<>();
    /** The predefined {@code ALL} service is {@code protocol IP} without a protocol number: unresolved (A0-FG-26), it bounds nothing. */
    static final String UNRESOLVED_SERVICE = "ALL";
    static {
        ADDRESSES.put("all", 63);
        for (int i = 0; i < 6; i++) ADDRESSES.put("H" + (i + 1), 1 << i);
        ADDRESSES.put("N-LO", 0b000111); ADDRESSES.put("N-HI", 0b111000);
        ADDRESSES.put("G-LO", 0b000011); ADDRESSES.put("G-NEST", 0b100011);
        SERVICES.put("L4-ANY", 63); SERVICES.put("ALL", 63); SERVICES.put("SSH", 0b000001); SERVICES.put("HTTP", 0b000010); SERVICES.put("HTTPS", 0b000100);
        SERVICES.put("UDP-22", 0b001000); SERVICES.put("UDP-80", 0b010000); SERVICES.put("UDP-443", 0b100000); SERVICES.put("WEB", 0b000110);
    }

    /** {@code action}: accept, deny or null (absent = deny, A0-FG-5). {@code schedule}: always, null (absent) or WORKHOURS. */
    record Pol(int id, String srcintf, String dstintf, List<String> src, List<String> dst, List<String> service, String action,
            boolean enabled, String schedule, boolean group, boolean srcNeg, boolean dstNeg, boolean svcNeg) {
        boolean unresolvedService() { return service.contains(UNRESOLVED_SERVICE); }
        boolean cannotDecide() { return group || srcNeg || dstNeg || svcNeg || unresolvedService() || !"always".equals(schedule); }
    }
    record Oracle(String verdict, String rule, boolean passedOver) {}

    private static String host(int index) { return "192.0.2." + (index + 1); }
    private static int union(Map<String, Integer> table, List<String> names) { int m = 0; for (String n : names) m |= table.get(n); return m; }

    // ---------- generator ----------

    static List<Pol> generate(long seed) {
        Random random = new Random(seed * 104729L + 31);
        int count = 2 + random.nextInt(5);
        List<Integer> ids = new ArrayList<>(); for (int i = 1; i <= 40; i++) ids.add(i);
        Collections.shuffle(ids, random);
        List<String> addresses = new ArrayList<>(ADDRESSES.keySet()), services = new ArrayList<>(SERVICES.keySet());
        List<Pol> out = new ArrayList<>();
        // One rulebase in four also carries policies the model cannot evaluate; the others are fully decidable (exact match expected).
        boolean mixed = random.nextDouble() < 0.25;
        for (int i = 0; i < count; i++) {
            double roll = random.nextDouble();
            String action = roll < 0.55 ? "accept" : roll < 0.92 ? "deny" : null;
            double schedule = random.nextDouble();
            boolean odd = mixed && random.nextDouble() < 0.4;
            List<String> service = pick(random, services, 0.3);
            if (!odd) service = new ArrayList<>(service.stream().filter(n -> !n.equals(UNRESOLVED_SERVICE)).toList());
            if (service.isEmpty()) service = List.of("L4-ANY");
            out.add(new Pol(ids.get(i), iface(random), iface(random), pick(random, addresses, 0.35), pick(random, addresses, 0.35),
                service, action, random.nextDouble() >= 0.10,
                !odd || schedule < 0.5 ? "always" : schedule < 0.75 ? null : "WORKHOURS", odd && random.nextDouble() < 0.2,
                odd && random.nextDouble() < 0.2, odd && random.nextDouble() < 0.2, odd && random.nextDouble() < 0.2));
        }
        return out;
    }
    private static String iface(Random random) { double r = random.nextDouble(); return r < 0.3 ? "port1" : r < 0.6 ? "port2" : "any"; }
    private static List<String> pick(Random random, List<String> all, double any) {
        if (random.nextDouble() < any) return List.of(all.get(0));      // "all" / "ALL"
        List<String> rest = all.subList(1, all.size()), picked = new ArrayList<>();
        picked.add(rest.get(random.nextInt(rest.size())));
        if (random.nextDouble() < 0.3) { String second = rest.get(random.nextInt(rest.size())); if (!picked.contains(second)) picked.add(second); }
        return picked;
    }

    static String quoted(List<String> names) { StringBuilder s = new StringBuilder(); for (String n : names) s.append(s.length() == 0 ? "" : " ").append('"').append(n).append('"'); return s.toString(); }

    static PolicySnapshot snapshot(List<Pol> policies) {
        StringBuilder text = new StringBuilder();
        for (Pol p : policies) {
            List<String> settings = new ArrayList<>(List.of("srcintf \"" + p.srcintf() + "\"", "dstintf \"" + p.dstintf() + "\"",
                "srcaddr " + quoted(p.src()), "dstaddr " + quoted(p.dst()), "service " + quoted(p.service())));
            if (p.action() != null) settings.add("action " + p.action());
            if (!p.enabled()) settings.add("status disable");
            if (p.schedule() != null) settings.add("schedule \"" + p.schedule() + "\"");
            if (p.group()) settings.add("groups \"GRP-OPS\"");
            if (p.srcNeg()) settings.add("srcaddr-negate enable");
            if (p.dstNeg()) settings.add("dstaddr-negate enable");
            if (p.svcNeg()) settings.add("service-negate enable");
            text.append(FortiGatePolicyEvaluationTest.policy(p.id(), settings.toArray(String[]::new)));
        }
        return FortiGatePolicyEvaluationTest.fgt(OBJECTS, text.toString());
    }

    // ---------- oracle (no PolicyLookup code) ----------

    static Oracle oracle(List<Pol> policies, String in, String out, int src, int dst, String proto, int port) {
        int service = 1 << ((proto.equals("tcp") ? 0 : 3) + (port == 22 ? 0 : port == 80 ? 1 : 2));
        boolean unknown = false, passedOver = false;
        for (Pol p : policies) {
            if (!p.enabled()) continue;
            boolean placement = (p.srcintf().equals("any") || p.srcintf().equals(in)) && (p.dstintf().equals("any") || p.dstintf().equals(out));
            boolean from = (union(ADDRESSES, p.src()) & (1 << src)) != 0, to = (union(ADDRESSES, p.dst()) & (1 << dst)) != 0,
                with = (union(SERVICES, p.service()) & service) != 0;
            if (!p.cannotDecide()) {
                if (!(placement && from && to && with)) continue;
                return unknown ? new Oracle("UNKNOWN", null, passedOver) : new Oracle("accept".equals(p.action()) ? "ALLOWED" : "DENIED", String.valueOf(p.id()), passedOver);
            }
            // a policy that cannot be evaluated: excluded only by the interface placement or by a cell that is not negated
            boolean excluded = !placement || !p.srcNeg() && !from || !p.dstNeg() && !to || !p.svcNeg() && !p.unresolvedService() && !with;
            if (excluded) passedOver = true; else unknown = true;
        }
        return unknown ? new Oracle("UNKNOWN", null, passedOver) : new Oracle("DENIED", null, passedOver);
    }

    // ---------- the comparison ----------

    @Test void engineAgreesWithTheBruteForceOracleOverSeededRulebases() {
        Map<String, Integer> byReason = new TreeMap<>(), degraded = new TreeMap<>(), oracleKinds = new TreeMap<>();
        int points = 0, degradedPoints = 0, nonAscending = 0;
        for (long seed = 1; seed <= SEEDS; seed++) {
            List<Pol> policies = generate(seed);
            PolicySnapshot snapshot = snapshot(policies);
            assertTrue(snapshot.failures().isEmpty(), "seed " + seed + ": " + snapshot.failures());
            for (int i = 1; i < policies.size(); i++) if (policies.get(i).id() < policies.get(i - 1).id()) { nonAscending++; break; }
            var prepared = PolicyLookup.prepare(snapshot, 250000, ExpirySkip.NONE);
            for (int pair = 0; pair < 2; pair++)
                for (int s = 0; s < 6; s++) for (int d = 0; d < 6; d++)
                    for (String proto : PROTOS) for (int port : PORTS) {
                        String in = PAIR_IN[pair], out = PAIR_OUT[pair];
                        String where = "seed " + seed + " " + in + "->" + out + " " + host(s) + " " + host(d) + " " + proto + "/" + port;
                        Map<String, Object> body = prepared.evaluate(new PolicyLookup.Query(host(s), host(d), proto + "/" + port, in, out, null, null)).body();
                        String engine = (String) body.get("verdict"), reason = (String) body.get("lookupReason");
                        Oracle expected = oracle(policies, in, out, s, d, proto, port);
                        points++;
                        byReason.merge(engine + " / " + reason, 1, Integer::sum);
                        oracleKinds.merge(expected.verdict(), 1, Integer::sum);
                        assertTrue(PolicyLookup.REASONS.contains(reason), where + ": unnamed reason " + reason);
                        assertTrue(Set.of("ALLOWED", "DENIED", "UNKNOWN").contains(engine), where + ": verdict " + engine);
                        if (expected.verdict().equals("UNKNOWN")) {
                            assertEquals("UNKNOWN", engine, where + ": fail closed, the oracle cannot decide (" + reason + ")");
                            continue;
                        }
                        if (engine.equals("UNKNOWN")) {   // (c) the named limitation, only where the oracle passed over an undecidable policy
                            assertTrue(expected.passedOver(), where + ": UNKNOWN (" + reason + ") with no undecidable policy in the way");
                            assertEquals("earlier rule could match", reason, where);
                            degradedPoints++; degraded.merge(reason, 1, Integer::sum);
                            continue;
                        }
                        assertEquals(expected.verdict(), engine, where + ": verdict " + reason);
                        @SuppressWarnings("unchecked") var deciding = (Map<String, Object>) body.get("decidingRule");
                        assertEquals(expected.rule(), deciding == null ? null : deciding.get("name"), where + ": deciding rule");
                        assertEquals(expected.rule() == null ? PolicyLookup.FGT_IMPLICIT_DENY : "first matching rule", reason, where + ": reason");
                    }
        }
        System.out.println("FortiGateLookupOracleTest points=" + points + " oracle=" + oracleKinds + " engine/reason=" + byReason
            + " degraded=" + degraded + " (" + degradedPoints + " of " + points + ") rulebases with a non-ascending ID order=" + nonAscending);
        assertTrue(degradedPoints <= MAX_DEGRADED_SHARE * points, "degraded " + degradedPoints + " of " + points + ": " + degraded);
        assertTrue(nonAscending >= 100, "A0-FG-1: rulebases with a non-ascending ID order: " + nonAscending);
        for (String verdict : List.of("ALLOWED", "DENIED", "UNKNOWN"))
            assertTrue(oracleKinds.getOrDefault(verdict, 0) >= 20, "oracle coverage " + verdict + ": " + oracleKinds);
        for (String key : List.of("ALLOWED / first matching rule", "DENIED / first matching rule", "DENIED / " + PolicyLookup.FGT_IMPLICIT_DENY,
                "UNKNOWN / earlier rule could match"))
            assertTrue(byReason.getOrDefault(key, 0) >= 20, "engine coverage " + key + ": " + byReason);
        assertTrue(degraded.getOrDefault("earlier rule could match", 0) >= 20, "the named limitation is exercised: " + degraded);
    }

    @Test void theGeneratorIsDeterministic() {
        for (long seed : new long[] {1, 17, 400}) assertEquals(generate(seed), generate(seed));
    }
}
