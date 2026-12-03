package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.*;
import java.util.*;
import org.junit.jupiter.api.Test;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;

/**
 * Cisco ASA lookup against an independent brute-force oracle (backlog asa_fortigate_policy_model, P1).
 *
 * <p>Seeded generator: 400 tiny rulebases (four interfaces with fixed security levels, up to one inbound list per
 * interface, an optional outbound list, an optional global list, 1 to 6 ACEs per list over six hosts, /30 networks, one
 * network object-group, three ports of tcp and udp, inactive ACEs, and ACEs the model cannot decide: a time-range
 * (A0-ASA-8), an identity criterion (A0-ASA-16, A0-ASA-16a; with an address literal as source it is ambiguous and the
 * parser leaves the ACE unparsed) and an FQDN group (A0-ASA-13, never resolved)). The oracle
 * below keeps the generated ACEs as plain Java records and shares no code with {@link PolicyLookup}. For every point
 * (every interface pair x source host x destination host x protocol and port) it applies the amendment's rules only:
 * <ul>
 * <li>A0-ASA-1: first matching ACE of a list decides, implicit deny at the end of a list that is bound;</li>
 * <li>A0-ASA-2/3: the ingress "in" list, then the global list, then the implicit deny; the "out" list of the egress
 * interface must allow as well; a denied step decides, otherwise any unknown step makes the verdict UNKNOWN;</li>
 * <li>A0-ASA-4a/4b/4c: with neither an "in" nor a global list, higher to lower level is allowed, every other
 * direction stays UNKNOWN (PO decision record 2026-11-14 item 4);</li>
 * <li>A0-ASA-5: the same interface (the same-security-traffic flags are never generated) and two interfaces of the
 * same level are denied before any access rule;</li>
 * <li>A0-ASA-8 and A0-ASA-16a: an inactive ACE is skipped; a time-range or identity ACE only narrows, so its address
 * and port cells bound it: outside the bound it is passed over, inside it a later match is UNKNOWN; an FQDN cell is
 * dynamic (A0-ASA-13) and bounds nothing.</li>
 * </ul>
 * Not generated: IPv6, NAT, same-security-traffic flags, bridge groups, port ranges, ICMP.
 */
class AsaLookupOracleTest {
    static final int SEEDS = 400;
    static final String[] IFACES = {"outside", "inside", "dmz", "dmz2"};
    static final Map<String, Integer> LEVEL = Map.of("outside", 0, "inside", 100, "dmz", 50, "dmz2", 50);
    static final String[] ACL_IFACES = {"outside", "inside", "dmz"};
    static final int[] PORTS = {22, 80, 443};
    static final String[] PROTOS = {"tcp", "udp"};
    /** At most this share of the points may degrade from a decided oracle verdict to UNKNOWN (none is expected on ASA). */
    static final double MAX_DEGRADED_SHARE = 0.0;

    enum Kind { NONE, TIME, IDENTITY }
    /** {@code mask}: bit i is host 192.0.2.(i+1) of the six-host universe; {@code dynamic}: an unresolved FQDN group. */
    record Addr(String text, int mask, boolean dynamic) {}
    /**
     * {@code unparsed}: an identity ACE whose source is an address literal. A directory name can contain spaces, so a
     * literal right after it is ambiguous and the parser leaves the ACE unparsed: nothing of it bounds its match.
     */
    record Ace(String name, boolean permit, boolean active, String proto, int port, Addr src, Addr dst, Kind kind, boolean unparsed) {
        boolean cannotDecide() { return unparsed || kind != Kind.NONE || src.dynamic() || dst.dynamic(); }
    }
    record Acl(String name, List<Ace> aces) {}
    record Bench(String config, Map<String, Acl> in, Map<String, Acl> out, Acl global) {}
    record Oracle(String verdict, String rule) {}

    private static String host(int index) { return "192.0.2." + (index + 1); }

    // ---------- generator ----------

    private static final class Gen {
        final Random random; final StringBuilder groups = new StringBuilder(), acls = new StringBuilder(), bindings = new StringBuilder();
        int groupCount; boolean fqdnDefined;
        Gen(long seed) { random = new Random(seed * 7919L + 17); }
        boolean chance(double p) { return random.nextDouble() < p; }
        Addr addr(boolean allowFqdn) {
            double roll = random.nextDouble();
            if (allowFqdn && roll < 0.06) {
                if (!fqdnDefined) {
                    groups.append("object network OBJ-FQDN\n fqdn host.example.test\nobject-group network OG-FQDN\n network-object object OBJ-FQDN\n");
                    fqdnDefined = true;
                }
                return new Addr("object-group OG-FQDN", 0, true);
            }
            if (roll < 0.36) return new Addr("any", 63, false);
            if (roll < 0.70) { int h = random.nextInt(6); return new Addr("host " + host(h), 1 << h, false); }
            if (roll < 0.85) return net(random.nextBoolean());
            String name = "OG-" + (++groupCount); int mask = 0; StringBuilder text = new StringBuilder("object-group network " + name + "\n");
            for (int i = 0, n = 1 + random.nextInt(3); i < n; i++) {
                if (chance(0.5)) { int h = random.nextInt(6); mask |= 1 << h; text.append(" network-object host ").append(host(h)).append('\n'); }
                else { Addr net = net(random.nextBoolean()); mask |= net.mask(); text.append(" network-object ").append(net.text()).append('\n'); }
            }
            groups.append(text);
            return new Addr("object-group " + name, mask, false);
        }
        Addr net(boolean upper) {
            // 192.0.2.0/30 covers universe hosts .1-.3 (bits 0-2), 192.0.2.4/30 covers .4-.6 (bits 3-5)
            return upper ? new Addr("192.0.2.4 255.255.255.252", 0b111000, false) : new Addr("192.0.2.0 255.255.255.252", 0b000111, false);
        }
        Acl acl(String name) {
            List<Ace> aces = new ArrayList<>(); int count = 2 + random.nextInt(5);
            for (int i = 1; i <= count; i++) {
                boolean permit = chance(0.55), active = !chance(0.10);
                String proto = chance(0.35) ? "ip" : chance(0.62) ? "tcp" : "udp";
                int port = !proto.equals("ip") && chance(0.7) ? PORTS[random.nextInt(PORTS.length)] : 0;
                Kind kind = proto.equals("ip") ? Kind.NONE : chance(0.08) ? Kind.TIME : chance(0.08) ? Kind.IDENTITY : Kind.NONE;
                Addr src = addr(false), dst = addr(true);
                StringBuilder line = new StringBuilder("access-list " + name + " extended " + (permit ? "permit " : "deny ") + proto + " ");
                if (kind == Kind.IDENTITY) line.append("user-group LAB\\\\Ops ");
                line.append(src.text()).append(' ').append(dst.text());
                if (port != 0) line.append(" eq ").append(port);
                if (kind == Kind.TIME) line.append(" time-range TR-1");
                if (!active) line.append(" inactive");
                acls.append(line).append('\n');
                aces.add(new Ace(name + ":" + i, permit, active, proto, port, src, dst, kind, kind == Kind.IDENTITY && Character.isDigit(src.text().charAt(0))));
            }
            return new Acl(name, aces);
        }
    }

    static Bench generate(long seed) {
        var gen = new Gen(seed); Map<String, Acl> in = new LinkedHashMap<>(), out = new LinkedHashMap<>(); Acl global = null;
        for (String iface : ACL_IFACES) if (gen.chance(0.75)) {
            Acl acl = gen.acl("ACL-IN-" + iface.toUpperCase()); in.put(iface, acl);
            gen.bindings.append("access-group ").append(acl.name()).append(" in interface ").append(iface).append('\n');
        }
        if (gen.chance(0.3)) {
            String iface = IFACES[gen.random.nextInt(IFACES.length)];
            Acl acl = gen.acl("ACL-OUT-" + iface.toUpperCase()); out.put(iface, acl);
            gen.bindings.append("access-group ").append(acl.name()).append(" out interface ").append(iface).append('\n');
        }
        if (gen.chance(0.2)) {
            global = gen.acl("ACL-GLOBAL");
            gen.bindings.append("access-group ACL-GLOBAL global\n");
        }
        return new Bench(gen.groups.toString() + gen.acls + gen.bindings, in, out, global);
    }

    // ---------- oracle (no PolicyLookup code) ----------

    /** One list in stored order: the first match decides, a list that is bound ends in the implicit deny (A0-ASA-1). */
    static Oracle step(List<Ace> aces, int src, int dst, String proto, int port) {
        boolean unknown = false;
        for (Ace ace : aces) {
            if (!ace.active()) continue;
            if (ace.unparsed()) { unknown = true; continue; }   // no bound at all: it may match any point
            boolean service = (ace.proto().equals("ip") || ace.proto().equals(proto)) && (ace.port() == 0 || ace.port() == port);
            boolean from = ace.src().dynamic() || (ace.src().mask() & (1 << src)) != 0;
            boolean to = ace.dst().dynamic() || (ace.dst().mask() & (1 << dst)) != 0;
            if (!(service && from && to)) continue;      // outside its (bounded) cells: passed over, whatever else it requires
            if (ace.cannotDecide()) { unknown = true; continue; }
            return unknown ? new Oracle("UNKNOWN", null) : new Oracle(ace.permit() ? "ALLOWED" : "DENIED", ace.name());
        }
        return unknown ? new Oracle("UNKNOWN", null) : new Oracle("DENIED", null);
    }

    static Oracle oracle(Bench bench, String in, String out, int src, int dst, String proto, int port) {
        if (in.equals(out)) return new Oracle("DENIED", null);                          // A0-ASA-5, same interface
        int levelIn = LEVEL.get(in), levelOut = LEVEL.get(out);
        if (levelIn == levelOut) return new Oracle("DENIED", null);                     // A0-ASA-5, same level
        Acl inbound = bench.in().get(in);
        Oracle first;
        if (inbound == null && bench.global() == null)
            first = levelIn > levelOut ? new Oracle("ALLOWED", null) : new Oracle("UNKNOWN", null);   // A0-ASA-4a / 4b / 4c
        else {
            List<Ace> list = new ArrayList<>();
            if (inbound != null) list.addAll(inbound.aces());
            if (bench.global() != null) list.addAll(bench.global().aces());
            first = step(list, src, dst, proto, port);
        }
        Acl outbound = bench.out().get(out);
        Oracle second = outbound == null ? null : step(outbound.aces(), src, dst, proto, port);
        if (first.verdict().equals("DENIED")) return first;
        if (second != null && second.verdict().equals("DENIED")) return second;
        if (first.verdict().equals("UNKNOWN") || second != null && second.verdict().equals("UNKNOWN")) return new Oracle("UNKNOWN", null);
        return new Oracle("ALLOWED", second == null ? first.rule() : null);
    }

    // ---------- the comparison ----------

    @Test void engineAgreesWithTheBruteForceOracleOverSeededRulebases() {
        Map<String, Integer> byReason = new TreeMap<>(), degraded = new TreeMap<>(), oracleKinds = new TreeMap<>();
        int points = 0, degradedPoints = 0;
        for (long seed = 1; seed <= SEEDS; seed++) {
            Bench bench = generate(seed);
            PolicySnapshot snapshot = AsaPolicyEvaluationTest.asa(bench.config());
            assertTrue(snapshot.failures().isEmpty(), "seed " + seed + ": " + snapshot.failures());
            var prepared = PolicyLookup.prepare(snapshot, 250000, ExpirySkip.NONE);
            for (String in : IFACES) for (String out : IFACES)
                for (int s = 0; s < 6; s++) for (int d = 0; d < 6; d++)
                    for (String proto : PROTOS) for (int port : PORTS) {
                        String where = "seed " + seed + " " + in + "->" + out + " " + host(s) + " " + host(d) + " " + proto + "/" + port;
                        Map<String, Object> body = prepared.evaluate(new PolicyLookup.Query(host(s), host(d), proto + "/" + port, in, out, null, null)).body();
                        String engine = (String) body.get("verdict"), reason = (String) body.get("lookupReason");
                        Oracle expected = oracle(bench, in, out, s, d, proto, port);
                        points++;
                        byReason.merge(engine + " / " + reason, 1, Integer::sum);
                        oracleKinds.merge(expected.verdict(), 1, Integer::sum);
                        assertTrue(PolicyLookup.REASONS.contains(reason), where + ": unnamed reason " + reason);
                        assertTrue(Set.of("ALLOWED", "DENIED", "UNKNOWN").contains(engine), where + ": verdict " + engine);
                        if (expected.verdict().equals("UNKNOWN")) {
                            assertEquals("UNKNOWN", engine, where + ": fail closed, the oracle cannot decide (" + reason + ")");
                            continue;
                        }
                        if (engine.equals("UNKNOWN")) {   // (c) a degradation: only a named reason, and counted
                            degradedPoints++; degraded.merge(reason, 1, Integer::sum);
                            continue;
                        }
                        assertEquals(expected.verdict(), engine, where + ": verdict " + reason);
                        @SuppressWarnings("unchecked") var deciding = (Map<String, Object>) body.get("decidingRule");
                        assertEquals(expected.rule(), deciding == null ? null : deciding.get("name"), where + ": deciding rule");
                    }
        }
        System.out.println("AsaLookupOracleTest points=" + points + " oracle=" + oracleKinds + " engine/reason=" + byReason + " degraded=" + degraded);
        assertTrue(degradedPoints <= MAX_DEGRADED_SHARE * points, "degraded " + degradedPoints + " of " + points + ": " + degraded);
        for (String verdict : List.of("ALLOWED", "DENIED", "UNKNOWN"))
            assertTrue(oracleKinds.getOrDefault(verdict, 0) >= 20, "oracle coverage " + verdict + ": " + oracleKinds);
        for (String key : List.of("ALLOWED / first matching rule", "DENIED / first matching rule", "DENIED / " + PolicyLookup.ASA_IMPLICIT_DENY,
                "ALLOWED / " + PolicyLookup.ASA_LEVEL_ALLOW, "UNKNOWN / " + PolicyLookup.ASA_LEVEL_UNPROVEN, "DENIED / " + PolicyLookup.ASA_SAME_INTRA,
                "DENIED / " + PolicyLookup.ASA_SAME_INTER, "ALLOWED / " + PolicyLookup.ASA_RESULTS, "UNKNOWN / earlier rule could match"))
            assertTrue(byReason.getOrDefault(key, 0) >= 20, "engine coverage " + key + ": " + byReason);
    }

    @Test void theGeneratorIsDeterministic() {
        for (long seed : new long[] {1, 17, 400}) assertEquals(generate(seed).config(), generate(seed).config());
    }
}
