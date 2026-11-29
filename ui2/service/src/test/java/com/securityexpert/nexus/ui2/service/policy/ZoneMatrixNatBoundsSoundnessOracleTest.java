package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Cell;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Metadata;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.PolicyObject;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Section;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Target;
import com.securityexpert.nexus.ui2.service.policy.ZoneMatrixPolicyBridge.IpRange;
import com.securityexpert.nexus.ui2.service.policy.ZoneMatrixPolicyBridge.NatRuleBound;
import com.securityexpert.nexus.ui2.service.policy.ZoneMatrixPolicyBridge.PortRange;
import java.util.ArrayList;
import java.util.BitSet;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import org.junit.jupiter.api.Test;

/**
 * Seeded soundness oracle for the zone matrix NAT rule bounds ({@link ZoneMatrixNatBounds#extractNatRules}, NAT dual
 * view, {@code docs/design/ZONE_MATRIX_CONTRACT.md} section 5.6, acceptance {@code ZM-14}). Stored snapshots only.
 *
 * <p><b>Property.</b> A bound over-approximates: the original-destination range is never narrower than the IPv4
 * addresses the rule really matches, and any doubt (missing object, group cycle, empty group, dynamic object, access
 * role, FQDN, IPv6 in a translation, unsupported Palo Alto NAT type, dynamic translated destination, unknown enabled
 * flag, a translation that is not static or hide) sets {@code unresolved = true} with no translation claimed, so a rule
 * can never be COMPLIANT on a translation the bound does not know (section 5.6, {@code ZM-14}).</p>
 *
 * <p><b>Reference.</b> Written here from the contract and the task text, not from the bridge: the generator keeps an
 * abstract model (objects, groups, rules); the reference computes, from that model alone, the set of IPv4 probe
 * addresses a cell can match (a {@link BitSet} over a small synthetic universe: all of RFC 5737 192.0.2.0/24,
 * 198.51.100.0/24, 203.0.113.0/24 plus a few probes outside them, among them both ends of the IPv4 space) and whether
 * the cell is in doubt. It never calls {@code ZoneMatrixPolicyBridge} or {@code PolicyNormalization} resolution. The
 * snapshot handed to the code is rendered from the same model. The reference therefore knows the order of bounds, which
 * rule each one belongs to and what each side may and must claim.</p>
 *
 * <p><b>Checks per bound</b> (all names carry seed, case and rule): (1) coverage of the original destination, and of
 * the translated destination when resolved; (2) a certain doubt gives {@code unresolved} with no translated range, a
 * doubt about the original destination gives exactly the whole IPv4 range; (3) disabled rules, a lone CP "Original"
 * translation and PAN no-nat give no bound, count and order follow the rule order and the phases pre, local, post;
 * (4) a bound carries the id and number of its own rule only; (5) two runs are equal and the input snapshot is not
 * changed; (6) nothing is thrown. Beyond soundness, a resolved bound is also exact over the universe (no widening) and
 * a case the reference calls clean is never fail-closed.</p>
 *
 * <p><b>By design, documented here and not asserted as a gap.</b> (a) For a resolved bound
 * {@code explicitTranslatedDest} equals {@code translatedDest}: the two lists differ only for {@code any}, dynamic and
 * FQDN objects, and each of those makes the translation unresolved. (b) The reverse bound of a Palo Alto bi-directional
 * static source NAT always has {@code serviceAny = true} (every service reaches the translated source). (c) A negated
 * cell with an IPv6 member, or whose complement is empty, may fail closed (unresolved) or resolve; both are sound, so
 * the oracle accepts either and checks coverage for both. (d) The bound is an IPv4 bound; see
 * {@link #OBSERVED_ipv6OnlyOriginalDestinationGivesAnEmptyIpv4Bound()}.</p>
 */
class ZoneMatrixNatBoundsSoundnessOracleTest {
    private static final long[] SEEDS = {20261129L, 424242L, 7L};
    private static final int CASES_PER_SEED = 400;
    private static final long IPV4_MAX = 0xFFFF_FFFFL;

    // ---------------------------------------------------------------- probe universe

    private static final long[] BLOCKS = {ip(192, 0, 2, 0), ip(198, 51, 100, 0), ip(203, 0, 113, 0)};
    private static final long[] PROBES;
    private static final Map<Long, Integer> PROBE_INDEX = new HashMap<>();

    static {
        List<Long> p = new ArrayList<>();
        for (long block : BLOCKS) for (int i = 0; i < 256; i++) p.add(block + i);
        // outside the blocks: both ends of the space, private space, and the neighbours of each block
        for (long outside : new long[] {0L, IPV4_MAX, ip(10, 0, 0, 1), ip(172, 16, 0, 1), ip(192, 0, 1, 255),
                ip(192, 0, 3, 0), ip(198, 51, 99, 255), ip(198, 51, 101, 0), ip(203, 0, 112, 255), ip(203, 0, 114, 0)}) {
            p.add(outside);
        }
        PROBES = new long[p.size()];
        for (int i = 0; i < PROBES.length; i++) {
            PROBES[i] = p.get(i);
            PROBE_INDEX.put(PROBES[i], i);
        }
    }

    private static long ip(int a, int b, int c, int d) {
        return ((long) a << 24) | ((long) b << 16) | ((long) c << 8) | d;
    }

    private static String dotted(long v) {
        return ((v >> 24) & 255) + "." + ((v >> 16) & 255) + "." + ((v >> 8) & 255) + "." + (v & 255);
    }

    private static BitSet all() {
        BitSet s = new BitSet(PROBES.length);
        s.set(0, PROBES.length);
        return s;
    }

    private static BitSet inRange(long lo, long hi) {
        BitSet s = new BitSet(PROBES.length);
        for (int i = 0; i < PROBES.length; i++) if (PROBES[i] >= lo && PROBES[i] <= hi) s.set(i);
        return s;
    }

    private static BitSet complement(BitSet s) {
        BitSet c = all();
        c.andNot(s);
        return c;
    }

    // ---------------------------------------------------------------- abstract model

    enum Kind {
        HOST, NET, RANGE, NET_CP, RANGE_CP, EDGE, NET0, MIXED, V6, ANY, DYNAMIC, ROLE, FQDN, EMPTY_GROUP, DYN_GROUP,
        UNRESOLVED_STATUS, CYCLE_STATUS, GROUP, ORIGINAL
    }

    /** One address object of the abstract model; {@code lo..hi} is its IPv4 interval, {@code members} a group's refs. */
    record ObjM(String id, Kind kind, long lo, long hi, List<String> members) {}

    /** One NAT rule of the abstract model. {@code extras} is rendered verbatim. */
    record RuleM(String id, int number, Boolean enabled, String action, List<String> dst, boolean dstNeg,
            List<String> src, boolean srcNeg, String svc, Map<String, List<String>> extras) {}

    record SecM(String name, String source, List<RuleM> rules) {}

    record CaseM(String vendor, Map<String, ObjM> objects, List<SecM> sections) {}

    private static final String SVC_ANY = "obj-any", SVC_HTTPS = "https", SVC_MISSING = "no-such-service";

    // ---------------------------------------------------------------- rendering (model -> snapshot)

    private static PolicySnapshot render(CaseM c) {
        Map<String, PolicyObject> objects = new LinkedHashMap<>();
        objects.put(SVC_ANY, new PolicyObject(SVC_ANY, "ANY", "any", List.of(), List.of("any"), "RESOLVED"));
        objects.put(SVC_HTTPS, new PolicyObject(SVC_HTTPS, "HTTPS", "service-tcp", List.of(),
                List.of("protocol: tcp", "port: 443"), "RESOLVED"));
        for (ObjM o : c.objects().values()) objects.put(o.id(), renderObject(o));
        List<Section> sections = new ArrayList<>();
        int n = 0;
        for (SecM s : c.sections()) {
            List<Rule> rules = new ArrayList<>();
            for (RuleM r : s.rules()) {
                rules.add(new Rule(r.id(), "uid-" + r.id(), r.number(), "Rule-" + r.id(), r.enabled(),
                        new Cell(r.src(), r.srcNeg()), new Cell(r.dst(), r.dstNeg()), new Cell(List.of(r.svc()), false),
                        new Cell(List.of(), false), r.action(), "Log", "", r.extras()));
            }
            sections.add(new Section("sec-" + (n++), s.name(), s.source(), null, rules));
        }
        Metadata meta = new Metadata("pol-1", "src-1", "FW-TANGO-04", c.vendor(), "dom-1", "DOM-BRAVO-02", "POL-1",
                "2026-11-29T11:00:00Z", "art-1", List.of(new Target("gw-1", "FW-JULIET-06", "vsys1", "IN_SYNC")));
        return new PolicySnapshot(meta, sections, objects);
    }

    private static PolicyObject renderObject(ObjM o) {
        String id = o.id();
        String name = id.toUpperCase();
        return switch (o.kind()) {
            case HOST, EDGE -> obj(id, name, "host", "RESOLVED", "ipv4-address: " + dotted(o.lo()));
            case NET -> obj(id, name, "address", "RESOLVED", "ip-netmask: " + dotted(o.lo()) + "/" + prefix(o));
            case NET0 -> obj(id, name, "address", "RESOLVED", "ip-netmask: 0.0.0.0/0");
            case RANGE -> obj(id, name, "address", "RESOLVED", "ip-range: " + dotted(o.lo()) + "-" + dotted(o.hi()));
            case NET_CP -> obj(id, name, "network", "RESOLVED", "subnet4: " + dotted(o.lo()), "mask-length4: " + prefix(o));
            case RANGE_CP -> obj(id, name, "address-range", "RESOLVED", "ipv4-address-first: " + dotted(o.lo()),
                    "ipv4-address-last: " + dotted(o.hi()));
            case MIXED -> obj(id, name, "host", "RESOLVED", "ipv4-address: " + dotted(o.lo()), "ipv6-address: 2001:db8::7");
            case V6 -> obj(id, name, "host", "RESOLVED", "ipv6-address: 2001:db8::5");
            case ANY -> obj(id, name, "any", "RESOLVED", "any");
            case DYNAMIC -> obj(id, name, "dynamic-object", "DYNAMIC");
            case ROLE -> obj(id, name, "access-role", "DYNAMIC", "networks: any");
            case FQDN -> obj(id, name, "address", "RESOLVED", "fqdn: srv.example.test");
            case EMPTY_GROUP -> new PolicyObject(id, name, "group", List.of(), List.of(), "RESOLVED");
            case DYN_GROUP -> new PolicyObject(id, name, "address-group", List.of(), List.of("match: tag.dmz"), "RESOLVED");
            case UNRESOLVED_STATUS -> obj(id, name, "host", "UNRESOLVED", "ipv4-address: 192.0.2.1");
            case CYCLE_STATUS -> new PolicyObject(id, name, "group", List.of("seed-member"), List.of(), "CYCLE");
            case GROUP -> new PolicyObject(id, name, "group", o.members(), List.of(), "RESOLVED");
            case ORIGINAL -> new PolicyObject(id, "Original", "Global", List.of(), List.of("native-type: Global"), "RESOLVED");
        };
    }

    private static PolicyObject obj(String id, String name, String type, String status, String... values) {
        return new PolicyObject(id, name, type, List.of(), List.of(values), status);
    }

    private static int prefix(ObjM o) {
        int size = (int) (o.hi() - o.lo() + 1);
        return 32 - Integer.numberOfTrailingZeros(size);
    }

    // ---------------------------------------------------------------- reference (written from the contract)

    /**
     * What a cell can match over the probe universe. {@code unsupported}: in doubt (set is then every probe).
     * {@code v6}: the cell also carries an IPv6 part the IPv4 bound does not read. {@code maybeFail}: a negation the code
     * may reject or resolve.
     */
    record Ref(BitSet set, boolean v6, boolean unsupported, boolean maybeFail) {
        static Ref doubt() {
            return new Ref(all(), false, true, false);
        }
    }

    private static Ref refObject(Map<String, ObjM> m, String id, Set<String> visiting) {
        ObjM o = m.get(id);
        if (o == null) return Ref.doubt();
        switch (o.kind()) {
            case HOST, EDGE, NET, NET_CP, RANGE, RANGE_CP:
                return new Ref(inRange(o.lo(), o.hi()), false, false, false);
            case NET0:
                return new Ref(all(), false, false, false);
            case MIXED:
                return new Ref(inRange(o.lo(), o.hi()), true, false, false);
            case V6:
                return new Ref(new BitSet(PROBES.length), true, false, false);
            case ANY:
                return new Ref(all(), true, false, false);
            case GROUP: {
                if (!visiting.add(id)) return Ref.doubt();
                try {
                    BitSet union = new BitSet(PROBES.length);
                    boolean v6 = false;
                    for (String member : o.members()) {
                        Ref r = refObject(m, member, visiting);
                        if (r.unsupported()) return Ref.doubt();
                        union.or(r.set());
                        v6 |= r.v6();
                    }
                    return new Ref(union, v6, false, false);
                } finally {
                    visiting.remove(id);
                }
            }
            default:
                // dynamic object, access role, FQDN, empty or dynamic group, unresolved/cycle status, "Original" as an address
                return Ref.doubt();
        }
    }

    private static Ref refCell(Map<String, ObjM> m, List<String> refs, boolean negated) {
        if (refs.isEmpty()) return Ref.doubt();
        BitSet union = new BitSet(PROBES.length);
        boolean v6 = false;
        for (String id : refs) {
            Ref r = refObject(m, id, new HashSet<>());
            if (r.unsupported()) return Ref.doubt();
            union.or(r.set());
            v6 |= r.v6();
        }
        if (!negated) return new Ref(union, v6, false, false);
        BitSet comp = complement(union);
        return new Ref(comp, true, false, v6 || union.isEmpty() || comp.isEmpty());
    }

    private enum Phase { CP, PAN_FORWARD, PAN_REVERSE }

    /** The expected bound of one rule. */
    record Exp(Phase phase, RuleM rule, boolean mustUnresolve, boolean mayUnresolve, boolean origInDoubt,
            BitSet origCover, boolean origExact, BitSet transCover, boolean transExact, boolean reverse) {}

    private static final List<String> PAN_PHASES =
            List.of(PolicySnapshot.PAN_PRE_NAT, PolicySnapshot.PAN_LOCAL_NAT, PolicySnapshot.PAN_POST_NAT);

    private static List<Exp> expectedBounds(CaseM c) {
        List<Exp> out = new ArrayList<>();
        Map<String, ObjM> m = c.objects();
        if ("CP".equals(c.vendor())) {
            for (SecM s : c.sections()) {
                if (!"CP NAT rulebase".equals(s.source())) continue;
                for (RuleM r : s.rules()) {
                    if (Boolean.FALSE.equals(r.enabled())) continue;
                    List<String> trans = r.extras().get("translated-destination");
                    if (trans == null || trans.isEmpty()) continue;
                    if (trans.size() == 1 && m.get(trans.get(0)) != null && m.get(trans.get(0)).kind() == Kind.ORIGINAL) continue;
                    out.add(forward(Phase.CP, r, m, r.enabled() == null || !Set.of("static", "hide").contains(r.action())));
                }
            }
        } else {
            for (String phase : PAN_PHASES) {
                for (SecM s : c.sections()) {
                    if (!phase.equals(s.name())) continue;
                    for (RuleM r : s.rules()) {
                        if (Boolean.FALSE.equals(r.enabled()) || "no-nat".equals(r.action())) continue;
                        Map<String, List<String>> x = r.extras();
                        boolean dnat = r.action().endsWith("destination-nat") || x.containsKey("translated-destination")
                                || x.containsKey("translated-destination-dynamic")
                                || x.containsKey("destination-dynamic-distribution")
                                || x.containsKey("translated-destination-dynamic-port");
                        if (dnat) {
                            boolean unsupportedType = !x.getOrDefault("nat-type", List.of("ipv4")).equals(List.of("ipv4"))
                                    || x.containsKey("active-active-device-binding")
                                    || x.containsKey("translated-destination-dynamic")
                                    || x.containsKey("destination-dynamic-distribution")
                                    || x.containsKey("translated-destination-dynamic-port");
                            boolean noTranslation = x.getOrDefault("translated-destination", List.of()).isEmpty();
                            out.add(forward(Phase.PAN_FORWARD, r, m, r.enabled() == null || unsupportedType || noTranslation));
                        }
                        if (List.of("static-ip").equals(x.get("source-translation-type"))
                                && List.of("yes").equals(x.get("source-translation-bi-directional"))) {
                            out.add(reverse(r, m));
                        }
                    }
                }
            }
        }
        return out;
    }

    private static Exp forward(Phase phase, RuleM r, Map<String, ObjM> m, boolean ruleLevelDoubt) {
        Ref orig = refCell(m, r.dst(), r.dstNeg());
        Ref trans = refCell(m, r.extras().getOrDefault("translated-destination", List.of()), false);
        boolean transDoubt = trans.unsupported() || trans.v6() || trans.set().isEmpty();
        boolean must = ruleLevelDoubt || orig.unsupported() || transDoubt;
        boolean may = must || orig.maybeFail();
        return new Exp(phase, r, must, may, orig.unsupported(), orig.set(),
                !orig.unsupported() && !orig.maybeFail(), trans.set(), !transDoubt, false);
    }

    private static Exp reverse(RuleM r, Map<String, ObjM> m) {
        // original destination is the translated source, the translation is the rule's own source
        Ref orig = refCell(m, r.extras().getOrDefault("translated-source", List.of()), false);
        Ref trans = refCell(m, r.src(), r.srcNeg());
        boolean origDoubt = orig.unsupported() || orig.v6() || orig.set().isEmpty();
        boolean transDoubt = trans.unsupported() || trans.v6() || trans.set().isEmpty();
        boolean must = r.enabled() == null || origDoubt || trans.unsupported() || (transDoubt && !r.srcNeg());
        boolean may = must || r.srcNeg();
        return new Exp(Phase.PAN_REVERSE, r, must, may, origDoubt, orig.set(), !origDoubt, trans.set(),
                !transDoubt && !r.srcNeg(), true);
    }

    // ---------------------------------------------------------------- generator

    private static final class Gen {
        final Random rnd;
        final Map<String, ObjM> objects = new LinkedHashMap<>();
        final List<String> addressIds = new ArrayList<>();
        final Map<String, Integer> level = new HashMap<>();
        int ruleSeq = 0;

        Gen(Random rnd) {
            this.rnd = rnd;
        }

        boolean chance(int percent) {
            return rnd.nextInt(100) < percent;
        }

        <T> T pick(List<T> l) {
            return l.get(rnd.nextInt(l.size()));
        }

        long block() {
            return BLOCKS[rnd.nextInt(BLOCKS.length)];
        }

        void objects() {
            objects.put("orig", new ObjM("orig", Kind.ORIGINAL, 0, 0, List.of()));
            int n = 7 + rnd.nextInt(10);
            for (int i = 0; i < n; i++) {
                String id = "o" + i;
                int roll = rnd.nextInt(100);
                ObjM o;
                if (roll < 22) {
                    long a = block() + rnd.nextInt(256);
                    o = new ObjM(id, Kind.HOST, a, a, List.of());
                } else if (roll < 34) {
                    int p = 24 + rnd.nextInt(7);
                    long size = 1L << (32 - p);
                    long a = block() + (rnd.nextInt(256) / (int) size) * size;
                    o = new ObjM(id, Kind.NET, a, a + size - 1, List.of());
                } else if (roll < 42) {
                    long lo = block() + rnd.nextInt(250);
                    o = new ObjM(id, Kind.RANGE, lo, lo + rnd.nextInt(6), List.of());
                } else if (roll < 47) {
                    int p = 25 + rnd.nextInt(6);
                    long size = 1L << (32 - p);
                    long a = block() + (rnd.nextInt(256) / (int) size) * size;
                    o = new ObjM(id, Kind.NET_CP, a, a + size - 1, List.of());
                } else if (roll < 52) {
                    long lo = block() + rnd.nextInt(250);
                    o = new ObjM(id, Kind.RANGE_CP, lo, lo + rnd.nextInt(6), List.of());
                } else if (roll < 54) {
                    long e = chance(50) ? 0L : IPV4_MAX;
                    o = new ObjM(id, Kind.EDGE, e, e, List.of());
                } else if (roll < 55) {
                    o = new ObjM(id, Kind.NET0, 0, IPV4_MAX, List.of());
                } else if (roll < 59) {
                    long a = block() + rnd.nextInt(256);
                    o = new ObjM(id, Kind.MIXED, a, a, List.of());
                } else if (roll < 63) {
                    o = new ObjM(id, Kind.V6, 0, 0, List.of());
                } else if (roll < 66) {
                    o = new ObjM(id, Kind.ANY, 0, IPV4_MAX, List.of());
                } else if (roll < 69) {
                    o = new ObjM(id, Kind.DYNAMIC, 0, 0, List.of());
                } else if (roll < 71) {
                    o = new ObjM(id, Kind.ROLE, 0, 0, List.of());
                } else if (roll < 73) {
                    o = new ObjM(id, Kind.FQDN, 0, 0, List.of());
                } else if (roll < 75) {
                    o = new ObjM(id, Kind.EMPTY_GROUP, 0, 0, List.of());
                } else if (roll < 77) {
                    o = new ObjM(id, Kind.DYN_GROUP, 0, 0, List.of());
                } else if (roll < 79) {
                    o = new ObjM(id, Kind.UNRESOLVED_STATUS, 0, 0, List.of());
                } else if (roll < 81) {
                    o = new ObjM(id, Kind.CYCLE_STATUS, 0, 0, List.of());
                } else {
                    // group of earlier objects: nesting depth is capped so the code's work budget is never the limit
                    List<String> members = new ArrayList<>();
                    int k = 1 + rnd.nextInt(4);
                    int lvl = 1;
                    for (int j = 0; j < k && !addressIds.isEmpty(); j++) {
                        if (chance(6)) {
                            members.add("ghost-" + rnd.nextInt(3));
                            continue;
                        }
                        String member = pick(addressIds);
                        if (level.getOrDefault(member, 0) >= 3) continue;
                        members.add(member);
                        lvl = Math.max(lvl, level.getOrDefault(member, 0) + 1);
                    }
                    if (members.isEmpty()) members.add(addressIds.isEmpty() ? "ghost-0" : addressIds.get(0));
                    o = new ObjM(id, Kind.GROUP, 0, 0, members);
                    level.put(id, lvl);
                }
                objects.put(id, o);
                addressIds.add(id);
            }
            if (chance(8)) {
                // inject a group cycle: a group that contains itself, or two groups that contain each other
                List<String> groups = new ArrayList<>();
                for (ObjM o : objects.values()) if (o.kind() == Kind.GROUP) groups.add(o.id());
                if (!groups.isEmpty()) {
                    String g = pick(groups);
                    String other = pick(groups);
                    ObjM go = objects.get(g);
                    List<String> members = new ArrayList<>(go.members());
                    members.add(chance(50) ? g : other);
                    objects.put(g, new ObjM(g, Kind.GROUP, 0, 0, members));
                    if (!other.equals(g) && chance(50)) {
                        ObjM oo = objects.get(other);
                        List<String> om = new ArrayList<>(oo.members());
                        om.add(g);
                        objects.put(other, new ObjM(other, Kind.GROUP, 0, 0, om));
                    }
                }
            }
        }

        /** 70 percent of the picks come from objects that resolve cleanly, the rest from anything incl. a missing ref. */
        String ref() {
            if (chance(4)) return "ghost-" + rnd.nextInt(3);
            for (int attempt = 0; attempt < 6; attempt++) {
                String id = pick(addressIds);
                if (!chance(70)) return id;
                Ref r = refObject(objects, id, new HashSet<>());
                if (!r.unsupported() && !r.v6()) return id;
            }
            return pick(addressIds);
        }

        List<String> refs() {
            int n = chance(75) ? 1 : 2;
            List<String> l = new ArrayList<>();
            for (int i = 0; i < n; i++) l.add(ref());
            return l;
        }

        String svc() {
            int r = rnd.nextInt(100);
            return r < 45 ? SVC_ANY : r < 90 ? SVC_HTTPS : SVC_MISSING;
        }

        Boolean enabled() {
            int r = rnd.nextInt(100);
            return r < 78 ? Boolean.TRUE : r < 90 ? Boolean.FALSE : null;
        }

        RuleM cpRule() {
            Map<String, List<String>> x = new LinkedHashMap<>();
            int r = rnd.nextInt(100);
            if (r < 6) {
                // no translated-destination key
            } else if (r < 10) {
                x.put("translated-destination", List.of());
            } else if (r < 18) {
                x.put("translated-destination", List.of("orig"));
            } else if (r < 21) {
                x.put("translated-destination", List.of("orig", ref()));
            } else {
                x.put("translated-destination", refs());
            }
            if (chance(20)) x.put("translated-source", List.of(ref()));
            int a = rnd.nextInt(100);
            String action = a < 45 ? "static" : a < 80 ? "hide" : pick(List.of("dynamic", "transparent", ""));
            int id = ruleSeq++;
            return new RuleM("r" + id, 0, enabled(), action, refs(), chance(8), List.of(ref()), false, svc(), x);
        }

        RuleM panRule() {
            Map<String, List<String>> x = new LinkedHashMap<>();
            int r = rnd.nextInt(100);
            if (r < 70) x.put("translated-destination", List.of(ref()));
            else if (r < 80) x.put("translated-destination", refs());
            else if (r < 88) x.put("translated-destination", List.of());
            if (chance(12)) x.put("nat-type", List.of(pick(List.of("nat64", "nptv6", "ipv4"))));
            if (chance(4)) x.put("active-active-device-binding", List.of("primary"));
            if (chance(3)) x.put("translated-destination-dynamic", List.of("tag"));
            if (chance(3)) x.put("destination-dynamic-distribution", List.of("round-robin"));
            if (chance(3)) x.put("translated-destination-dynamic-port", List.of("p"));
            boolean srcNeg = false;
            if (chance(28)) {
                x.put("source-translation-type", List.of(chance(80) ? "static-ip" : "dynamic-ip-and-port"));
                x.put("source-translation-bi-directional", List.of(chance(85) ? "yes" : "no"));
                x.put("translated-source", chance(4) ? List.of() : refs());
                srcNeg = chance(10);
            }
            int a = rnd.nextInt(100);
            String action = a < 35 ? "destination-nat" : a < 45 ? "source-and-destination-nat" : a < 70 ? "source-nat"
                    : a < 82 ? "no-nat" : "none";
            int id = ruleSeq++;
            return new RuleM("r" + id, 0, enabled(), action, refs(), chance(8), refs(), srcNeg, svc(), x);
        }

        CaseM build(String vendor) {
            objects();
            List<SecM> sections = new ArrayList<>();
            int nSections = 2 + rnd.nextInt(4);
            for (int s = 0; s < nSections; s++) {
                String name;
                String source;
                if ("CP".equals(vendor)) {
                    boolean nat = chance(75);
                    name = pick(List.of("NAT", "Automatic NAT", "Pre rules"));
                    source = nat ? "CP NAT rulebase" : "CP access rulebase";
                } else {
                    name = pick(List.of(PolicySnapshot.PAN_POST_NAT, PolicySnapshot.PAN_PRE_NAT, PolicySnapshot.PAN_LOCAL_NAT,
                            PolicySnapshot.PAN_PRE_NAT, PolicySnapshot.PAN_PRE_DEFAULT, PolicySnapshot.PAN_LOCAL_RULES,
                            "Pre rules", PolicySnapshot.PAN_POST_DEFAULT));
                    source = "Shared";
                }
                int nRules = 1 + rnd.nextInt(4);
                List<RuleM> rules = new ArrayList<>();
                for (int i = 0; i < nRules; i++) {
                    RuleM r = "CP".equals(vendor) ? cpRule() : panRule();
                    rules.add(new RuleM(r.id(), i + 1, r.enabled(), r.action(), r.dst(), r.dstNeg(), r.src(), r.srcNeg(),
                            r.svc(), r.extras()));
                }
                sections.add(new SecM(name, source, rules));
            }
            return new CaseM(vendor, objects, sections);
        }
    }

    // ---------------------------------------------------------------- checks

    private static BitSet probesOf(List<IpRange> ranges) {
        BitSet s = new BitSet(PROBES.length);
        for (IpRange r : ranges) s.or(inRange(r.start(), r.end()));
        return s;
    }

    private static boolean covers(List<IpRange> ranges, BitSet need) {
        BitSet missing = (BitSet) need.clone();
        missing.andNot(probesOf(ranges));
        return missing.isEmpty();
    }

    private static void assertNormalised(List<IpRange> ranges, String label) {
        for (int i = 0; i < ranges.size(); i++) {
            IpRange r = ranges.get(i);
            assertTrue(r.start() >= 0 && r.end() <= IPV4_MAX && r.start() <= r.end(), label + " range bounds");
            if (i > 0) assertTrue(ranges.get(i - 1).end() + 1 < r.start(), label + " sorted and merged");
        }
    }

    private static boolean coversPort(Map<String, List<PortRange>> ports, String proto, int port) {
        for (PortRange r : ports.getOrDefault(proto, List.of())) if (r.low() <= port && port <= r.high()) return true;
        return false;
    }

    private static void check(String where, Exp e, NatRuleBound b) {
        String w = where + " rule=" + e.rule().id() + " " + e.phase();
        assertEquals(e.rule().id(), b.ruleId(), w + " ruleId");
        assertEquals(e.rule().number(), b.ruleNumber(), w + " ruleNumber");
        assertNotNull(b.originalDest(), w);
        assertNormalised(b.originalDest(), w + " originalDest");
        assertNormalised(b.translatedDest(), w + " translatedDest");
        assertNormalised(b.explicitTranslatedDest(), w + " explicitTranslatedDest");

        // (1) coverage: never narrower than the reference, resolved or not
        assertTrue(covers(b.originalDest(), e.origCover()), w + " original destination narrower than the reference");
        // (2) doubt
        if (e.mustUnresolve()) assertTrue(b.unresolved(), w + " a certain doubt must be unresolved");
        if (!e.mayUnresolve()) assertFalse(b.unresolved(), w + " a clean rule is fail-closed without cause");
        if (e.origInDoubt()) {
            assertEquals(List.of(new IpRange(0, IPV4_MAX)), b.originalDest(), w + " doubt about the original is the whole space");
        }
        if (b.unresolved()) {
            assertEquals(List.of(), b.translatedDest(), w + " unresolved claims no translation");
            assertEquals(List.of(), b.explicitTranslatedDest(), w + " unresolved claims no explicit translation");
        } else {
            assertTrue(covers(b.translatedDest(), e.transCover()), w + " translated destination narrower than the reference");
            assertFalse(b.translatedDest().isEmpty(), w + " a resolved translation is never empty");
            assertEquals(b.translatedDest(), b.explicitTranslatedDest(), w + " resolved: explicit equals upper (by design)");
            if (e.transExact()) assertEquals(e.transCover(), probesOf(b.translatedDest()), w + " translated widened");
        }
        if (!b.unresolved() && e.origExact()) {
            assertEquals(e.origCover(), probesOf(b.originalDest()), w + " original destination widened");
        }
        // service bound: never narrower than the rule's service
        if (e.reverse()) {
            assertTrue(b.serviceAny(), w + " reverse static NAT reads every service (by design)");
        } else if (SVC_HTTPS.equals(e.rule().svc())) {
            assertTrue(b.serviceAny() || coversPort(b.originalService(), "tcp", 443), w + " service narrower than tcp/443");
        } else {
            assertTrue(b.serviceAny(), w + " an any or missing service must be serviceAny");
        }
    }

    private static void checkCase(String where, CaseM c) {
        List<Exp> expected;
        List<NatRuleBound> first, second;
        PolicySnapshot snapshot = render(c);
        PolicySnapshot twin = render(c);
        try {
            expected = expectedBounds(c);
            first = ZoneMatrixNatBounds.extractNatRules(snapshot, c.vendor());
            second = ZoneMatrixNatBounds.extractNatRules(snapshot, c.vendor());
        } catch (RuntimeException ex) {
            throw new AssertionError(where + " threw " + ex, ex);
        }
        assertEquals(first, second, where + " same input, same output");
        assertEquals(twin, snapshot, where + " input snapshot unchanged");
        assertEquals(expected.size(), first.size(), where + " count of bounds (rule order, phases, skipped rules)");
        Map<String, Integer> numbers = new HashMap<>();
        for (SecM s : c.sections()) for (RuleM r : s.rules()) numbers.put(r.id(), r.number());
        for (int i = 0; i < expected.size(); i++) {
            NatRuleBound b = first.get(i);
            assertEquals(numbers.get(b.ruleId()), b.ruleNumber(), where + " bound " + i + " mixes rule id and number");
            check(where + " #" + i, expected.get(i), b);
        }
    }

    // ---------------------------------------------------------------- generated sets

    private static void run(String vendor) {
        int bounds = 0, unresolved = 0, resolved = 0, doubtOrig = 0, reverse = 0, empty = 0, negated = 0;
        for (long seed : SEEDS) {
            Random rnd = new Random(seed * 31 + vendor.hashCode());
            for (int i = 0; i < CASES_PER_SEED; i++) {
                CaseM c = new Gen(rnd).build(vendor);
                checkCase(vendor + " seed=" + seed + " case=" + i, c);
                for (Exp e : expectedBounds(c)) {
                    bounds++;
                    if (e.mustUnresolve()) unresolved++;
                    if (!e.mayUnresolve()) resolved++;
                    if (e.origInDoubt()) doubtOrig++;
                    if (e.reverse()) reverse++;
                    if (e.rule().dstNeg()) negated++;
                    if (e.origCover().isEmpty()) empty++;
                }
                if (expectedBounds(c).isEmpty()) empty++;
            }
        }
        // non-vacuity: every class of input the oracle claims to cover was really generated
        assertTrue(bounds > 2000, vendor + " bounds generated: " + bounds);
        assertTrue(resolved > 300, vendor + " clean resolved bounds: " + resolved);
        assertTrue(unresolved > 300, vendor + " certain-doubt bounds: " + unresolved);
        assertTrue(doubtOrig > 100, vendor + " doubtful original destinations: " + doubtOrig);
        assertTrue(negated > 20, vendor + " negated original destinations: " + negated);
        assertTrue(empty > 20, vendor + " empty cases or empty original sets: " + empty);
        if ("PAN".equals(vendor)) assertTrue(reverse > 50, "reverse static NAT bounds: " + reverse);
    }

    @Test
    void checkPointNatBoundsAreSoundOverGeneratedRuleSets() {
        run("CP");
    }

    @Test
    void paloAltoNatBoundsAreSoundOverGeneratedRuleSets() {
        run("PAN");
    }

    // ---------------------------------------------------------------- deterministic pins

    private static ObjM host(String id, long a) {
        return new ObjM(id, Kind.HOST, a, a, List.of());
    }

    private static CaseM cpCase(Map<String, ObjM> objects, RuleM... rules) {
        return new CaseM("CP", objects, List.of(new SecM("NAT", "CP NAT rulebase", List.of(rules))));
    }

    private static RuleM cpStatic(String id, List<String> dst, List<String> trans) {
        return new RuleM(id, 1, true, "static", dst, false, List.of("h-src"), false, SVC_ANY,
                Map.of("translated-destination", trans));
    }

    /**
     * Contract silent: section 5.6 does not say what the bound of a rule whose original destination is IPv6 only is.
     * The code reads the cell as IPv4: an IPv6-only original destination resolves to no IPv4 range, the bound is not
     * unresolved when the translation resolves, and {@code originalDest} is empty, so no IPv4 rule destination
     * intersects it. This is sound for an IPv4 engine (the rule matches no IPv4 address) but it is an empty bound that
     * claims "resolved"; reported as a question to the Product Owner, not decided here.
     */
    @Test
    void OBSERVED_ipv6OnlyOriginalDestinationGivesAnEmptyIpv4Bound() {
        Map<String, ObjM> o = new LinkedHashMap<>();
        o.put("v6", new ObjM("v6", Kind.V6, 0, 0, List.of()));
        o.put("real", host("real", ip(198, 51, 100, 50)));
        o.put("bad", new ObjM("bad", Kind.DYNAMIC, 0, 0, List.of()));
        CaseM resolvedTranslation = cpCase(o, cpStatic("a", List.of("v6"), List.of("real")));
        NatRuleBound a = ZoneMatrixNatBounds.extractNatRules(render(resolvedTranslation), "CP").get(0);
        assertEquals(List.of(), a.originalDest());
        assertFalse(a.unresolved());
        assertEquals(List.of(new IpRange(ip(198, 51, 100, 50), ip(198, 51, 100, 50))), a.translatedDest());
        // with an unresolved translation the bound is unresolved and still empty on the original side
        NatRuleBound b = ZoneMatrixNatBounds.extractNatRules(
                render(cpCase(o, cpStatic("b", List.of("v6"), List.of("bad")))), "CP").get(0);
        assertTrue(b.unresolved());
        assertEquals(List.of(), b.originalDest());
    }

    @Test
    void aGroupNestedBeyondTheDepthLimitFailsClosed() {
        Map<String, ObjM> o = new LinkedHashMap<>();
        o.put("real", host("real", ip(198, 51, 100, 50)));
        o.put("h0", host("h0", ip(192, 0, 2, 200)));
        String previous = "h0";
        for (int i = 1; i <= 40; i++) {
            o.put("g" + i, new ObjM("g" + i, Kind.GROUP, 0, 0, List.of(previous)));
            previous = "g" + i;
        }
        NatRuleBound deep = ZoneMatrixNatBounds.extractNatRules(
                render(cpCase(o, cpStatic("deep", List.of("g40"), List.of("real")))), "CP").get(0);
        assertTrue(deep.unresolved());
        assertEquals(List.of(new IpRange(0, IPV4_MAX)), deep.originalDest());
        NatRuleBound shallow = ZoneMatrixNatBounds.extractNatRules(
                render(cpCase(o, cpStatic("shallow", List.of("g5"), List.of("real")))), "CP").get(0);
        assertFalse(shallow.unresolved());
        assertEquals(List.of(new IpRange(ip(192, 0, 2, 200), ip(192, 0, 2, 200))), shallow.originalDest());
    }

    @Test
    void anExhaustedWorkBudgetNeverNarrowsTheBound() {
        Map<String, ObjM> o = new LinkedHashMap<>();
        o.put("real", host("real", ip(198, 51, 100, 50)));
        o.put("h0", host("h0", ip(192, 0, 2, 200)));
        List<String> members = Collections.nCopies(ZoneMatrixPolicyBridge.RULE_WORK_BUDGET + 10, "h0");
        o.put("big", new ObjM("big", Kind.GROUP, 0, 0, members));
        NatRuleBound b = ZoneMatrixNatBounds.extractNatRules(
                render(cpCase(o, cpStatic("big", List.of("big"), List.of("real")))), "CP").get(0);
        BitSet need = inRange(ip(192, 0, 2, 200), ip(192, 0, 2, 200));
        assertTrue(covers(b.originalDest(), need));
        if (b.unresolved()) {
            assertEquals(List.of(new IpRange(0, IPV4_MAX)), b.originalDest());
            assertEquals(List.of(), b.translatedDest());
            assertTrue(b.serviceAny());
        } else {
            fail("a group beyond the per-rule work budget resolved; the budget was expected to stop it");
        }
    }

    /** ZM-14: a destination NAT whose public address is the original destination keeps the translated server visible. */
    @Test
    void zm14DestinationNatPublicAddressYieldsTheTranslatedServerBound() {
        Map<String, ObjM> o = new LinkedHashMap<>();
        o.put("vip", host("vip", ip(192, 0, 2, 200)));
        o.put("srv", host("srv", ip(203, 0, 113, 10)));
        o.put("int", host("int", ip(198, 51, 100, 5)));
        RuleM dnat = new RuleM("p1", 1, true, "destination-nat", List.of("vip"), false, List.of("int"), false, SVC_HTTPS,
                Map.of("translated-destination", List.of("srv")));
        CaseM c = new CaseM("PAN", o, List.of(new SecM(PolicySnapshot.PAN_PRE_NAT, "Shared", List.of(dnat))));
        NatRuleBound b = ZoneMatrixNatBounds.extractNatRules(render(c), "PAN").get(0);
        assertFalse(b.unresolved());
        assertEquals(List.of(new IpRange(ip(192, 0, 2, 200), ip(192, 0, 2, 200))), b.originalDest());
        assertEquals(List.of(new IpRange(ip(203, 0, 113, 10), ip(203, 0, 113, 10))), b.translatedDest());
        assertFalse(b.serviceAny());
        assertTrue(coversPort(b.originalService(), "tcp", 443));
        assertFalse(coversPort(b.originalService(), "tcp", 80));
    }
}
