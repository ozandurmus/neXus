package com.securityexpert.nexus.ui2.service.zonematrix;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.CollectionFailure;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Cell;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Metadata;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.PolicyObject;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Section;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Target;
import com.securityexpert.nexus.ui2.service.policy.ZoneMatrixPolicyBridge;
import com.securityexpert.nexus.ui2.service.policy.ZoneMatrixPolicyBridge.OtherLayersVerdict;
import com.securityexpert.nexus.ui2.service.policy.ZoneMatrixPolicyBridge.PreparedPolicy;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.TreeMap;
import java.util.function.Supplier;
import org.junit.jupiter.api.Test;

/**
 * Seeded differential oracle for the Check Point ordered-layer witness check
 * ({@code ZoneMatrixOrderedLayerLookup}, reached through {@code ZoneMatrixPolicyBridge.prepare} and
 * {@code ZoneMatrixPolicyBridge.checkOtherOrderedLayers}), contract {@code docs/design/ZONE_MATRIX_CONTRACT.md}
 * (FROZEN, rev 2) section 5.5 "Check Point multiple ordered layers", ZM-16 and ZM-17.
 *
 * <p><b>The reference</b> ({@link #decide}, {@link #refVerdict}) is written here from the contract sentence and shares no
 * code with the lookup: it walks each other ordered layer top-down over the generated rulebase (the generator knows what
 * it wrote, intervals and ports come from the generator's own tables, not from the production resolver). The first rule
 * whose source, destination and service cells cover the witness and whose install-on placement applies decides:
 * Accept = ALLOWED, Drop or Reject = DENIED. A rule that cannot be decided (an unresolved or dynamic object, a negated
 * cell, an application or VPN constraint, a missing time column, an install-on reference that is not proven, an unknown
 * enabled state, a non-terminal action) makes the layer UNKNOWN for every rule below it, unless a rule above it already
 * decided. An Apply Layer rule descends into its inline layer (no inline layer = UNKNOWN). Layers combine as: any
 * DENIED = DENIED, else all ALLOWED = ALL_ALLOWED, else UNKNOWN.</p>
 *
 * <p><b>What the model encodes</b> (and the lookup is compared against): first match per layer in stored order; disabled
 * rules ignored; the placement rule (a rule applies when it is installed on every finding gateway or on every install-on
 * reference of the finding rule, or is universal; it is skipped when it is installed only on enrolled gateways and none of
 * them is a finding gateway; anything else is unproven); the per-gateway split when the finding has more than one
 * gateway and its install-on is resolved; Apply Layer descent; the fail-closed rules above; the depth guard of 32 nested
 * inline layers (the contract does not name the number, see {@link #observation_depthGuardBoundaryIs32}); service strings
 * other than {@code tcp/<port>} or {@code udp/<port>} and a snapshot with a collection failure answer UNKNOWN.</p>
 *
 * <p><b>What it deliberately leaves out</b>: the work budget (checked by {@link #workBudgetExceededIsUnknown}), ICMP and
 * other protocols as rule services (the lookup treats such a service as unresolved, see
 * {@link #observation_icmpServiceRuleAboveMakesTheLayerUnknown}), access-role and gateway-object cells, group cycles,
 * Palo Alto and the zone matrix side of a finding (the witness is an input here; the evaluator link takes it from the
 * evaluator). The placement rule is the least independent part: the contract delegates it to the path-analysis lookup
 * semantics, so the model restates it in set terms instead of deriving it.</p>
 *
 * <p>Where the contract does not decide a behaviour the test name starts with {@code observation_}; those pin what the code
 * does today and are questions for the Product Owner. Synthetic documentation addresses and FW-TANGO style names only.</p>
 */
class ZoneMatrixOrderedLayersOracleTest {
    private static final Instant NOW = Instant.parse("2026-11-15T09:00:00Z");
    private static final int PACKAGES = 400;
    private static final int WITNESSES = 12;
    private static final long SEED_BASE = 55_016_000L;
    private static final String ANY = "obj-any";
    private static final Set<String> ENROLLED = Set.of("gw-1", "gw-2");

    // ---- The synthetic universe: objects with their intervals, kept apart from the production resolver ----------------

    private static final Map<String, PolicyObject> OBJECTS = new LinkedHashMap<>();
    private static final Map<String, List<long[]>> ADDR = new LinkedHashMap<>();
    private static final Map<String, Map<String, List<long[]>>> SVC = new LinkedHashMap<>();
    private static final List<String> ADDR_OK;
    private static final List<String> SVC_OK;
    private static final List<String> ADDR_BAD = List.of("dyn-addr", "unres-addr", "ghost-addr");
    private static final List<String> SVC_BAD = List.of("s-dyn", "s-ghost");
    private static final List<List<String>> INSTALLS = List.of(
            List.of("policy-targets"), List.of("policy-targets"), List.of("policy-targets"), List.of("policy-targets"),
            List.of("policy-targets"), List.of("policy-targets"), List.of("policy-targets"), List.of("policy-targets"),
            List.of("policy-targets"), List.of("policy-targets"), List.of("policy-targets"), List.of("policy-targets"),
            List.of("policy-targets"), List.of("policy-targets"),
            List.of(ANY), List.of("gw-1"), List.of("gw-1"), List.of("gw-2"), List.of("gw-2"), List.of("gw-1", "gw-2"),
            List.of("gw-3"), List.of("gw-1", "gw-3"), List.of("policy-targets", "gw-ghost"), List.of("gw-ghost"));
    private static final List<List<String>> DECIDABLE_INSTALLS = List.of(
            List.of("policy-targets"), List.of(ANY), List.of("gw-1"), List.of("gw-2"), List.of("gw-1", "gw-2"), List.of("gw-3"));
    private static final List<String> LABELS = List.of("Network", "Application", "Content", "Threat");

    static {
        OBJECTS.put(ANY, new PolicyObject(ANY, "ANY", "any", List.of(), List.of("any"), "RESOLVED"));
        OBJECTS.put("policy-targets", new PolicyObject("policy-targets", "Policy Targets", "targets",
                List.of(), List.of("native-type: Global"), "UNSUPPORTED"));
        for (String gw : List.of("gw-1", "gw-2", "gw-3")) {
            OBJECTS.put(gw, new PolicyObject(gw, "FW-" + gw.toUpperCase(), "gateway-ref", List.of(), List.of(), "RESOLVED"));
        }
        addr("a-net", "192.0.2.0/24");
        addr("a-lo", "192.0.2.0/25");
        addr("a-hi", "192.0.2.128/25");
        addr("a-h", "192.0.2.10/32");
        addr("a-r", "192.0.2.20-192.0.2.40");
        addr("a-edge", "192.0.2.255/32");
        addr("b-net", "198.51.100.0/24");
        addr("b-lo", "198.51.100.0/25");
        addr("b-h", "198.51.100.77/32");
        addr("b-r", "198.51.100.100-198.51.100.200");
        addr("c-net", "203.0.113.0/24");
        addr("c-h", "203.0.113.5/32");
        addr("c-r", "203.0.113.250-203.0.113.255");
        addr("c-zero", "203.0.113.0/32");
        addrGroup("grp-ab", "a-lo", "b-lo");
        addrGroup("grp-nest", "grp-ab", "c-h");
        svc("s-t80", "tcp", "80");
        svc("s-t443", "tcp", "443");
        svc("s-t-hi", "tcp", "1024-65535");
        svc("s-t-all", "tcp", "0-65535");
        svc("s-t-lo", "tcp", "0-1023");
        svc("s-t1", "tcp", "1");
        svc("s-u53", "udp", "53");
        svc("s-u-hi", "udp", "1024-65535");
        svc("s-u-all", "udp", "0-65535");
        svc("s-u0", "udp", "0");
        svc("s-u-top", "udp", "65535");
        svcGroup("s-grp", "s-t443", "s-u53");
        OBJECTS.put("dyn-addr", new PolicyObject("dyn-addr", "DYN-ADDR", "dynamic-object", List.of(), List.of(), "DYNAMIC"));
        OBJECTS.put("unres-addr", new PolicyObject("unres-addr", "UNRES-ADDR", "address", List.of(), List.of(), "UNRESOLVED"));
        OBJECTS.put("s-dyn", new PolicyObject("s-dyn", "S-DYN", "dynamic-object", List.of(), List.of(), "DYNAMIC"));
        OBJECTS.put("app-x", new PolicyObject("app-x", "APP-X", "application", List.of(), List.of(), "RESOLVED"));
        OBJECTS.put("vpn-x", new PolicyObject("vpn-x", "VPN-X", "vpn-community", List.of(), List.of(), "RESOLVED"));
        ADDR_OK = List.copyOf(ADDR.keySet());
        SVC_OK = List.copyOf(SVC.keySet());
    }

    private static long ip(String text) {
        String[] p = text.split("\\.");
        return (Long.parseLong(p[0]) << 24) | (Long.parseLong(p[1]) << 16) | (Long.parseLong(p[2]) << 8) | Long.parseLong(p[3]);
    }

    private static long[] interval(String spec) {
        if (spec.contains("-")) {
            String[] p = spec.split("-");
            return new long[] {ip(p[0]), ip(p[1])};
        }
        String[] p = spec.split("/");
        long size = 1L << (32 - Integer.parseInt(p[1]));
        long base = ip(p[0]);
        return new long[] {base, base + size - 1};
    }

    private static void addr(String id, String spec) {
        String key = spec.contains("-") ? "ip-range: " : "ip-netmask: ";
        OBJECTS.put(id, new PolicyObject(id, id.toUpperCase(), "address", List.of(), List.of(key + spec), "RESOLVED"));
        ADDR.put(id, List.of(interval(spec)));
    }

    private static void addrGroup(String id, String... members) {
        OBJECTS.put(id, new PolicyObject(id, id.toUpperCase(), "group", List.of(members), List.of(), "RESOLVED"));
        List<long[]> all = new ArrayList<>();
        for (String m : members) all.addAll(ADDR.get(m));
        ADDR.put(id, all);
    }

    private static void svc(String id, String proto, String ports) {
        OBJECTS.put(id, new PolicyObject(id, id.toUpperCase(), "service", List.of(),
                List.of("protocol/" + proto + "/port: " + ports), "RESOLVED"));
        String[] ends = ports.split("-");
        long lo = Long.parseLong(ends[0]);
        long hi = Long.parseLong(ends[ends.length - 1]);
        Map<String, List<long[]>> m = new TreeMap<>();
        m.put(proto, List.of(new long[] {lo, hi}));
        SVC.put(id, m);
    }

    private static void svcGroup(String id, String... members) {
        OBJECTS.put(id, new PolicyObject(id, id.toUpperCase(), "service-group", List.of(members), List.of(), "RESOLVED"));
        Map<String, List<long[]>> m = new TreeMap<>();
        for (String member : members) {
            SVC.get(member).forEach((proto, ranges) -> m.computeIfAbsent(proto, k -> new ArrayList<>()).addAll(ranges));
        }
        SVC.put(id, m);
    }

    // ---- Generated rulebase model ---------------------------------------------------------------------------------

    private static final Cell ANY_CELL = new Cell(List.of(ANY), false);
    private static final Cell NO_APP = new Cell(List.of(), false);

    /** One generated rule; {@code children} is the inline layer of an Apply Layer rule. */
    private record GRule(String id, Boolean enabled, Cell src, Cell dst, Cell svc, Cell app, String action,
                         List<String> install, boolean hasTime, boolean vpn, List<GRule> children) {}

    /** A package: ordered layers (labels distinct) of top-level rules. */
    private record Pkg(long seed, List<String> labels, List<List<GRule>> layers) {
        Pkg withLayer(int g, List<GRule> rules) {
            List<List<GRule>> next = new ArrayList<>(layers);
            next.set(g, List.copyOf(rules));
            return new Pkg(seed, labels, next);
        }

        Pkg withInserted(int g, int pos, GRule rule) {
            List<GRule> rules = new ArrayList<>(layers.get(g));
            rules.add(Math.min(pos, rules.size()), rule);
            return withLayer(g, rules);
        }
    }

    private record W(long src, long dst, String proto, long port) {
        String service() { return proto + "/" + port; }
        @Override public String toString() { return src + "->" + dst + " " + service(); }
    }

    private record Check(List<String> targets, Set<String> raw, boolean unresolved) {}

    private record Scope(List<String> targets, Set<String> raw, boolean unresolved) {}

    private enum V { ALLOWED, DENIED, UNKNOWN }

    private enum Placement { APPLIES, SKIP, UNKNOWN }

    private record Dec(V v, int idx) {}

    private static final class Trace {
        int skips;
        int descents;
        int suppressed;
    }

    private static boolean isApply(GRule r) { return "Apply Layer".equals(r.action()); }

    // ---- The independent reference ---------------------------------------------------------------------------------

    private record AddrRes(boolean any, List<long[]> ranges) {}

    private record SvcRes(boolean any, Map<String, List<long[]>> ranges) {}

    private static AddrRes resolveAddr(Cell cell) {
        if (cell.negated() || cell.refs().isEmpty()) return null;
        boolean any = false;
        List<long[]> ranges = new ArrayList<>();
        for (String id : cell.refs()) {
            if (ANY.equals(id)) { any = true; continue; }
            List<long[]> iv = ADDR.get(id);
            if (iv == null) return null;
            ranges.addAll(iv);
        }
        return new AddrRes(any, ranges);
    }

    private static SvcRes resolveSvc(Cell cell) {
        if (cell.negated() || cell.refs().isEmpty()) return null;
        boolean any = false;
        Map<String, List<long[]>> ranges = new HashMap<>();
        for (String id : cell.refs()) {
            if (ANY.equals(id)) { any = true; continue; }
            Map<String, List<long[]>> m = SVC.get(id);
            if (m == null) return null;
            m.forEach((proto, r) -> ranges.computeIfAbsent(proto, k -> new ArrayList<>()).addAll(r));
        }
        return new SvcRes(any, ranges);
    }

    private static boolean appOk(Cell cell) {
        return !cell.negated() && cell.refs().stream().allMatch(ANY::equals);
    }

    private static boolean universal(List<String> install) {
        return install.contains("policy-targets") || install.contains(ANY);
    }

    /** A rule whose evaluation is not in doubt: every part resolves and the rule has all the evidence it needs. */
    private static boolean decidable(GRule r) {
        if (r.enabled() == null) return false;
        if (!Set.of("Accept", "Drop", "Reject", "Apply Layer").contains(r.action())) return false;
        if (resolveAddr(r.src()) == null || resolveAddr(r.dst()) == null || resolveSvc(r.svc()) == null || !appOk(r.app())) return false;
        if (r.vpn() || !r.hasTime()) return false;
        return universal(r.install()) || (!r.install().isEmpty() && ENROLLED_OR_NOT.containsAll(r.install()));
    }

    /** Install-on references that exist as resolved objects in the universe (gw-ghost is not one of them). */
    private static final Set<String> ENROLLED_OR_NOT = Set.of("gw-1", "gw-2", "gw-3");

    private static boolean in(List<long[]> ranges, long point) {
        for (long[] r : ranges) if (r[0] <= point && point <= r[1]) return true;
        return false;
    }

    private static boolean covers(GRule r, W w) {
        AddrRes s = resolveAddr(r.src());
        AddrRes d = resolveAddr(r.dst());
        SvcRes v = resolveSvc(r.svc());
        return (s.any() || in(s.ranges(), w.src())) && (d.any() || in(d.ranges(), w.dst()))
                && (v.any() || in(v.ranges().getOrDefault(w.proto(), List.of()), w.port()));
    }

    private static Placement placement(GRule r, Scope sc) {
        if (universal(r.install())) return Placement.APPLIES;
        Set<String> installed = new HashSet<>(r.install());
        if (!sc.raw().isEmpty() && installed.containsAll(sc.raw())) return Placement.APPLIES;
        if (!sc.unresolved() && !sc.targets().isEmpty()) {
            if (installed.containsAll(sc.targets())) return Placement.APPLIES;
            if (ENROLLED.containsAll(installed) && Collections.disjoint(installed, sc.targets())) return Placement.SKIP;
        }
        return Placement.UNKNOWN;
    }

    private static Dec decide(List<GRule> rules, Scope sc, W w, int depth, Trace t) {
        if (depth > 32) return new Dec(V.UNKNOWN, 0);
        boolean earlierUndecided = false;
        for (int i = 0; i < rules.size(); i++) {
            GRule r = rules.get(i);
            if (Boolean.FALSE.equals(r.enabled())) continue;
            if (!decidable(r)) { earlierUndecided = true; continue; }
            if (!covers(r, w)) continue;
            Placement p = placement(r, sc);
            if (p == Placement.SKIP) { t.skips++; continue; }
            if (p == Placement.UNKNOWN) { earlierUndecided = true; continue; }
            if (isApply(r)) {
                t.descents++;
                boolean hasInline = r.children().stream().anyMatch(c -> !Boolean.FALSE.equals(c.enabled()));
                V child = hasInline ? decide(r.children(), sc, w, depth + 1, t).v() : V.UNKNOWN;
                if (earlierUndecided) { t.suppressed++; return new Dec(V.UNKNOWN, i); }
                return new Dec(child, i);
            }
            if (earlierUndecided) { t.suppressed++; return new Dec(V.UNKNOWN, i); }
            return new Dec("Accept".equals(r.action()) ? V.ALLOWED : V.DENIED, i);
        }
        return new Dec(V.UNKNOWN, rules.size());
    }

    private static Dec layerVerdict(List<GRule> rules, Check k, W w, Trace t) {
        if (!k.unresolved() && k.targets().size() > 1) {
            List<Dec> per = new ArrayList<>();
            for (String dev : k.targets()) per.add(decide(rules, new Scope(List.of(dev), Set.of(dev), false), w, 0, t));
            V v = per.stream().allMatch(d -> d.v() == V.DENIED) ? V.DENIED
                    : per.stream().allMatch(d -> d.v() == V.ALLOWED) ? V.ALLOWED : V.UNKNOWN;
            return new Dec(v, per.stream().mapToInt(Dec::idx).min().orElse(0));
        }
        return decide(rules, new Scope(k.targets(), k.raw(), k.unresolved()), w, 0, t);
    }

    private static OtherLayersVerdict refVerdict(Pkg p, int violating, Check k, W w, Trace t) {
        List<V> others = new ArrayList<>();
        for (int g = 0; g < p.layers().size(); g++) {
            if (g != violating) others.add(layerVerdict(p.layers().get(g), k, w, t).v());
        }
        if (others.contains(V.DENIED)) return OtherLayersVerdict.DENIED;
        if (others.stream().allMatch(v -> v == V.ALLOWED)) return OtherLayersVerdict.ALL_ALLOWED;
        return OtherLayersVerdict.UNKNOWN;
    }

    private static boolean anyOtherUnknown(Pkg p, int violating, Check k, W w) {
        for (int g = 0; g < p.layers().size(); g++) {
            if (g != violating && layerVerdict(p.layers().get(g), k, w, new Trace()).v() == V.UNKNOWN) return true;
        }
        return false;
    }

    // ---- Snapshot assembly (the stored shape of ordered and inline layers) -------------------------------------------

    private static Rule toRule(GRule g, int number, String label) {
        Map<String, List<String>> extras = new LinkedHashMap<>();
        extras.put("layer-name", List.of(label));
        if (!g.install().isEmpty()) extras.put("install-on", g.install());
        if (g.hasTime()) extras.put("time", List.of(ANY));
        if (g.vpn()) extras.put("vpn", List.of("vpn-x"));
        if (isApply(g)) extras.put("inline-layer", List.of("il-" + g.id()));
        return new Rule(g.id(), "uid-" + g.id(), number, "R-" + g.id(), g.enabled(), g.src(), g.dst(), g.svc(), g.app(),
                g.action(), "Log", "", extras);
    }

    private static void emit(List<GRule> rules, String label, String parent, List<Section> out, int[] counter) {
        List<Rule> current = new ArrayList<>();
        int number = 0;
        for (GRule g : rules) {
            current.add(toRule(g, ++number, label));
            if (isApply(g) && !g.children().isEmpty()) {
                out.add(new Section("sec-" + counter[0]++, label, "CP access layer", parent, current));
                current = new ArrayList<>();
                emit(g.children(), "Inline-" + g.id(), g.id(), out, counter);
            }
        }
        if (!current.isEmpty()) out.add(new Section("sec-" + counter[0]++, label, "CP access layer", parent, current));
    }

    private static PolicySnapshot snapshot(Pkg p, Map<String, PolicyObject> objects, List<CollectionFailure> failures) {
        List<Section> sections = new ArrayList<>();
        int[] counter = {0};
        for (int g = 0; g < p.layers().size(); g++) emit(p.layers().get(g), p.labels().get(g), null, sections, counter);
        Metadata meta = new Metadata("pol-ord-" + p.seed(), "src-1", "FW-TANGO-04", "CP", "dom-1", "DOM-BRAVO-02",
                "CP-Ordered", "2026-11-15T08:00:00Z", "art-1",
                List.of(new Target("gw-1", "FW-JULIET-06", "vsys1", "IN_SYNC"), new Target("gw-2", "FW-JULIET-07", "vsys1", "IN_SYNC")));
        return new PolicySnapshot(meta, sections, objects, failures);
    }

    private static PreparedPolicy prepare(Pkg p) {
        return ZoneMatrixPolicyBridge.prepare(snapshot(p, OBJECTS, List.of()), NOW);
    }

    /** Production id of each generated ordered layer, read from the classifier's own scoped rules. */
    private static int[] layerIds(PreparedPolicy prepared, Pkg p) {
        Map<String, Integer> byRule = new HashMap<>();
        for (ZoneMatrixPolicyBridge.ScopedRule sr : prepared.scopedRules()) {
            if (sr.cpOrderedLayer() >= 0 && sr.inlineParentPath().isEmpty()) byRule.put(sr.rule().id(), sr.cpOrderedLayer());
        }
        int[] ids = new int[p.layers().size()];
        for (int g = 0; g < ids.length; g++) {
            Integer id = byRule.get(p.layers().get(g).get(0).id());
            ids[g] = id == null ? -99 : id;
        }
        return ids;
    }

    // ---- Generator -------------------------------------------------------------------------------------------------

    private static final class Gen {
        final Random r;
        final long seed;
        int counter;

        Gen(long seed) {
            this.seed = seed;
            this.r = new Random(seed);
        }

        String id() { return "p" + seed + "-r" + counter++; }

        <T> T pick(List<T> list) { return list.get(r.nextInt(list.size())); }

        Cell cell(List<String> ok, List<String> bad) {
            int roll = r.nextInt(100);
            if (roll < 2) {
                return switch (r.nextInt(4)) {
                    case 0 -> new Cell(List.of(pick(bad)), false);
                    case 1 -> new Cell(List.of(pick(ok), pick(bad)), false);
                    case 2 -> new Cell(List.of(pick(ok)), true);
                    default -> new Cell(List.of(), false);
                };
            }
            if (roll < 30) return ANY_CELL;
            if (roll < 75) return new Cell(List.of(pick(ok)), false);
            return new Cell(List.of(pick(ok), pick(ok)), false);
        }

        Cell appCell() {
            int roll = r.nextInt(100);
            if (roll < 94) return NO_APP;
            if (roll < 98) return ANY_CELL;
            return new Cell(List.of("app-x"), false);
        }

        GRule cleanup() {
            int roll = r.nextInt(100);
            String action = roll < 45 ? "Drop" : roll < 85 ? "Accept" : "Reject";
            List<String> install = r.nextInt(100) < 85 ? List.of("policy-targets") : pick(INSTALLS);
            return new GRule(id(), Boolean.TRUE, ANY_CELL, ANY_CELL, ANY_CELL, NO_APP, action, install, true, false, List.of());
        }

        GRule rule(int depth) {
            int roll = r.nextInt(100);
            Boolean enabled = roll < 6 ? Boolean.FALSE : roll < 7 ? null : Boolean.TRUE;
            String action;
            int a = r.nextInt(100);
            if (a < 45) action = "Accept";
            else if (a < 75) action = "Drop";
            else if (a < 85) action = "Reject";
            else if (a < 95 && depth < 2) action = "Apply Layer";
            else if (a < 97) action = "Inform";
            else action = r.nextBoolean() ? "Ask" : "Accept";
            List<GRule> children = List.of();
            String id = id();
            if ("Apply Layer".equals(action) && r.nextInt(100) < 80) children = layer(depth + 1, 2, 5, 50);
            return new GRule(id, enabled, cell(ADDR_OK, ADDR_BAD), cell(ADDR_OK, ADDR_BAD), cell(SVC_OK, SVC_BAD), appCell(),
                    action, pick(INSTALLS), r.nextInt(100) >= 3, r.nextInt(100) < 2, children);
        }

        List<GRule> layer(int depth, int min, int max, int cleanupPercent) {
            int n = min + r.nextInt(max - min + 1);
            List<GRule> rules = new ArrayList<>();
            for (int i = 0; i < n; i++) rules.add(rule(depth));
            if (r.nextInt(100) < cleanupPercent) rules.set(n - 1, cleanup());
            return rules;
        }

        Pkg pkg() {
            int layers = 2 + r.nextInt(3);
            List<String> labels = new ArrayList<>(LABELS);
            Collections.shuffle(labels, r);
            List<List<GRule>> all = new ArrayList<>();
            for (int g = 0; g < layers; g++) all.add(layer(0, 3, 8, 85));
            return new Pkg(seed, List.copyOf(labels.subList(0, layers)), all);
        }

        long pointIn(List<long[]> ranges) {
            long[] iv = ranges.get(r.nextInt(ranges.size()));
            return iv[0] + (long) (r.nextDouble() * (iv[1] - iv[0] + 1));
        }

        List<W> witnesses(Pkg p) {
            List<Long> edges = new ArrayList<>();
            for (List<long[]> ranges : ADDR.values()) for (long[] iv : ranges) Collections.addAll(edges, iv[0] - 1, iv[0], iv[1], iv[1] + 1);
            List<Long> portEdges = new ArrayList<>(List.of(0L, 1L, 65535L));
            for (Map<String, List<long[]>> m : SVC.values()) {
                for (List<long[]> ranges : m.values()) {
                    for (long[] iv : ranges) {
                        for (long e : new long[] {iv[0] - 1, iv[0], iv[1], iv[1] + 1}) if (e >= 0 && e <= 65535) portEdges.add(e);
                    }
                }
            }
            List<W> out = new ArrayList<>();
            for (long port : new long[] {0, 1, 65535}) out.add(new W(pick(edges), pick(edges), r.nextBoolean() ? "tcp" : "udp", port));
            for (int i = 0; i < 5; i++) out.add(new W(pick(edges), pick(edges), r.nextBoolean() ? "tcp" : "udp", pick(portEdges)));
            List<GRule> flat = new ArrayList<>();
            p.layers().forEach(l -> flatten(l, flat));
            while (out.size() < WITNESSES) {
                GRule base = pick(flat);
                AddrRes s = resolveAddr(base.src());
                AddrRes d = resolveAddr(base.dst());
                SvcRes v = resolveSvc(base.svc());
                long src = s == null || s.ranges().isEmpty() ? pick(edges) : pointIn(s.ranges());
                long dst = d == null || d.ranges().isEmpty() ? pick(edges) : pointIn(d.ranges());
                String proto = r.nextBoolean() ? "tcp" : "udp";
                long port = r.nextInt(65536);
                if (v != null && !v.ranges().isEmpty()) {
                    List<String> protos = new ArrayList<>(new TreeMap<>(v.ranges()).keySet());
                    proto = pick(protos);
                    port = pointIn(v.ranges().get(proto));
                }
                out.add(new W(src, dst, proto, port));
            }
            return out;
        }
    }

    private static void flatten(List<GRule> rules, List<GRule> out) {
        for (GRule g : rules) {
            out.add(g);
            flatten(g.children(), out);
        }
    }

    private static Check check(long seed, int g, int wi) {
        Random r = new Random(seed * 1_000_003L + g * 131L + wi);
        int t = r.nextInt(100);
        List<String> targets = t < 15 ? List.of() : t < 45 ? List.of("gw-1") : t < 70 ? List.of("gw-2") : List.of("gw-1", "gw-2");
        int q = r.nextInt(100);
        Set<String> raw = q < 20 ? Set.of() : q < 50 ? Set.of("policy-targets") : q < 70 ? Set.of("gw-1")
                : q < 85 ? Set.of("gw-1", "gw-2") : Set.of(ANY);
        return new Check(targets, raw, r.nextInt(100) < 15);
    }

    // ---- Corpus ----------------------------------------------------------------------------------------------------

    private static final class Case {
        Pkg pkg;
        PreparedPolicy prepared;
        int[] ids;
        List<W> ws;
        OtherLayersVerdict[][] ref;
        OtherLayersVerdict[][] prod;
        Check[][] chk;
    }

    private static final class Stats {
        final Map<OtherLayersVerdict, Integer> verdicts = new HashMap<>();
        int checks;
        int packagesWithInlineLayer;
        int packagesWithSkip;
        int packagesWithSuppressedDecision;
        int deniedWhileAnotherLayerUnknown;
        int multiTargetChecks;
        int retryPathRules;
        int disabledRules;
        int undecidableRules;
    }

    private static final class Corpus {
        static final List<Case> CASES = new ArrayList<>();
        static final Stats STATS = new Stats();

        static {
            for (int i = 0; i < PACKAGES; i++) {
                long seed = SEED_BASE + i;
                Gen gen = new Gen(seed);
                Case c = new Case();
                c.pkg = gen.pkg();
                c.ws = gen.witnesses(c.pkg);
                c.prepared = prepare(c.pkg);
                c.ids = layerIds(c.prepared, c.pkg);
                int layers = c.pkg.layers().size();
                c.ref = new OtherLayersVerdict[layers][WITNESSES];
                c.prod = new OtherLayersVerdict[layers][WITNESSES];
                c.chk = new Check[layers][WITNESSES];
                Trace trace = new Trace();
                for (int g = 0; g < layers; g++) {
                    for (int wi = 0; wi < WITNESSES; wi++) {
                        Check k = check(seed, g, wi);
                        c.chk[g][wi] = k;
                        W w = c.ws.get(wi);
                        OtherLayersVerdict ref = refVerdict(c.pkg, g, k, w, trace);
                        c.ref[g][wi] = ref;
                        c.prod[g][wi] = production(c, g, k, w.service(), w);
                        STATS.verdicts.merge(ref, 1, Integer::sum);
                        STATS.checks++;
                        if (!k.unresolved() && k.targets().size() > 1) STATS.multiTargetChecks++;
                        if (ref == OtherLayersVerdict.DENIED && anyOtherUnknown(c.pkg, g, k, w)) STATS.deniedWhileAnotherLayerUnknown++;
                    }
                }
                List<GRule> flat = new ArrayList<>();
                c.pkg.layers().forEach(l -> flatten(l, flat));
                if (flat.stream().anyMatch(r -> isApply(r) && !r.children().isEmpty())) STATS.packagesWithInlineLayer++;
                if (trace.skips > 0) STATS.packagesWithSkip++;
                if (trace.suppressed > 0) STATS.packagesWithSuppressedDecision++;
                STATS.disabledRules += (int) flat.stream().filter(r -> Boolean.FALSE.equals(r.enabled())).count();
                STATS.undecidableRules += (int) flat.stream().filter(r -> !Boolean.FALSE.equals(r.enabled()) && !decidable(r)).count();
                STATS.retryPathRules += (int) flat.stream().filter(r -> r.install().contains("policy-targets")).count();
                CASES.add(c);
            }
        }
    }

    private static OtherLayersVerdict production(Case c, int g, Check k, String service, W w) {
        return ZoneMatrixPolicyBridge.checkOtherOrderedLayers(c.prepared, c.ids[g], k.targets(), k.raw(), k.unresolved(),
                w.src(), w.dst(), service);
    }

    private static OtherLayersVerdict production(PreparedPolicy prepared, int id, Check k, W w, String service) {
        return ZoneMatrixPolicyBridge.checkOtherOrderedLayers(prepared, id, k.targets(), k.raw(), k.unresolved(),
                w.src(), w.dst(), service);
    }

    // ---- Failure text ------------------------------------------------------------------------------------------------

    private static String describe(Pkg p) {
        StringBuilder sb = new StringBuilder("seed=" + p.seed() + "\n");
        for (int g = 0; g < p.layers().size(); g++) {
            sb.append(" layer ").append(g).append(" [").append(p.labels().get(g)).append("]\n");
            describeRules(p.layers().get(g), "  ", sb);
        }
        return sb.toString();
    }

    private static void describeRules(List<GRule> rules, String indent, StringBuilder sb) {
        for (GRule r : rules) {
            sb.append(indent).append(r.id()).append(' ').append(r.action()).append(" enabled=").append(r.enabled())
                    .append(" src=").append(r.src()).append(" dst=").append(r.dst()).append(" svc=").append(r.svc())
                    .append(" app=").append(r.app().refs()).append(" install=").append(r.install())
                    .append(" time=").append(r.hasTime()).append(" vpn=").append(r.vpn()).append('\n');
            describeRules(r.children(), indent + "    ", sb);
        }
    }

    private static void ensure(boolean ok, Supplier<String> what) {
        if (!ok) fail(what.get());
    }

    private static String context(Case c, int g, int wi) {
        return "violating layer " + g + " witness " + c.ws.get(wi) + " check " + c.chk[g][wi] + "\n" + describe(c.pkg);
    }

    // ---- Differential ----------------------------------------------------------------------------------------------

    @Test
    void differential_productionEqualsTheContractModelOnEveryLayerAndWitness() {
        for (Case c : Corpus.CASES) {
            ensure(c.prepared.orderedLayerCount() == c.pkg.layers().size() && c.prepared.orderedLayerLookup() != null,
                    () -> "generator and classifier disagree on the ordered layer count\n" + describe(c.pkg));
            ensure(Arrays.stream(c.ids).allMatch(id -> id >= 0) && Arrays.stream(c.ids).distinct().count() == c.ids.length,
                    () -> "ordered layer ids not proven " + Arrays.toString(c.ids) + "\n" + describe(c.pkg));
            for (int g = 0; g < c.pkg.layers().size(); g++) {
                for (int wi = 0; wi < WITNESSES; wi++) {
                    int gg = g, ww = wi;
                    ensure(c.ref[g][wi] == c.prod[g][wi],
                            () -> "production " + c.prod[gg][ww] + " but contract model " + c.ref[gg][ww] + "\n" + context(c, gg, ww));
                }
            }
        }
    }

    @Test
    void observation_deniedEvenThoughAnotherLayerIsUnknown() {
        // Contract 5.5 names DENIED and UNKNOWN as separate flags but does not rank them when one finding has both
        // another layer that drops and another layer that is unproven. The lookup answers DENIED (a drop in any layer
        // drops the packet). Question for the PO: is DENIED_BY_OTHER_ORDERED_LAYER the intended flag in that case?
        int seen = 0;
        for (Case c : Corpus.CASES) {
            for (int g = 0; g < c.pkg.layers().size(); g++) {
                for (int wi = 0; wi < WITNESSES; wi++) {
                    if (c.ref[g][wi] == OtherLayersVerdict.DENIED && anyOtherUnknown(c.pkg, g, c.chk[g][wi], c.ws.get(wi))) {
                        seen++;
                        int gg = g, ww = wi;
                        ensure(c.prod[g][wi] == OtherLayersVerdict.DENIED, () -> "expected DENIED\n" + context(c, gg, ww));
                    }
                }
            }
        }
        assertTrue(seen >= 100, "cases with a drop and an unknown layer: " + seen);
    }

    // ---- Properties ------------------------------------------------------------------------------------------------

    @Test
    void property_verdictNeverDependsOnTheOrderOfTheLayers() {
        int permuted = 0;
        for (Case c : Corpus.CASES) {
            Random r = new Random(c.pkg.seed() * 7 + 1);
            int n = c.pkg.layers().size();
            List<Integer> order = new ArrayList<>();
            for (int i = 0; i < n; i++) order.add(i);
            Collections.shuffle(order, r);
            if (order.equals(List.of(0, 1)) || order.equals(List.of(0, 1, 2)) || order.equals(List.of(0, 1, 2, 3))) Collections.rotate(order, 1);
            List<String> labels = new ArrayList<>();
            List<List<GRule>> layers = new ArrayList<>();
            for (int old : order) {
                labels.add(c.pkg.labels().get(old));
                layers.add(c.pkg.layers().get(old));
            }
            Pkg shuffled = new Pkg(c.pkg.seed(), labels, layers);
            PreparedPolicy prepared = prepare(shuffled);
            int[] ids = layerIds(prepared, shuffled);
            permuted++;
            for (int newG = 0; newG < n; newG++) {
                int oldG = order.get(newG);
                for (int wi = 0; wi < WITNESSES; wi++) {
                    OtherLayersVerdict got = production(prepared, ids[newG], c.chk[oldG][wi], c.ws.get(wi), c.ws.get(wi).service());
                    int og = oldG, ww = wi;
                    ensure(got == c.prod[oldG][wi],
                            () -> "order " + order + ": " + got + " after reordering, " + c.prod[og][ww] + " before\n" + context(c, og, ww));
                }
            }
        }
        assertEquals(PACKAGES, permuted);
    }

    private static GRule neutralRule(Random r, String id, W w) {
        String action = List.of("Accept", "Drop", "Reject", "Apply Layer").get(r.nextInt(4));
        List<String> install = DECIDABLE_INSTALLS.get(r.nextInt(DECIDABLE_INSTALLS.size()));
        List<GRule> children = isApplyName(action)
                ? List.of(new GRule(id + "c", Boolean.TRUE, ANY_CELL, ANY_CELL, ANY_CELL, NO_APP, "Drop", List.of("policy-targets"), true, false, List.of()))
                : List.of();
        Cell src = ANY_CELL;
        Cell dst = ANY_CELL;
        Cell svc = ANY_CELL;
        switch (r.nextInt(3)) {
            case 0 -> svc = new Cell(List.of("tcp".equals(w.proto()) ? "s-u-all" : "s-t-all"), false);
            case 1 -> src = new Cell(List.of(disjointFrom(r, w.src())), false);
            default -> dst = new Cell(List.of(disjointFrom(r, w.dst())), false);
        }
        return new GRule(id, Boolean.TRUE, src, dst, svc, NO_APP, action, install, true, false, children);
    }

    private static boolean isApplyName(String action) { return "Apply Layer".equals(action); }

    private static String disjointFrom(Random r, long point) {
        List<String> candidates = new ArrayList<>();
        for (String id : ADDR_OK) if (!in(ADDR.get(id), point)) candidates.add(id);
        return candidates.get(r.nextInt(candidates.size()));
    }

    @Test
    void property_addingARuleThatCannotMatchTheWitnessNeverChangesTheVerdict() {
        for (Case c : Corpus.CASES) {
            Random r = new Random(c.pkg.seed() * 11 + 3);
            int layers = c.pkg.layers().size();
            int g = r.nextInt(layers);
            int wi = r.nextInt(WITNESSES);
            int target = r.nextInt(layers);   // may be the violating layer itself: the check ignores it
            int pos = r.nextInt(c.pkg.layers().get(target).size() + 1);
            Pkg next = c.pkg.withInserted(target, pos, neutralRule(r, "neutral-" + c.pkg.seed(), c.ws.get(wi)));
            PreparedPolicy prepared = prepare(next);
            int[] ids = layerIds(prepared, next);
            OtherLayersVerdict got = production(prepared, ids[g], c.chk[g][wi], c.ws.get(wi), c.ws.get(wi).service());
            ensure(got == c.prod[g][wi],
                    () -> "a rule that cannot match changed the verdict " + c.prod[g][wi] + " -> " + got + " (inserted in layer " + target
                            + " at " + pos + ")\n" + context(c, g, wi) + "after:\n" + describe(next));
            ensure(got == refVerdict(next, g, c.chk[g][wi], c.ws.get(wi), new Trace()), () -> "model disagrees after insertion\n" + describe(next));
        }
    }

    private static GRule undecidableRule(Random r, String id) {
        String action = r.nextBoolean() ? "Accept" : "Drop";
        Boolean enabled = Boolean.TRUE;
        Cell src = ANY_CELL;
        Cell svc = ANY_CELL;
        List<String> install = List.of("policy-targets");
        boolean time = true;
        switch (r.nextInt(6)) {
            case 0 -> src = new Cell(List.of("dyn-addr"), false);
            case 1 -> svc = new Cell(List.of("s-dyn"), false);
            case 2 -> enabled = null;
            case 3 -> action = "Inform";
            case 4 -> install = List.of("gw-ghost");
            default -> time = false;
        }
        return new GRule(id, enabled, src, ANY_CELL, svc, NO_APP, action, install, time, false, List.of());
    }

    @Test
    void property_anUndecidableRuleAboveTheDecidingRuleNeverTurnsUnknownIntoAllAllowed() {
        int decidedBefore = 0;
        for (Case c : Corpus.CASES) {
            Random r = new Random(c.pkg.seed() * 13 + 5);
            int layers = c.pkg.layers().size();
            int g = r.nextInt(layers);
            int wi = r.nextInt(WITNESSES);
            int other = (g + 1 + r.nextInt(layers - 1)) % layers;
            Check k = c.chk[g][wi];
            W w = c.ws.get(wi);
            Dec before = layerVerdict(c.pkg.layers().get(other), k, w, new Trace());
            if (before.v() != V.UNKNOWN) decidedBefore++;
            Pkg next = c.pkg.withInserted(other, before.idx(), undecidableRule(r, "undecidable-" + c.pkg.seed()));
            PreparedPolicy prepared = prepare(next);
            int[] ids = layerIds(prepared, next);
            OtherLayersVerdict got = production(prepared, ids[g], k, w, w.service());
            ensure(got != OtherLayersVerdict.ALL_ALLOWED,
                    () -> "an undecidable rule above the deciding rule left ALL_ALLOWED (layer " + other + " at " + before.idx() + ")\n"
                            + context(c, g, wi) + "after:\n" + describe(next));
            ensure(got == refVerdict(next, g, k, w, new Trace()), () -> "model disagrees after insertion\n" + describe(next));
            ensure(layerVerdict(next.layers().get(other), k, w, new Trace()).v() == V.UNKNOWN,
                    () -> "model: the layer is not UNKNOWN after the insertion\n" + describe(next));
        }
        assertTrue(decidedBefore >= 100, "layers that were decided before the insertion: " + decidedBefore);
    }

    @Test
    void serviceStringsThatAreNotTcpOrUdpPortAreUnknown() {
        List<String> garbage = new ArrayList<>(Arrays.asList("icmp/8", "tcp/70000", "tcp/65536", "tcp/01", "udp/00", "tcp/-1", "tcp/",
                "tcp", "udp/ 53", "tcp/80 ", "TCP/80", "sctp/80", "tcp/80/81", "tcp/8o", "", " ", "tcp/0x50", "icmp", "tcp/\uFF11\uFF12"));
        garbage.add(null);
        int exercised = 0;
        for (Case c : Corpus.CASES) {
            for (int g = 0; g < c.pkg.layers().size() && exercised < 700; g++) {
                for (int wi = 0; wi < WITNESSES; wi++) {
                    if (c.ref[g][wi] != OtherLayersVerdict.ALL_ALLOWED) continue;
                    for (String bad : garbage) {
                        OtherLayersVerdict got = production(c, g, c.chk[g][wi], bad, c.ws.get(wi));
                        int gg = g, ww = wi;
                        ensure(got == OtherLayersVerdict.UNKNOWN, () -> "service \"" + bad + "\" answered " + got + "\n" + context(c, gg, ww));
                    }
                    exercised++;
                }
            }
        }
        assertTrue(exercised >= 400, "ALL_ALLOWED cases exercised: " + exercised);
    }

    @Test
    void aSnapshotWithACollectionFailureIsUnknown() {
        int exercised = 0;
        for (Case c : Corpus.CASES) {
            for (int g = 0; g < c.pkg.layers().size() && exercised < 150; g++) {
                for (int wi = 0; wi < WITNESSES; wi++) {
                    if (c.ref[g][wi] != OtherLayersVerdict.ALL_ALLOWED) continue;
                    PreparedPolicy failed = ZoneMatrixPolicyBridge.prepare(
                            snapshot(c.pkg, OBJECTS, List.of(new CollectionFailure("layer-ref-1", "LAYER_TIMEOUT"))), NOW);
                    OtherLayersVerdict got = production(failed, layerIds(failed, c.pkg)[g], c.chk[g][wi], c.ws.get(wi), c.ws.get(wi).service());
                    int gg = g, ww = wi;
                    ensure(got == OtherLayersVerdict.UNKNOWN, () -> "collection failure answered " + got + "\n" + context(c, gg, ww));
                    exercised++;
                    break;
                }
            }
        }
        assertTrue(exercised >= 100, "ALL_ALLOWED cases exercised: " + exercised);
    }

    @Test
    void observation_advisoryCollectionFailureAlsoMakesTheAnswerUnknown() {
        // PolicySnapshot.ruleComplete() treats POLICY_HITS_UNAVAILABLE as advisory (every rule collected); the ordered-layer
        // lookup refuses ANY failure. That is fail-closed, but the contract only says "incomplete snapshot".
        // Question for the PO: should a hit-counter-only failure keep the witness check usable?
        for (Case c : Corpus.CASES) {
            for (int g = 0; g < c.pkg.layers().size(); g++) {
                for (int wi = 0; wi < WITNESSES; wi++) {
                    if (c.ref[g][wi] != OtherLayersVerdict.ALL_ALLOWED) continue;
                    PreparedPolicy advisory = ZoneMatrixPolicyBridge.prepare(
                            snapshot(c.pkg, OBJECTS, List.of(new CollectionFailure("layer-ref-1", "POLICY_HITS_UNAVAILABLE"))), NOW);
                    assertTrue(advisory.snapshot().ruleComplete());
                    assertEquals(OtherLayersVerdict.UNKNOWN,
                            production(advisory, layerIds(advisory, c.pkg)[g], c.chk[g][wi], c.ws.get(wi), c.ws.get(wi).service()));
                    return;
                }
            }
        }
        fail("no ALL_ALLOWED case found");
    }

    @Test
    void aSingleOrderedLayerOrANegativeViolatingLayerIsAllAllowed() {
        int single = 0;
        for (Case c : Corpus.CASES) {
            Pkg one = new Pkg(c.pkg.seed(), c.pkg.labels().subList(0, 1), List.of(c.pkg.layers().get(0)));
            PreparedPolicy prepared = prepare(one);
            assertEquals(1, prepared.orderedLayerCount());
            for (int wi = 0; wi < WITNESSES; wi++) {
                for (String service : Arrays.asList(c.ws.get(wi).service(), "icmp/8", "tcp/70000", "", null)) {
                    int ww = wi;
                    ensure(production(prepared, 0, c.chk[0][wi], c.ws.get(wi), service) == OtherLayersVerdict.ALL_ALLOWED,
                            () -> "single layer not ALL_ALLOWED for " + service + "\n" + context(c, 0, ww));
                    ensure(production(prepared, -1, c.chk[0][wi], c.ws.get(wi), service) == OtherLayersVerdict.ALL_ALLOWED,
                            () -> "single layer, negative layer not ALL_ALLOWED for " + service + "\n" + context(c, 0, ww));
                }
            }
            single++;
        }
        assertEquals(PACKAGES, single);
        int negative = 0;
        for (Case c : Corpus.CASES) {
            for (int g = 0; g < c.pkg.layers().size() && negative < 300; g++) {
                for (int wi = 0; wi < WITNESSES; wi++) {
                    if (c.ref[g][wi] == OtherLayersVerdict.ALL_ALLOWED) continue;
                    // a verdict that is not ALL_ALLOWED with the real layer, ALL_ALLOWED with a negative violating layer
                    OtherLayersVerdict got = production(c.prepared, -1, c.chk[g][wi], c.ws.get(wi), c.ws.get(wi).service());
                    int gg = g, ww = wi;
                    ensure(got == OtherLayersVerdict.ALL_ALLOWED, () -> "negative layer answered " + got + "\n" + context(c, gg, ww));
                    negative++;
                    break;
                }
            }
        }
        assertTrue(negative >= 150, "negative-layer cases exercised: " + negative);
    }

    // ---- Evaluator link --------------------------------------------------------------------------------------------

    private static ZoneMatrixContent denyAllThreeZones() {
        List<ZoneMatrixContent.Zone> zones = List.of(
                new ZoneMatrixContent.Zone("00000000-0000-4000-8000-000000000001", "Z-ALPHA-01", "", null, List.of(ZoneBlock.parse("192.0.2.0/24"))),
                new ZoneMatrixContent.Zone("00000000-0000-4000-8000-000000000002", "Z-ALPHA-02", "", null, List.of(ZoneBlock.parse("198.51.100.0/24"))),
                new ZoneMatrixContent.Zone("00000000-0000-4000-8000-000000000003", "Z-ALPHA-03", "", null, List.of(ZoneBlock.parse("203.0.113.0/24"))));
        return new ZoneMatrixContent(zones, new ZoneMatrixContent.Matrix("DENY_ALL", "MEDIUM", null, List.of(), List.of()));
    }

    @Test
    void evaluatorLink_flagsAndHeadlineFollowTheModelVerdictOfEveryWitness() {
        // Per finding the evaluator checks every violated cell's witness: any ALL_ALLOWED witness proves the violation
        // (headline); otherwise any UNKNOWN witness gives OTHER_ORDERED_LAYERS_UNKNOWN; otherwise DENIED_BY_OTHER_ORDERED_LAYER.
        // The contract speaks of "the witness tuple" of a finding; the aggregation across several violated cells is what
        // the evaluator does today (observation, listed for the PO).
        ZoneMatrixEvaluator.CompiledVersion compiled = ZoneMatrixEvaluator.compile("v-oracle", 1, denyAllThreeZones());
        int violating = 0, deniedFlag = 0, unknownFlag = 0, noFlag = 0;
        for (int i = 0; i < 40; i++) {
            Case c = Corpus.CASES.get(i);
            ZoneMatrixEvaluator.EvaluationResult res = ZoneMatrixEvaluator.evaluate(
                    snapshot(c.pkg, OBJECTS, List.of()), compiled, NOW);
            ensure(res.evaluated(), () -> "not evaluated: " + res.notEvaluatedReason() + "\n" + describe(c.pkg));
            Map<String, GRule> byId = new HashMap<>();
            Map<String, Integer> layerOf = new HashMap<>();
            for (int g = 0; g < c.pkg.layers().size(); g++) {
                List<GRule> flat = new ArrayList<>();
                flatten(c.pkg.layers().get(g), flat);
                for (GRule r : flat) { byId.put(r.id(), r); layerOf.put(r.id(), g); }
            }
            Set<String> headline = new LinkedHashSet<>();
            Set<String> outside = new LinkedHashSet<>();
            for (ZoneMatrixEvaluator.RuleEvaluation re : res.rules()) {
                if (!ZoneMatrixEvaluator.OUTCOME_VIOLATION.equals(re.outcome())) {
                    ensure(!re.flags().contains("DENIED_BY_OTHER_ORDERED_LAYER") && !re.flags().contains("OTHER_ORDERED_LAYERS_UNKNOWN"),
                            () -> "ordered-layer flag on a non-violating rule " + re.ruleId() + "\n" + describe(c.pkg));
                    continue;
                }
                violating++;
                GRule rule = byId.get(re.ruleId());
                int g = layerOf.get(re.ruleId());
                Check k = new Check(re.targetDeviceIds(), rule.install().isEmpty() ? Set.of() : Set.copyOf(rule.install()),
                        re.flags().contains("INSTALL_ON_UNRESOLVED"));
                boolean anyAllowed = false, anyUnknown = false;
                for (ZoneMatrixEvaluator.CellViolation cv : re.violatedCells()) {
                    ZoneMatrixEvaluator.Witness cw = cv.witness();
                    String[] svc = cw.service().split("/");
                    W w = new W(cw.sampleSourceIp(), cw.sampleDestinationIp(), svc[0], Long.parseLong(svc[1]));
                    OtherLayersVerdict v = refVerdict(c.pkg, g, k, w, new Trace());
                    anyAllowed |= v == OtherLayersVerdict.ALL_ALLOWED;
                    anyUnknown |= v == OtherLayersVerdict.UNKNOWN;
                }
                boolean wantDenied = !anyAllowed && !anyUnknown && !re.violatedCells().isEmpty();
                boolean wantUnknown = !anyAllowed && anyUnknown;
                boolean gotDenied = re.flags().contains("DENIED_BY_OTHER_ORDERED_LAYER");
                boolean gotUnknown = re.flags().contains("OTHER_ORDERED_LAYERS_UNKNOWN");
                ensure(gotDenied == wantDenied && gotUnknown == wantUnknown && !(gotDenied && gotUnknown),
                        () -> "rule " + re.ruleId() + " flags " + re.flags() + " but the model wants denied=" + wantDenied + " unknown="
                                + wantUnknown + " (" + re.violatedCells().size() + " cells, check " + k + ")\n" + describe(c.pkg));
                if (gotDenied) deniedFlag++; else if (gotUnknown) unknownFlag++; else noFlag++;
                if (gotDenied || gotUnknown) outside.add(re.ruleUid()); else headline.add(re.ruleUid());
            }
            outside.removeAll(headline);
            ensure(res.headline().distinctViolatingRules() == headline.size(),
                    () -> "headline " + res.headline().distinctViolatingRules() + " but " + headline.size() + " unflagged violating rules\n" + describe(c.pkg));
            ensure(res.headline().outsideHeadlineOrderedLayer() == outside.size(),
                    () -> "outside-headline count " + res.headline().outsideHeadlineOrderedLayer() + " but " + outside.size() + "\n" + describe(c.pkg));
        }
        assertTrue(violating >= 60, "violating findings checked: " + violating);
        assertTrue(deniedFlag >= 5 && unknownFlag >= 5 && noFlag >= 5,
                "flag mix denied=" + deniedFlag + " unknown=" + unknownFlag + " none=" + noFlag);
    }

    // ---- Budget and depth ------------------------------------------------------------------------------------------

    private static GRule acceptAny(String id) {
        return new GRule(id, Boolean.TRUE, ANY_CELL, ANY_CELL, ANY_CELL, NO_APP, "Accept", List.of("policy-targets"), true, false, List.of());
    }

    private static GRule applyLayer(String id, List<GRule> children) {
        return new GRule(id, Boolean.TRUE, ANY_CELL, ANY_CELL, ANY_CELL, NO_APP, "Apply Layer", List.of("policy-targets"), true, false, children);
    }

    private static Pkg chain(int levels) {
        List<GRule> inner = List.of(acceptAny("chain-leaf"));
        for (int i = levels; i >= 1; i--) inner = List.of(applyLayer("chain-" + i, inner));
        return new Pkg(1L, List.of("Network", "Application"), List.of(List.of(acceptAny("top")), inner));
    }

    private static OtherLayersVerdict chainVerdict(int levels) {
        Pkg p = chain(levels);
        PreparedPolicy prepared = prepare(p);
        int[] ids = layerIds(prepared, p);
        return production(prepared, ids[0], new Check(List.of(), Set.of(), false), new W(ip("192.0.2.1"), ip("198.51.100.1"), "tcp", 80), "tcp/80");
    }

    @Test
    void deepApplyLayerChainsAreUnknownNeverDecidedAndNeverAnException() {
        assertEquals(OtherLayersVerdict.ALL_ALLOWED, chainVerdict(5), "control: a short chain decides");
        for (int levels : new int[] {33, 34, 40, 64}) {
            assertEquals(OtherLayersVerdict.UNKNOWN, chainVerdict(levels), levels + " nested inline layers");
        }
    }

    @Test
    void observation_depthGuardBoundaryIs32() {
        // The lookup stops descending past 32 nested inline layers; the contract does not name a number.
        // Question for the PO: is 32 the intended bound?
        assertEquals(OtherLayersVerdict.ALL_ALLOWED, chainVerdict(32));
        assertEquals(OtherLayersVerdict.UNKNOWN, chainVerdict(33));
    }

    @Test
    void workBudgetExceededIsUnknown() {
        Map<String, PolicyObject> objects = new LinkedHashMap<>(OBJECTS);
        List<String> members = new ArrayList<>();
        for (int i = 0; i < 120; i++) {
            String id = "big-" + i;
            objects.put(id, new PolicyObject(id, id, "address", List.of(), List.of("ip-netmask: 192.0.2." + (2 * i) + "/32"), "RESOLVED"));
            members.add(id);
        }
        objects.put("big-grp", new PolicyObject("big-grp", "BIG-GRP", "group", members, List.of(), "RESOLVED"));
        List<GRule> rules = new ArrayList<>();
        for (int i = 0; i < 300; i++) {
            rules.add(new GRule("big-r" + i, Boolean.TRUE, new Cell(List.of("big-grp"), false), ANY_CELL, ANY_CELL, NO_APP, "Drop",
                    List.of("policy-targets"), true, false, List.of()));
        }
        rules.add(acceptAny("big-clean"));
        Pkg p = new Pkg(2L, List.of("Network", "Application"), List.of(List.of(acceptAny("big-top")), rules));
        PreparedPolicy prepared = ZoneMatrixPolicyBridge.prepare(snapshot(p, objects, List.of()), NOW);
        int[] ids = layerIds(prepared, p);
        W w = new W(ip("192.0.2.241"), ip("198.51.100.1"), "tcp", 80);   // odd address: no big-grp range covers it
        for (int devices : new int[] {1, 3}) {
            Check k = check(devices);
            assertEquals(OtherLayersVerdict.ALL_ALLOWED, production(prepared, ids[0], k, w, "tcp/80"), "control with " + devices + " gateways");
        }
        // 300 rules x 121 units x 40 gateways is about 1.45 million units, above the 1,000,000 unit budget of one check.
        assertEquals(OtherLayersVerdict.UNKNOWN, production(prepared, ids[0], check(40), w, "tcp/80"),
                "the same rulebase over 40 gateways exceeds the work budget");
    }

    private static Check check(int devices) {
        List<String> targets = new ArrayList<>();
        for (int i = 0; i < devices; i++) targets.add("dev-" + i);
        return new Check(targets, Set.of(), false);
    }

    // ---- Observations that need their own small package -------------------------------------------------------------

    @Test
    void observation_icmpServiceRuleAboveMakesTheLayerUnknown() {
        // A rule on an ICMP service cannot match a TCP or UDP witness, yet the lookup resolves services for TCP and UDP only,
        // so such a rule counts as undecidable and the layer below it is UNKNOWN. Fail-closed; the contract only lists
        // "no TCP/UDP witness" as an UNKNOWN reason. Question for the PO: should an ICMP rule be skipped for a TCP/UDP witness?
        Map<String, PolicyObject> objects = new LinkedHashMap<>(OBJECTS);
        objects.put("s-icmp", new PolicyObject("s-icmp", "S-ICMP", "service", List.of(),
                List.of("protocol: icmp", "icmp-type: 8", "icmp-code: 0"), "RESOLVED"));
        GRule icmp = new GRule("icmp-r", Boolean.TRUE, ANY_CELL, ANY_CELL, new Cell(List.of("s-icmp"), false), NO_APP, "Drop",
                List.of("policy-targets"), true, false, List.of());
        Pkg p = new Pkg(3L, List.of("Network", "Application"), List.of(List.of(acceptAny("icmp-top")), List.of(icmp, acceptAny("icmp-clean"))));
        PreparedPolicy prepared = ZoneMatrixPolicyBridge.prepare(snapshot(p, objects, List.of()), NOW);
        int[] ids = layerIds(prepared, p);
        W w = new W(ip("192.0.2.1"), ip("198.51.100.1"), "tcp", 80);
        assertEquals(OtherLayersVerdict.UNKNOWN, production(prepared, ids[0], check(1), w, "tcp/80"));
    }

    // ---- Non-vacuity -----------------------------------------------------------------------------------------------

    @Test
    void nonVacuity_everyBranchOfTheModelIsExercised() {
        Stats s = Corpus.STATS;
        int allowed = s.verdicts.getOrDefault(OtherLayersVerdict.ALL_ALLOWED, 0);
        int denied = s.verdicts.getOrDefault(OtherLayersVerdict.DENIED, 0);
        int unknown = s.verdicts.getOrDefault(OtherLayersVerdict.UNKNOWN, 0);
        String counts = "checks=" + s.checks + " allowed=" + allowed + " denied=" + denied + " unknown=" + unknown
                + " inlinePackages=" + s.packagesWithInlineLayer + " skipPackages=" + s.packagesWithSkip
                + " suppressedPackages=" + s.packagesWithSuppressedDecision + " deniedAndUnknown=" + s.deniedWhileAnotherLayerUnknown
                + " multiTarget=" + s.multiTargetChecks + " retryRules=" + s.retryPathRules + " disabled=" + s.disabledRules
                + " undecidable=" + s.undecidableRules;
        assertTrue(s.checks >= PACKAGES * WITNESSES * 2, counts);
        assertTrue(allowed >= 600, "ALL_ALLOWED " + counts);
        assertTrue(denied >= 1500, "DENIED " + counts);
        assertTrue(unknown >= 1500, "UNKNOWN " + counts);
        assertTrue(s.packagesWithInlineLayer >= 150, "Apply Layer with inline layer " + counts);
        assertTrue(s.packagesWithSkip >= 80, "skipped by placement " + counts);
        assertTrue(s.packagesWithSuppressedDecision >= 150, "undecidable rule above the deciding rule " + counts);
        assertTrue(s.multiTargetChecks >= 1000, "multi-gateway checks " + counts);
        assertTrue(s.disabledRules >= 100 && s.undecidableRules >= 300, counts);
    }
}
