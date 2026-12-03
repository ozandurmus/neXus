package com.securityexpert.nexus.ui2.service.policy;

import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneTest.cpSection;
import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneTest.panSection;
import static org.junit.jupiter.api.Assertions.*;

import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Metadata;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.PolicyObject;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Section;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Target;
import java.util.*;
import org.junit.jupiter.api.Test;

/**
 * Check Point and Palo Alto lookup against an independent brute-force oracle (backlog aci_segmentation_step1 and
 * asa_fortigate_policy_model, P1: the routed-path verdicts of the cutover assessment come from this lookup).
 *
 * <p>Seeded generator: {@value #SEEDS} tiny rulebases per vendor over a universe of six hosts in 192.0.2.0/29 plus one
 * address outside, two /30 networks, two address groups (one nested), an empty and a cyclic group, six services (tcp and
 * udp 22, 80, 443), a service group, service any, enabled and disabled rules, allow / deny actions, and rules the model
 * cannot decide (a negated cell, a dynamic, empty, cyclic or missing object, a time object, a user or access role, an
 * application constraint, a Palo Alto target constraint, the Palo Alto application-default service, and an
 * "Apply Layer" rule without a collected inline layer). The oracle below keeps the generated rules as plain Java records
 * and shares no code with {@link PolicyLookup}, {@code PolicyNormalization} or the mappers. For every point (source host x
 * destination host x service x zone pair x target) it applies PATH_ANALYSIS_VENDOR_SEMANTICS.md (FROZEN) only:
 * <ul>
 * <li>2a: the ordered layers are evaluated in stored order; every layer must end in accept; a proven Drop decides
 * (the first one wins, even when an earlier layer is UNKNOWN); a layer no rule matched falls through to its cleanup, which
 * is not collected, so the layer is UNKNOWN, never Drop;</li>
 * <li>2b: a matched "Apply Layer" rule is terminal within its ordered layer: its inline layer decides, and an inline
 * layer no rule matched is UNKNOWN (its cleanup is not collected), never the next outer rule;</li>
 * <li>2c: sections are visual only: a layer's rules are one list in stored order;</li>
 * <li>3a: an "Install On" of any applies; a named gateway applies when it is the queried target; a different or an
 * empty target leaves the rule undecidable (see "By design" below);</li>
 * <li>4c: Palo Alto pre, local and post rules in that order; a packet no rule matched meets the zone defaults, whose
 * override is not collected: UNKNOWN with the intrazone, the interzone or the zone-required reason, never DENIED;</li>
 * <li>4d: a Panorama target constraint only narrows a rule; the lookup treats it as undecidable;</li>
 * <li>6: application-default needs port data that is not collected: the rule is undecidable;</li>
 * <li>the lookup's own contract: a rule the model cannot fully resolve is an earlier unknown, it can only turn a later
 * allow or deny into UNKNOWN; a disabled rule is skipped.</li>
 * </ul>
 * <p>Two oracle modes run on every point. The <b>contract</b> mode is what the lookup documents: a rule it cannot
 * resolve is never skipped; every other rule is skipped only when one of its cells (address, service, zone) proves it
 * disjoint. The engine must equal it exactly: verdict, reason, deciding rule, the undecidable rules named, and for several
 * ordered layers the verdict of each. The <b>strong</b> mode may also skip an undecidable rule whose resolvable cells
 * prove it disjoint (a time, user, application or target constraint, or a negated, dynamic or missing cell, only narrows
 * or leaves one dimension open). It is the soundness bound: the engine must never decide what it does not prove, and
 * the points where it stays UNKNOWN although the strong oracle decides are counted against {@link #MAX_DEGRADED_SHARE_CP} and {@link #MAX_DEGRADED_SHARE_PAN}.
 *
 * <p>By design (documented, not a gap): (a) unlike ASA, a Check Point or Palo Alto rule without a full match has no partial
 * prior, so it is never passed over, even when its resolvable cells are disjoint from the query; that is the degraded
 * share. (b) A Check Point rule with Install On naming a gateway other than the queried target is an earlier unknown
 * ("target context unproven"), not skipped as 3a infers (MEDIUM): inventory device ids and object ids have no proven
 * join, so inequality proves nothing (identity law). (c) A Palo Alto query whose target is not among the snapshot's
 * targets is UNKNOWN as a whole. Not generated: IPv6, NAT, query CIDR ranges, port ranges, ICMP, source ports, rule types
 * other than universal, a section order the mapper never produces (one is covered separately), CP layers with more
 * than one level of inline layer.
 */
class CheckPointPaloAltoLookupOracleTest {
    static final int SEEDS = 300;
    /**
     * At most this share of the points where the strong oracle decides may stay UNKNOWN in the engine. Measured on the fixed
     * seeds (Check Point 13.9 %, Palo Alto 34.0 %), so a regression that loses more is caught; it is not a target. The loss is
     * by design (a): the lookup never passes over a rule it cannot resolve, however disjoint its resolvable cells are.
     */
    static final double MAX_DEGRADED_SHARE_CP = 0.15, MAX_DEGRADED_SHARE_PAN = 0.35;
    static final int OUTSIDE = 6, ANY_SERVICE = 6;
    static final String[] PROTOS = {"tcp", "udp"};
    static final int[] PORTS = {22, 80, 443};
    static final String CP_CLEANUP = "implicit cleanup action not collected";
    static final String PAN_INTRAZONE = "no rule matched; intrazone-default applies (allow by default, override not collected)";
    static final String PAN_INTERZONE = "no rule matched; interzone-default applies (deny by default, override not collected)";
    static final String FIRST = "first matching rule", EARLIER = "earlier rule could match";
    static final String APPDEF = PolicySnapshot.ref("p1", "service", "application-default");
    static final String PAN_TARGET = "DEV-ALPHA-01", PAN_OTHER_TARGET = "DEV-ZULU-99";
    static final String[][] ZONE_PAIRS = {{"ZONE-ALPHA", "ZONE-ALPHA"}, {"ZONE-ALPHA", "ZONE-BRAVO"}, {"ZONE-BRAVO", "ZONE-ALPHA"},
        {"", ""}, {"", "ZONE-ALPHA"}, {"ZONE-ALPHA", ""}};

    // ---------- the model ----------

    enum K { ANY, HOST, NET, GROUP, EMPTY, CYCLE, DYNAMIC, ROLE, SVC, SVC_GROUP, SVC_EMPTY, APPDEF, TIME, APP, TARGET }
    /** {@code mask}: bit i is host i of the seven-host universe (0 to 5 in 192.0.2.1 to .6, 6 = 198.51.100.8) or service i (tcp/udp x 22, 80, 443). */
    record Obj(String id, K kind, int mask, List<String> members) {}
    record Catalog(Map<String, Obj> objects) {}
    record Refs(List<String> refs, boolean negated) {}
    /**
     * One rule. {@code time}, {@code user}, {@code app}, {@code targetSelector} and {@code targetNegate} are constraints that only
     * narrow; {@code applyLayer} makes it a Check Point "Apply Layer" rule, {@code child} says its inline layer is collected.
     */
    record R(String id, int number, boolean enabled, String action, Refs src, Refs dst, List<String> svc, Set<String> from, Set<String> to,
            List<String> installOn, boolean time, boolean user, boolean app, boolean targetSelector, boolean targetNegate,
            boolean applyLayer, boolean child, boolean tagged, boolean targetNoise) {
        boolean allows() { return action.equals("Accept") || action.equals("allow"); }
        boolean narrows() { return time || user || app || targetSelector || targetNegate; }
    }
    /** A Check Point ordered layer (rules in stored order, the inline layers by parent rule id, the section breaks) or the Palo Alto rule list. */
    record Layer(String label, List<R> rules, Map<String, List<R>> inline, Set<Integer> breaks) {}
    record Bench(boolean cp, PolicySnapshot snapshot, Catalog catalog, List<Layer> layers, Set<String> disabled) {}
    record Point(int s, int d, int svc, String zs, String zd, String target) {
        String source() { return host(s); }
        String destination() { return host(d); }
        String service() { return svc == ANY_SERVICE ? "any" : PROTOS[svc / 3] + "/" + PORTS[svc % 3]; }
    }
    static String host(int index) { return index == OUTSIDE ? "198.51.100.8" : "192.0.2." + (index + 1); }

    // ---------- generator ----------

    private static final class Gen {
        final Random random; int rules;
        Gen(long seed, long salt) { random = new Random(seed * 104729L + salt); }
        boolean chance(double p) { return random.nextDouble() < p; }
        int below(int n) { return random.nextInt(n); }
    }

    static Catalog catalog(Gen g) {
        Map<String, Obj> m = new LinkedHashMap<>();
        m.put("any", new Obj("any", K.ANY, 0, List.of()));
        for (int i = 0; i < 7; i++) m.put("h" + i, new Obj("h" + i, K.HOST, 1 << i, List.of()));
        m.put("n0", new Obj("n0", K.NET, 0b0000111, List.of())); m.put("n1", new Obj("n1", K.NET, 0b0111000, List.of()));
        List<String> members = List.of("h0", "h1", "h2", "h3", "h4", "h5", "h6", "n0", "n1");
        String a = members.get(g.below(members.size())), b = members.get(g.below(members.size()));
        m.put("g1", new Obj("g1", K.GROUP, 0, List.of(a, b)));
        m.put("g2", new Obj("g2", K.GROUP, 0, List.of("g1", "h" + g.below(7))));
        m.put("gE", new Obj("gE", K.EMPTY, 0, List.of())); m.put("gC", new Obj("gC", K.CYCLE, 0, List.of("gC")));
        m.put("dyn", new Obj("dyn", K.DYNAMIC, 0, List.of())); m.put("role", new Obj("role", K.ROLE, 0, List.of()));
        for (int i = 0; i < 6; i++) m.put("s" + i, new Obj("s" + i, K.SVC, 1 << i, List.of()));
        m.put("sg1", new Obj("sg1", K.SVC_GROUP, 0, List.of("s" + g.below(6), "s" + g.below(6))));
        m.put("sgE", new Obj("sgE", K.SVC_EMPTY, 0, List.of()));
        m.put(APPDEF, new Obj(APPDEF, K.APPDEF, 0, List.of()));
        m.put("tobj", new Obj("tobj", K.TIME, 0, List.of())); m.put("app1", new Obj("app1", K.APP, 0, List.of()));
        m.put("tgtA", new Obj("tgtA", K.TARGET, 0, List.of())); m.put("tgtB", new Obj("tgtB", K.TARGET, 0, List.of()));
        return new Catalog(m);
    }

    static List<String> addressRefs(Gen g) {
        double x = g.random.nextDouble();
        if (x < 0.18) return List.of("any");
        if (x < 0.50) return List.of("h" + g.below(7));
        if (x < 0.65) return List.of("n" + g.below(2));
        if (x < 0.78) return List.of(g.chance(0.5) ? "g1" : "g2");
        if (x < 0.92) return List.of("h" + g.below(6), g.chance(0.5) ? "n" + g.below(2) : "h" + g.below(6));
        return List.of("h" + g.below(6));
    }

    static List<String> serviceRefs(Gen g) {
        double x = g.random.nextDouble();
        if (x < 0.30) return List.of("any");
        if (x < 0.65) return List.of("s" + g.below(6));
        if (x < 0.80) return List.of("sg1");
        return List.of("s" + g.below(6), "s" + g.below(6));
    }

    static Set<String> zones(Gen g) {
        double x = g.random.nextDouble();
        if (x < 0.55) return Set.of("any");
        if (x < 0.68) return Set.of("ZONE-ALPHA");
        if (x < 0.80) return Set.of("ZONE-BRAVO");
        if (x < 0.88) return Set.of("ZONE-ALPHA", "ZONE-BRAVO");
        return Set.of("ZONE-CHARLIE");
    }

    static List<String> installOn(Gen g) {
        double x = g.random.nextDouble();
        if (x < 0.70) return List.of("any");
        if (x < 0.82) return List.of("tgtA");
        if (x < 0.90) return List.of("tgtB");
        return List.of("tgtA", "tgtB");
    }

    /** One rule; with probability 0.2 one (rarely two) of the vendor's undecidable shapes is applied to it. */
    static R rule(Gen g, boolean cp, boolean allowApplyLayer) {
        int id = ++g.rules;
        boolean enabled = !g.chance(0.10), accept = g.chance(0.5);
        String action = cp ? (accept ? "Accept" : "Drop") : (accept ? "allow" : g.chance(0.5) ? "deny" : "drop");
        Refs src = new Refs(addressRefs(g), false), dst = new Refs(addressRefs(g), false);
        List<String> svc = serviceRefs(g);
        boolean time = false, user = false, app = false, selector = false, negate = false, applyLayer = false, child = true;
        if (cp && allowApplyLayer && g.chance(0.12)) { applyLayer = true; action = "Apply Layer"; child = g.chance(0.75); }
        int mutations = g.chance(0.2) ? g.chance(0.25) ? 2 : 1 : 0;
        for (int i = 0; i < mutations; i++) {
            int kind = g.below(cp ? 7 : 10);
            switch (kind) {
                case 0 -> src = new Refs(List.of(List.of("dyn", "gE", "gC", "ghost", "role").get(g.below(cp ? 5 : 4))), false);
                case 1 -> dst = new Refs(List.of(List.of("dyn", "gE", "gC", "ghost").get(g.below(4))), false);
                case 2 -> svc = List.of(List.of("sgE", "sghost", APPDEF).get(g.below(cp ? 2 : 3)));
                case 3 -> src = new Refs(src.refs(), true);
                case 4 -> dst = new Refs(dst.refs(), true);
                case 5 -> time = true;
                case 6 -> app = true;
                case 7 -> user = true;
                case 8 -> selector = true;
                default -> negate = true;
            }
        }
        return new R("r" + id, 0, enabled, action, src, dst, svc, cp ? Set.of("any") : zones(g), cp ? Set.of("any") : zones(g),
            cp ? installOn(g) : List.of(), time, user, app, selector, negate, applyLayer, child, g.chance(0.15), g.chance(0.2));
    }

    static List<R> numbered(List<R> rules) {
        List<R> out = new ArrayList<>();
        for (int i = 0; i < rules.size(); i++) {
            R r = rules.get(i);
            out.add(new R(r.id(), i + 1, r.enabled(), r.action(), r.src(), r.dst(), r.svc(), r.from(), r.to(), r.installOn(), r.time(), r.user(), r.app(),
                r.targetSelector(), r.targetNegate(), r.applyLayer(), r.child(), r.tagged(), r.targetNoise()));
        }
        return out;
    }

    static Bench generate(long seed, boolean cp) {
        var g = new Gen(seed, cp ? 11 : 23); Catalog catalog = catalog(g);
        List<Layer> layers = new ArrayList<>(); Set<String> disabled = new HashSet<>();
        if (cp) {
            int count = g.chance(0.4) ? 2 : 1;
            for (int l = 0; l < count; l++) {
                List<R> rules = new ArrayList<>(); Map<String, List<R>> inline = new LinkedHashMap<>(); Set<Integer> breaks = new HashSet<>();
                for (int i = 0, n = 1 + g.below(5); i < n; i++) rules.add(rule(g, true, true));
                rules = numbered(rules);
                for (int i = 0; i < rules.size(); i++) {
                    if (g.chance(0.2)) breaks.add(i);
                    R r = rules.get(i);
                    if (r.applyLayer() && r.child()) {
                        List<R> children = new ArrayList<>();
                        for (int c = 0, n = g.below(4); c < n; c++) children.add(rule(g, true, false));
                        inline.put(r.id(), numbered(children));
                    }
                }
                layers.add(new Layer(l == 0 ? "LAYER-ALPHA" : "LAYER-BRAVO", rules, inline, breaks));
            }
        } else {
            List<R> rules = new ArrayList<>();
            for (int i = 0, n = 2 + g.below(6); i < n; i++) rules.add(rule(g, false, false));
            rules = numbered(rules);
            layers.add(new Layer("", rules, Map.of(), Set.of()));
        }
        for (Layer layer : layers) {
            for (R r : layer.rules()) if (!r.enabled()) disabled.add(r.id());
            for (List<R> children : layer.inline().values()) for (R r : children) if (!r.enabled()) disabled.add(r.id());
        }
        return new Bench(cp, snapshot(g, cp, catalog, layers), catalog, List.copyOf(layers), Set.copyOf(disabled));
    }

    // ---------- snapshot builder ----------

    static PolicySnapshot snapshot(Gen g, boolean cp, Catalog catalog, List<Layer> layers) {
        var metadata = new Metadata("p1", "s1", "MGR-BRAVO-01", cp ? "CP" : "PAN", "c1", "DOM-TANGO-01", "POL-ALPHA-01", "2026-11-29T10:00:00Z", "a1",
            cp ? List.of() : List.of(new Target(PAN_TARGET, "FW-TANGO-04", "", "IN_SYNC")));
        Map<String, PolicyObject> objects = new HashMap<>();
        for (Obj o : catalog.objects().values()) objects.put(o.id(), object(o, cp));
        List<Section> sections = new ArrayList<>();
        if (cp) {
            int section = 0;
            for (Layer layer : layers) {
                List<Rule> current = new ArrayList<>();
                List<R> rules = layer.rules();
                for (int i = 0; i < rules.size(); i++) {
                    R r = rules.get(i);
                    current.add(build(r, true, layer.label(), catalog));
                    boolean last = i == rules.size() - 1;
                    if (r.applyLayer() && r.child()) {
                        sections.add(cpSection("s" + (++section), null, current.toArray(new Rule[0]))); current = new ArrayList<>();
                        List<Rule> child = new ArrayList<>();
                        for (R c : layer.inline().get(r.id())) child.add(build(c, true, "LAYER-INLINE-" + r.id(), catalog));
                        sections.add(cpSection("s" + (++section), r.id(), child.toArray(new Rule[0])));
                    } else if (layer.breaks().contains(i) && !last) {
                        sections.add(cpSection("s" + (++section), null, current.toArray(new Rule[0]))); current = new ArrayList<>();
                    }
                }
                if (!current.isEmpty()) sections.add(cpSection("s" + (++section), null, current.toArray(new Rule[0])));
            }
            // A NAT rulebase section is never part of the security evaluation: a rule that allows everything in it must change nothing.
            sections.add(new Section("nat-s", "OBJ-SECTION-NAT", "CP NAT rulebase", null, List.of(natNoise())));
        } else {
            String[][] slots = {{"Shared", "pre-rulebase"}, {"DG-ALPHA", "pre-rulebase"}, {"DG-ALPHA", "rulebase"}, {"DG-ALPHA", "post-rulebase"}, {"Shared", "post-rulebase"}};
            List<R> rules = layers.get(0).rules(); int next = 0;
            // The rules are dealt over the five slots in stored order; a slot may be empty or omitted.
            List<Integer> sizes = new ArrayList<>();
            int left = rules.size();
            for (int i = 0; i < slots.length; i++) { int take = i == slots.length - 1 ? left : Math.min(left, g.below(3) == 0 ? 0 : 1 + g.below(3)); sizes.add(take); left -= take; }
            for (int i = 0; i < slots.length; i++) {
                List<Rule> built = new ArrayList<>();
                for (int k = 0; k < sizes.get(i); k++) built.add(build(rules.get(next++), false, "", catalog));
                if (built.isEmpty() && g.chance(0.5)) continue;
                sections.add(panSection(slots[i][0], slots[i][1], built.toArray(new Rule[0])));
            }
            if (sections.isEmpty()) sections.add(panSection("DG-ALPHA", "rulebase"));
            sections.add(g.below(sections.size() + 1), new Section(PolicySnapshot.ref("p1", "Shared", "pre-nat"), PolicySnapshot.PAN_PRE_NAT, "Shared", null, List.of(natNoise())));
        }
        return new PolicySnapshot(metadata, sections, objects);
    }

    static Rule natNoise() {
        var any = new PolicySnapshot.Cell(List.of("any"), false);
        return new Rule("nat1", "uuid-nat1", 1, "OBJ-RULE-nat1", true, any, any, any, any, "allow", "Log", "",
            Map.of("from", List.of("any"), "to", List.of("any"), "install-on", List.of("any"), "time", List.of("any"), "layer-name", List.of("LAYER-NAT")));
    }

    static PolicyObject object(Obj o, boolean cp) {
        String name = "OBJ-TEST-" + (o.id().length() > 12 ? "APPDEF" : o.id());
        String text = o.kind() == K.HOST ? host(Integer.parseInt(o.id().substring(1))) : "";
        return switch (o.kind()) {
            case ANY -> new PolicyObject(o.id(), name, "any", List.of(), List.of(), "RESOLVED");
            case HOST -> new PolicyObject(o.id(), name, cp ? "host" : "address", List.of(), List.of((cp ? "ipv4-address: " + text : "ip-netmask: " + text + "/32")), "RESOLVED");
            case NET -> new PolicyObject(o.id(), name, cp ? "network" : "address", List.of(),
                o.id().equals("n0") ? (cp ? List.of("subnet4: 192.0.2.0", "mask-length4: 30") : List.of("ip-netmask: 192.0.2.0/30"))
                    : (cp ? List.of("subnet4: 192.0.2.4", "mask-length4: 30") : List.of("ip-netmask: 192.0.2.4/30")), "RESOLVED");
            case GROUP, CYCLE -> new PolicyObject(o.id(), name, "group", o.members(), List.of(), "RESOLVED");
            case EMPTY -> new PolicyObject(o.id(), name, "group", List.of(), List.of(), "RESOLVED");
            case DYNAMIC -> new PolicyObject(o.id(), name, "dynamic-object", List.of(), List.of(), "DYNAMIC");
            case ROLE -> new PolicyObject(o.id(), name, "access-role", List.of(), List.of(), "DYNAMIC");
            case SVC -> {
                int index = Integer.parseInt(o.id().substring(1)); String proto = PROTOS[index / 3], port = String.valueOf(PORTS[index % 3]);
                yield new PolicyObject(o.id(), name, cp ? "service-" + proto : "service", List.of(),
                    cp ? List.of("protocol/" + proto + "/port: " + port) : List.of("protocol: " + proto, "port: " + port), "RESOLVED");
            }
            case SVC_GROUP -> new PolicyObject(o.id(), name, "service-group", o.members(), List.of(), "RESOLVED");
            case SVC_EMPTY -> new PolicyObject(o.id(), name, "service-group", List.of(), List.of(), "RESOLVED");
            case APPDEF -> new PolicyObject(o.id(), name, "service", List.of(), List.of(), "RESOLVED");
            case TIME -> new PolicyObject(o.id(), name, "time", List.of(), List.of(), "RESOLVED");
            case APP -> new PolicyObject(o.id(), name, "application", List.of(), List.of(), "RESOLVED");
            case TARGET -> new PolicyObject(o.id(), name, "simple-gateway", List.of(), List.of(), "RESOLVED");
        };
    }

    static Rule build(R r, boolean cp, String label, Catalog catalog) {
        Map<String, List<String>> extras = new TreeMap<>();
        extras.put("from", new ArrayList<>(new TreeSet<>(r.from()))); extras.put("to", new ArrayList<>(new TreeSet<>(r.to())));
        if (cp) {
            extras.put("install-on", r.installOn()); extras.put("time", List.of(r.time() ? "tobj" : "any")); extras.put("layer-name", List.of(label));
            if (r.applyLayer()) extras.put("inline-layer", List.of("LAYER-INLINE-" + r.id()));
        } else {
            if (r.time()) extras.put("schedule", List.of("tobj"));
            if (r.user()) extras.put("source-user", List.of("USER-ALPHA-01"));
            if (r.targetSelector()) extras.put("target-selectors", List.of(PAN_TARGET));
            if (r.targetNegate()) extras.put("target/negate", List.of("yes"));
            else if (r.targetNoise()) extras.put("target/negate", List.of("no"));
        }
        if (r.tagged()) extras.put("tag", List.of("TAG-ALPHA"));
        var application = r.app() ? new PolicySnapshot.Cell(List.of("app1"), false) : cp ? new PolicySnapshot.Cell(List.of(), false) : new PolicySnapshot.Cell(List.of("any"), false);
        return new Rule(r.id(), "uuid-" + r.id(), r.number(), "OBJ-RULE-" + r.id(), r.enabled(), new PolicySnapshot.Cell(r.src().refs(), r.src().negated()),
            new PolicySnapshot.Cell(r.dst().refs(), r.dst().negated()), new PolicySnapshot.Cell(r.svc(), false), application, r.action(), "Log", "", extras);
    }

    // ---------- oracle (no PolicyLookup code) ----------

    enum Dim { IN, OUT, OPEN }
    enum Status { SKIP, MATCH, UNDECIDABLE }
    /** One evaluated list: ALLOWED / DENIED / UNKNOWN, the deciding (or first matching) rule, the undecidable rules before it, whether a rule matched. */
    record Lay(String verdict, String rule, List<String> unknown, boolean matched) {
        String reason() { return !unknown.isEmpty() ? EARLIER : matched ? FIRST : CP_CLEANUP; }
    }
    /** The expected answer: {@code layers} are those evaluated (up to and including the first proven Drop); {@code denied} every layer that provably drops. */
    record Out(String verdict, String rule, List<String> unknown, String reason, List<Lay> layers, List<String> denied) {}

    /** The addresses (or services) a cell resolves to as a bit mask; {@code null}: the model cannot decide it. */
    static Integer mask(Catalog c, String id, Set<String> path) {
        Obj o = c.objects().get(id);
        if (o == null) return null;
        switch (o.kind()) {
            case ANY: return 0b1111111;
            case HOST: case NET: case SVC: return o.mask();
            case GROUP: case SVC_GROUP: {
                if (!path.add(id)) return null;
                int union = 0;
                for (String member : o.members()) {
                    Integer m = mask(c, member, path);
                    if (m == null) { path.remove(id); return null; }
                    union |= m;
                }
                path.remove(id);
                return union;
            }
            default: return null;
        }
    }
    static Integer mask(Catalog c, List<String> refs) {
        int union = 0;
        for (String ref : refs) { Integer m = mask(c, ref, new HashSet<>()); if (m == null) return null; union |= m; }
        return union;
    }
    static boolean isAny(Catalog c, List<String> refs) {
        for (String ref : refs) { Obj o = c.objects().get(ref); if (o != null && o.kind() == K.ANY) return true; }
        return false;
    }
    static Dim addressDim(Catalog c, Refs cell, int host) {
        if (cell.negated()) return Dim.OPEN;
        Integer m = mask(c, cell.refs());
        return m == null ? Dim.OPEN : (m & (1 << host)) != 0 ? Dim.IN : Dim.OUT;
    }
    static Dim serviceDim(Catalog c, List<String> refs, int service) {
        Integer m = mask(c, refs);
        if (m == null) return Dim.OPEN;
        if (service == ANY_SERVICE) return isAny(c, refs) ? Dim.IN : Dim.OPEN;   // a service-wide query needs partitioning
        return isAny(c, refs) || (m & (1 << service)) != 0 ? Dim.IN : Dim.OUT;
    }
    static Dim zoneDim(Set<String> zones, String queried) {
        if (zones.contains("any")) return Dim.IN;
        if (queried.isEmpty()) return Dim.OPEN;
        return zones.contains(queried) ? Dim.IN : Dim.OUT;
    }
    static Dim installDim(List<String> installOn, String target) {
        if (installOn.isEmpty() || installOn.contains("any")) return Dim.IN;
        return target.isEmpty() ? Dim.OPEN : installOn.contains(target) ? Dim.IN : Dim.OPEN;   // inequality of opaque ids proves nothing
    }
    /** {@code bound}: an undecidable rule may be skipped when one of its decidable cells proves it disjoint (strong mode). */
    static Status status(R r, Point p, Catalog c, boolean bound) {
        if (!r.enabled()) return Status.SKIP;
        Dim[] cells = {addressDim(c, r.src(), p.s()), addressDim(c, r.dst(), p.d()), serviceDim(c, r.svc(), p.svc()),
            zoneDim(r.from(), p.zs()), zoneDim(r.to(), p.zd()), installDim(r.installOn(), p.target())};
        boolean out = false, open = false;
        for (Dim d : cells) { out |= d == Dim.OUT; open |= d == Dim.OPEN; }
        boolean unresolved = r.narrows() || r.src().negated() || r.dst().negated() || mask(c, r.src().refs()) == null || mask(c, r.dst().refs()) == null
            || mask(c, r.svc()) == null;
        if (out && (!unresolved || bound)) return Status.SKIP;
        if (unresolved || open || r.applyLayer() && !r.child()) return Status.UNDECIDABLE;
        return Status.MATCH;
    }
    static Lay scan(List<R> rules, Map<String, List<R>> inline, Point p, Catalog c, boolean bound) {
        List<String> unknown = new ArrayList<>();
        for (R r : rules) {
            Status status = status(r, p, c, bound);
            if (status == Status.SKIP) continue;
            if (status == Status.UNDECIDABLE) { unknown.add(r.id()); continue; }
            if (r.applyLayer()) {   // 2b: the matched parent is terminal within its layer; its inline layer decides
                Lay child = scan(inline.get(r.id()), Map.of(), p, c, bound);
                List<String> merged = new ArrayList<>(unknown); merged.addAll(child.unknown());
                return new Lay(merged.isEmpty() ? child.verdict() : "UNKNOWN", child.rule(), merged, child.matched());
            }
            return new Lay(unknown.isEmpty() ? r.allows() ? "ALLOWED" : "DENIED" : "UNKNOWN", r.id(), unknown, true);
        }
        return new Lay("UNKNOWN", null, unknown, false);   // 2a: the cleanup is not collected: UNKNOWN, never Drop
    }
    static Out oracle(Bench b, Point p, boolean bound) {
        if (!b.cp()) {
            if (!p.target().isEmpty() && !p.target().equals(PAN_TARGET)) return new Out("UNKNOWN", null, List.of(), "target context unproven", List.of(), List.of());
            Lay lay = scan(b.layers().get(0).rules(), Map.of(), p, b.catalog(), bound);
            String fall = p.zs().isEmpty() || p.zd().isEmpty() ? "zone or target required" : p.zs().equals(p.zd()) ? PAN_INTRAZONE : PAN_INTERZONE;
            return new Out(lay.verdict(), lay.rule(), lay.unknown(), lay.matched() || !lay.unknown().isEmpty() ? lay.reason() : fall, List.of(),
                lay.verdict().equals("DENIED") ? List.of(lay.rule()) : List.of());
        }
        List<Lay> all = new ArrayList<>();
        for (Layer layer : b.layers()) all.add(scan(layer.rules(), layer.inline(), p, b.catalog(), bound));
        List<String> denied = new ArrayList<>();
        for (Lay lay : all) if (lay.verdict().equals("DENIED")) denied.add(lay.rule());
        if (all.size() == 1) { Lay lay = all.get(0); return new Out(lay.verdict(), lay.rule(), lay.unknown(), lay.reason(), List.of(), denied); }
        List<Lay> shown = new ArrayList<>(); List<String> unknown = new ArrayList<>(); boolean anyUnknown = false;
        for (Lay lay : all) {
            shown.add(lay); unknown.addAll(lay.unknown());
            if (lay.verdict().equals("DENIED")) return new Out("DENIED", lay.rule(), unknown, lay.reason(), shown, denied);
            anyUnknown |= lay.verdict().equals("UNKNOWN");
        }
        return new Out(anyUnknown ? "UNKNOWN" : "ALLOWED", null, unknown, anyUnknown ? "ordered layer results" : "all ordered layers allowed", shown, denied);
    }

    // ---------- the comparison ----------

    static final class Stats {
        final Map<String, Integer> engine = new TreeMap<>(), degraded = new TreeMap<>(), strong = new TreeMap<>(), rows = new TreeMap<>();
        int points, degradedPoints, decidedByStrong, refusals;
    }

    static Map<String, Object> run(PolicyLookup.Prepared prepared, Point p) {
        return prepared.evaluate(new PolicyLookup.Query(p.source(), p.destination(), p.service(), p.zs(), p.zd(), p.target(), null)).body();
    }

    @SuppressWarnings("unchecked")
    static List<Map<String, Object>> rows(Object value) { return (List<Map<String, Object>>) value; }

    static List<String> ids(List<Map<String, Object>> rows) {
        List<String> out = new ArrayList<>();
        for (Map<String, Object> row : rows) out.add((String) row.get("ruleId"));
        return out;
    }

    static void check(String where, Bench bench, Point p, Map<String, Object> body, Stats stats) {
        String verdict = (String) body.get("verdict"), reason = (String) body.get("lookupReason");
        Out contract = oracle(bench, p, false), strong = oracle(bench, p, true);
        stats.points++; stats.engine.merge(verdict + " / " + reason, 1, Integer::sum); stats.strong.merge(strong.verdict(), 1, Integer::sum);
        assertTrue(Set.of("ALLOWED", "DENIED", "UNKNOWN").contains(verdict), where + ": verdict " + verdict);
        assertTrue(PolicyLookup.REASONS.contains(reason), where + ": unnamed reason " + reason);
        @SuppressWarnings("unchecked") var deciding = (Map<String, Object>) body.get("decidingRule");
        String decidingId = deciding == null ? null : (String) deciding.get("ruleId");
        List<Map<String, Object>> undecidable = rows(body.get("undecidableRules"));
        for (var row : undecidable) stats.rows.merge((String) row.get("lookupReason"), 1, Integer::sum);
        // (3) a disabled rule never decides and never makes a later result UNKNOWN
        if (decidingId != null) assertFalse(bench.disabled().contains(decidingId), where + ": disabled rule decides");
        for (String id : ids(undecidable)) assertFalse(bench.disabled().contains(id), where + ": disabled rule is undecidable");
        // a decided verdict names no undecidable rule, except a proven Drop of a later ordered layer: an earlier layer that stayed UNKNOWN keeps its list (2a)
        boolean laterLayerDrop = verdict.equals("DENIED") && bench.cp() && bench.layers().size() == 2;
        if (!verdict.equals("UNKNOWN") && !laterLayerDrop) assertTrue(undecidable.isEmpty(), where + ": decided with undecidable rules " + ids(undecidable));
        // (1) soundness against the strong oracle
        if (strong.verdict().equals("UNKNOWN")) {
            assertEquals("UNKNOWN", verdict, where + ": fail closed, the oracle cannot decide (" + reason + ")");
            for (String name : strong.unknown()) assertTrue(ids(undecidable).contains(name), where + ": the undecidable list does not name " + name + ": " + ids(undecidable));
        } else {
            stats.decidedByStrong++;
            if (verdict.equals("UNKNOWN")) { stats.degradedPoints++; stats.degraded.merge(reason, 1, Integer::sum); }
            else {
                assertEquals(strong.verdict(), verdict, where + ": verdict " + reason);
                if (strong.verdict().equals("DENIED")) assertTrue(strong.denied().contains(decidingId), where + ": deciding rule " + decidingId + " is not a proven drop " + strong.denied());
                else assertEquals(strong.rule(), decidingId, where + ": deciding rule");
            }
        }
        // (2) completeness: the lookup's documented contract, exactly
        assertEquals(contract.verdict(), verdict, where + ": verdict (contract oracle)");
        assertEquals(contract.reason(), reason, where + ": reason");
        assertEquals(contract.unknown(), ids(undecidable), where + ": undecidable rules");
        assertEquals(contract.rule(), decidingId, where + ": deciding rule");
        // (4) ordered layers: each layer of the result
        var layers = rows(body.get("layers"));
        assertEquals(contract.layers().size(), layers.size(), where + ": layer results");
        for (int i = 0; i < layers.size(); i++) {
            Lay expected = contract.layers().get(i); var actual = layers.get(i);
            assertEquals(expected.verdict(), actual.get("verdict"), where + ": layer " + (i + 1) + " verdict");
            assertEquals(expected.reason(), actual.get("lookupReason"), where + ": layer " + (i + 1) + " reason");
            assertEquals(expected.unknown(), ids(rows(actual.get("undecidableRules"))), where + ": layer " + (i + 1) + " undecidable rules");
            Lay strongLayer = i < strong.layers().size() ? strong.layers().get(i) : null;
            if (strongLayer != null && strongLayer.verdict().equals("UNKNOWN")) assertEquals("UNKNOWN", actual.get("verdict"), where + ": layer " + (i + 1) + " fail closed");
        }
        if (!verdict.equals("UNKNOWN") && bench.cp() && bench.layers().size() == 2 && verdict.equals("ALLOWED")) assertNull(deciding, where + ": ordered layers allow without one deciding rule");
    }

    static List<Point> points(boolean cp, long seed) {
        List<Point> points = new ArrayList<>();
        for (int s = 0; s < 7; s++) for (int d = 0; d < 7; d++) for (int svc = 0; svc < 7; svc++) {
            if (cp) for (String target : new String[] {"", "tgtA", "tgtB"}) points.add(new Point(s, d, svc, "", "", target));
            else {
                for (String[] pair : ZONE_PAIRS) points.add(new Point(s, d, svc, pair[0], pair[1], ""));
                if ((s + d + svc) % 9 == 0) for (String target : new String[] {PAN_TARGET, PAN_OTHER_TARGET}) {
                    String[] pair = ZONE_PAIRS[(s + d) % ZONE_PAIRS.length]; points.add(new Point(s, d, svc, pair[0], pair[1], target));
                }
            }
        }
        return points;
    }

    static final int[] LADDER = {0, 1, 2, 3, 4, 6, 9, 14, 21, 34, 55, 89, 144, 233, 377, 610, 1000};

    static Stats runVendor(boolean cp) {
        Stats stats = new Stats(); int counter = 0;
        for (long seed = 1; seed <= SEEDS; seed++) {
            Bench bench = generate(seed, cp);
            PolicySnapshot snapshot = bench.snapshot();
            var prepared = PolicyLookup.prepare(snapshot, 250000, ExpirySkip.NONE);
            for (Point p : points(cp, seed)) {
                String where = (cp ? "CP" : "PAN") + " seed " + seed + " " + p;
                Map<String, Object> body;
                try { body = run(prepared, p); } catch (RuntimeException escaped) { throw new AssertionError(where + ": exception escaped " + escaped, escaped); }
                check(where, bench, p, body, stats);
                // (6) the same input twice gives the same body
                if (++counter % 17 == 0) assertEquals(body, run(prepared, p), where + ": not deterministic");
            }
            // (6) the snapshot is not mutated by any of it; the generator is deterministic
            assertEquals(generate(seed, cp).snapshot(), snapshot, "seed " + seed + ": snapshot changed");
            // (6) a work limit that is too small gives the budget refusal or UNKNOWN, never a decided verdict the oracle does not give
            List<Point> sample = points(cp, seed).stream().filter(q -> !q.target().equals(PAN_OTHER_TARGET)).toList();
            for (int k = 0; k < 4; k++) {
                Point p = sample.get((int) ((seed * 31 + k * 977) % sample.size()));
                Out contract = oracle(bench, p, false);
                for (int limit : LADDER) {
                    var body = PolicyLookup.evaluate(snapshot, new PolicyLookup.Query(p.source(), p.destination(), p.service(), p.zs(), p.zd(), p.target(), null), limit, ExpirySkip.NONE).body();
                    String verdict = (String) body.get("verdict"), reason = (String) body.get("lookupReason");
                    String where = (cp ? "CP" : "PAN") + " seed " + seed + " limit " + limit + " " + p;
                    assertTrue(PolicyLookup.REASONS.contains(reason), where + ": unnamed reason " + reason);
                    if (reason.equals("analysis budget")) { assertEquals("UNKNOWN", verdict, where); stats.refusals++; }
                    if (limit < snapshot.sections().size()) assertEquals("analysis budget", reason, where + ": a limit below one unit per section");
                    if (!verdict.equals("UNKNOWN")) assertEquals(contract.verdict(), verdict, where + ": decided under a small limit");
                }
            }
        }
        return stats;
    }

    @Test void checkPointAgreesWithTheBruteForceOracleOverSeededRulebases() {
        Stats stats = runVendor(true);
        System.out.println("CheckPointPaloAltoLookupOracleTest CP points=" + stats.points + " strong=" + stats.strong + " engine/reason=" + stats.engine
            + " degraded=" + stats.degraded + " rows=" + stats.rows + " refusals=" + stats.refusals);
        assertTrue(stats.degradedPoints <= MAX_DEGRADED_SHARE_CP * stats.decidedByStrong, "degraded " + stats.degradedPoints + " of " + stats.decidedByStrong + ": " + stats.degraded);
        for (String verdict : List.of("ALLOWED", "DENIED", "UNKNOWN")) assertTrue(stats.strong.getOrDefault(verdict, 0) >= 20, "oracle coverage " + verdict + ": " + stats.strong);
        for (String key : List.of("ALLOWED / " + FIRST, "DENIED / " + FIRST, "ALLOWED / all ordered layers allowed", "UNKNOWN / ordered layer results",
                "UNKNOWN / " + CP_CLEANUP, "UNKNOWN / " + EARLIER))
            assertTrue(stats.engine.getOrDefault(key, 0) >= 20, "engine coverage " + key + ": " + stats.engine);
        for (String key : List.of("negated selector", "unresolved object", "dynamic or unsupported object type", "empty or dynamic group", "group cycle or depth limit",
                "time or content constraint", "inline layer evaluation unsupported", "target context unproven", "zone or target required",
                "service-wide query requires partitioning"))
            assertTrue(stats.rows.getOrDefault(key, 0) >= 20, "undecidable reason " + key + ": " + stats.rows);
        assertTrue(stats.refusals >= 20, "budget refusals " + stats.refusals);
    }

    @Test void paloAltoAgreesWithTheBruteForceOracleOverSeededRulebases() {
        Stats stats = runVendor(false);
        System.out.println("CheckPointPaloAltoLookupOracleTest PAN points=" + stats.points + " strong=" + stats.strong + " engine/reason=" + stats.engine
            + " degraded=" + stats.degraded + " rows=" + stats.rows + " refusals=" + stats.refusals);
        assertTrue(stats.degradedPoints <= MAX_DEGRADED_SHARE_PAN * stats.decidedByStrong, "degraded " + stats.degradedPoints + " of " + stats.decidedByStrong + ": " + stats.degraded);
        for (String verdict : List.of("ALLOWED", "DENIED", "UNKNOWN")) assertTrue(stats.strong.getOrDefault(verdict, 0) >= 20, "oracle coverage " + verdict + ": " + stats.strong);
        for (String key : List.of("ALLOWED / " + FIRST, "DENIED / " + FIRST, "UNKNOWN / " + EARLIER, "UNKNOWN / " + PAN_INTRAZONE, "UNKNOWN / " + PAN_INTERZONE,
                "UNKNOWN / zone or target required", "UNKNOWN / target context unproven"))
            assertTrue(stats.engine.getOrDefault(key, 0) >= 20, "engine coverage " + key + ": " + stats.engine);
        for (String key : List.of("negated selector", "unresolved object", "dynamic or unsupported object type", "time or content constraint",
                "user or category constraint", "unsupported rule constraint", "zone or target required", "service-wide query requires partitioning", "missing service values"))
            assertTrue(stats.rows.getOrDefault(key, 0) >= 20, "undecidable reason " + key + ": " + stats.rows);
        assertTrue(stats.refusals >= 20, "budget refusals " + stats.refusals);
    }

    @Test void theGeneratorIsDeterministicAndTheNamedReasonsAreTheContract() {
        for (long seed : new long[] {1, 17, 300}) for (boolean cp : new boolean[] {true, false}) assertEquals(generate(seed, cp).snapshot(), generate(seed, cp).snapshot());
        for (String reason : List.of(CP_CLEANUP, PAN_INTRAZONE, PAN_INTERZONE)) assertTrue(PolicyLookup.REASONS.contains(reason), reason);
    }

    static int phase(Section section) {
        List<String> names = List.of("pre-rulebase", "rulebase", "post-rulebase");
        for (int i = 0; i < names.size(); i++) if (PolicySnapshot.ref("p1", section.source(), names.get(i)).equals(section.id())) return i;
        return -1;
    }

    /** A Palo Alto snapshot whose stored section order is not pre, local, post is not evaluated: UNKNOWN, never a first match over the wrong order. */
    @Test void aPaloAltoSectionOrderTheMapperNeverProducesFailsClosed() {
        int checked = 0;
        for (long seed = 1; seed <= SEEDS; seed++) {
            Bench bench = generate(seed, false); PolicySnapshot snapshot = bench.snapshot();
            List<Section> security = snapshot.sections().stream().filter(s -> !s.rules().isEmpty() && !PolicySnapshot.panNonSecurity(snapshot.metadata(), s)).toList();
            if (security.size() < 2 || security.stream().map(Section::id).distinct().count() < 2) continue;
            List<Section> reversed = new ArrayList<>(snapshot.sections()); Collections.reverse(reversed);
            // only a reversal that really breaks the pre / local / post order counts
            boolean phaseOrderBroken = false; int last = -1;
            for (Section s : reversed) {
                if (s.rules().isEmpty() || PolicySnapshot.panNonSecurity(snapshot.metadata(), s)) continue;
                int phase = phase(s);
                if (phase < last) phaseOrderBroken = true;
                last = Math.max(last, phase);
            }
            if (!phaseOrderBroken) continue;
            checked++;
            var body = PolicyLookup.evaluate(new PolicySnapshot(snapshot.metadata(), reversed, snapshot.objects()),
                new PolicyLookup.Query("192.0.2.1", "192.0.2.2", "tcp/22", "ZONE-ALPHA", "ZONE-BRAVO", null, null), 250000, ExpirySkip.NONE).body();
            assertEquals("UNKNOWN", body.get("verdict"), "seed " + seed);
            assertEquals("unsupported evaluation scope", body.get("lookupReason"), "seed " + seed);
        }
        assertTrue(checked >= 20, "reversed section orders checked " + checked);
    }

    // ---------- OBSERVED pins: the frozen text is silent or only infers; reported to the Product Owner as questions ----------

    static Map<String, Object> lookup(PolicySnapshot snapshot, String target) {
        return PolicyLookup.evaluate(snapshot, new PolicyLookup.Query("192.0.2.1", "192.0.2.2", "tcp/22", null, null, target, null), 250000, ExpirySkip.NONE).body();
    }

    /**
     * PATH_ANALYSIS_VENDOR_SEMANTICS.md 2b (MEDIUM): "an inline Accept then proceeds to the next ordered layer (follows from 2a; not
     * stated for inline layers)". Observed: the inline Accept decides its own layer only; the next ordered layer still has to
     * allow (a Drop there decides, an Accept there makes the whole answer ALLOWED, with no single deciding rule).
     */
    @Test void OBSERVED_inlineAcceptContinuesToTheNextOrderedLayer() {
        for (String next : List.of("Drop", "Accept")) {
            var snapshot = PolicyHygieneTest.sections("CP", cpSection("s1", null, PolicyHygieneTest.cpLayerRule("r1", 1, "LAYER-ALPHA", "Apply Layer")),
                cpSection("child", "r1", PolicyHygieneTest.cpLayerRule("child-rule", 1, "LAYER-INLINE", "Accept")),
                cpSection("s2", null, PolicyHygieneTest.cpLayerRule("r2", 1, "LAYER-BRAVO", next)));
            var body = lookup(snapshot, null);
            assertEquals(next.equals("Drop") ? "DENIED" : "ALLOWED", body.get("verdict"));
            if (next.equals("Drop")) assertEquals("r2", ((Map<?, ?>) body.get("decidingRule")).get("ruleId"));
            else { assertNull(body.get("decidingRule")); assertEquals("all ordered layers allowed", body.get("lookupReason")); }
            assertEquals("child-rule", ((Map<?, ?>) ((Map<?, ?>) ((List<?>) body.get("layers")).get(0)).get("decidingRule")).get("ruleId"));
        }
    }

    /**
     * 3a infers (MEDIUM) that a rule installed on other gateways "is not on this gateway: skipped, not UNKNOWN". Observed: the lookup
     * skips a rule only when the queried target is the very object id it names; any other target leaves it an earlier unknown
     * ("target context unproven", an inventory device id and a rule's gateway object id have no proven join, identity law), and a
     * missing target ("zone or target required") does too. Fail closed; a decision to skip is the Product Owner's.
     */
    @Test void OBSERVED_installOnOfAnotherGatewayIsAnEarlierUnknownNotASkip() {
        var objects = PolicyHygieneTest.objects();
        objects.put("gw-a", PolicyHygieneTest.object("gw-a", "simple-gateway")); objects.put("gw-b", PolicyHygieneTest.object("gw-b", "simple-gateway"));
        var drop = PolicyHygieneTest.edit(PolicyHygieneTest.cpRule("r1", "Drop"), PolicyHygieneTest.cell("any"), Map.of("install-on", List.of("gw-b")));
        var base = PolicyHygieneTest.sections("CP", cpSection("s1", null, drop, PolicyHygieneTest.cpRule("r2", "Accept")));
        var snapshot = new PolicySnapshot(base.metadata(), base.sections(), objects);
        var named = lookup(snapshot, "gw-b");
        assertEquals("DENIED", named.get("verdict")); assertEquals("r1", ((Map<?, ?>) named.get("decidingRule")).get("ruleId"));
        for (String target : new String[] {"gw-a", ""}) {
            var other = lookup(snapshot, target);
            assertEquals("UNKNOWN", other.get("verdict"), target);
            assertEquals("r2", ((Map<?, ?>) other.get("decidingRule")).get("ruleId"));
            var row = (Map<?, ?>) ((List<?>) other.get("undecidableRules")).get(0);
            assertEquals("r1", row.get("ruleId")); assertEquals(target.isEmpty() ? "zone or target required" : "target context unproven", row.get("lookupReason"));
        }
    }
}
