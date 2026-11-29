package com.securityexpert.nexus.ui2.service.policy;

import static com.securityexpert.nexus.ui2.policy.PolicySnapshot.*;
import static org.junit.jupiter.api.Assertions.*;

import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.service.policy.HopNatEvaluator.Nat;
import com.securityexpert.nexus.ui2.service.policy.HopPolicyEvaluator.Binding;
import com.securityexpert.nexus.ui2.service.policy.HopPolicyEvaluator.Device;
import com.securityexpert.nexus.ui2.service.policy.HopPolicyEvaluator.Tuple;
import java.util.*;
import org.junit.jupiter.api.Test;

/**
 * Soundness oracle for the ASA and FortiGate branches of {@link HopNatEvaluator} (backlog asa_fortigate_policy_model, P1):
 * {@code NO_TRANSLATION} only when no rule can touch the tuple.
 *
 * <p>Authority: A0-ASA-18 (ASA 9.x NAT order is UNKNOWN), A0-FG-17..22 (VIP DNAT, central SNAT, policy-mode SNAT,
 * {@code match-vip}; FortiGate VIP and SNAT evaluation stays UNKNOWN) and the class javadoc of {@link HopNatEvaluator}.
 * This oracle proves only the "nothing can touch the tuple" direction; it never proves a translation. The model below is
 * written from those texts over plain Java records and a 64-address universe (192.0.2.0 to 192.0.2.63, four /28
 * subnets), it shares no code with the evaluator. For every generated rulebase it classifies each rule against the tuple:
 * <ul>
 * <li><b>ASA</b> ({@code ASA NAT} sections): an enabled rule touches the tuple when its real or mapped source, or, for a
 * rule with a destination clause, its real or mapped destination, contains the tuple's source or destination address; a
 * rule with an {@code asa-unparsed} marker or a cell that does not resolve cannot be excluded.</li>
 * <li><b>FortiGate VIP</b> ({@code FGT NAT} / {@code FGT VIP}): an enabled VIP whose external or mapped address contains a
 * tuple address touches it; an unresolved side cannot be excluded.</li>
 * <li><b>FortiGate central SNAT</b>: an enabled rule matching both tuple addresses, or whose pool contains a tuple address,
 * touches it; an {@code fgt-unparsed} marker or a cell that does not resolve cannot be excluded unless another resolved
 * cell excludes the match.</li>
 * <li><b>FortiGate policy-mode SNAT</b> ({@code FGT firewall policy}): an enabled, non-deny policy with
 * {@code source-translation-type} whose zones, source, destination and service may match can translate. An earlier
 * non-SNAT policy that definitely matches ends the walk (later policies are unreachable), but only when every earlier
 * policy that might match was clean; an earlier undecidable policy means the walk may continue.</li>
 * </ul>
 * Property that must never fail: whenever the model says a rule may translate or cannot be excluded, the evaluator does
 * not answer {@code NO_TRANSLATION}. The reverse (UNKNOWN where the model proves nothing touches) is over-conservatism,
 * counted and printed, never a failure; an UNKNOWN without a named rule row and a closed-set reason is a failure.
 *
 * <p>Not generated: IPv6 tuples, non-IPv4 cells other than the unresolved shapes, interface/zone membership resolution,
 * ICMP type or code, source ports. Automated validation only; no real-environment run.
 */
class HopNatAsaFortiGateOracleTest {
    static final long[] SEEDS = {20261129L, 7L};
    static final int CASES = 500;
    static final int BIG = 1_000_000;
    static final Device DEVICE = new Device("dev-1", "", null);
    static final int[] PORTS = {22, 80, 443};
    static final int[] ENDS = {1, 22, 80, 443, 1000};
    static final Set<String> ROW_KEYS = Set.of("ruleId", "number", "name", "sectionId", "sectionName", "action", "pathReason");
    static final Set<String> ROW_REASONS = Set.of(HopNatEvaluator.ASA_NAT_NOT_EVALUATED, HopNatEvaluator.FGT_NAT_NOT_EVALUATED,
        HopNatEvaluator.NAT_RULE_SELECTOR_UNRESOLVED);
    static final int NONE = 0, TOUCH = 1, UNDEC = 2;

    // ------------------------------------------------------------------------------------------------------------------
    // Model data
    // ------------------------------------------------------------------------------------------------------------------

    record T(int s, int d, String proto, int port) {
        Tuple tuple() { return new Tuple(ip(s), ip(d), proto, port); }
    }
    static String ip(int i) { return "192.0.2." + i; }
    static boolean has(long mask, int i) { return ((mask >>> i) & 1L) != 0; }

    /** Objects of one case: the snapshot objects and, beside them, what each object truly covers. */
    static final class World {
        final Map<String, PolicyObject> objects = new LinkedHashMap<>();
        final Map<String, Long> leaf = new HashMap<>(), vipLeaf = new HashMap<>(), svcLeaf = new HashMap<>();
        final Map<String, List<String>> groups = new HashMap<>(), svcGroups = new HashMap<>();
        final Set<String> zones = new TreeSet<>();
        int serial;

        World() {
            objects.put("o-any", new PolicyObject("o-any", "ANY", "any", List.of(), List.of(), "RESOLVED"));
        }
        static long bits(int lo, int hi) { long m = 0; for (int i = lo; i <= hi; i++) m |= 1L << i; return m; }
        static int size(int plen) { return 1 << (32 - plen); }
        static long netMask(int base, int plen) { int start = base / size(plen) * size(plen); return bits(start, Math.min(63, start + size(plen) - 1)); }

        String host(int i) {
            String id = "o-host-" + i;
            if (!objects.containsKey(id)) {
                objects.put(id, new PolicyObject(id, "OBJ-H" + i, "host", List.of(), List.of("ip-netmask: " + ip(i) + "/32"), "RESOLVED"));
                leaf.put(id, 1L << i);
            }
            return id;
        }
        String net(int base, int plen) {
            int start = base / size(plen) * size(plen);
            String id = "o-net-" + start + "-" + plen;
            if (!objects.containsKey(id)) {
                objects.put(id, new PolicyObject(id, "OBJ-N" + start + "-" + plen, "network", List.of(), List.of("ip-netmask: " + ip(start) + "/" + plen), "RESOLVED"));
                leaf.put(id, netMask(base, plen));
            }
            return id;
        }
        String range(int a, int b) {
            String id = "o-rng-" + a + "-" + b;
            if (!objects.containsKey(id)) {
                objects.put(id, new PolicyObject(id, "OBJ-R" + a + "-" + b, "address-range", List.of(), List.of("ip-range: " + ip(a) + "-" + ip(b)), "RESOLVED"));
                leaf.put(id, bits(a, b));
            }
            return id;
        }
        String group(List<String> members) {
            String id = "o-grp-" + serial++;
            objects.put(id, new PolicyObject(id, "OBJ-G" + serial, serial % 2 == 0 ? "group" : "address-group", members, List.of(), "RESOLVED"));
            groups.put(id, List.copyOf(members));
            return id;
        }
        /** Two groups naming each other; resolves to nothing. */
        String cycle(int hostIndex) {
            String a = "o-cyc-" + serial + "-a", b = "o-cyc-" + serial++ + "-b";
            objects.put(a, new PolicyObject(a, "OBJ-CA" + serial, "group", List.of(b, host(hostIndex)), List.of(), "RESOLVED"));
            objects.put(b, new PolicyObject(b, "OBJ-CB" + serial, "group", List.of(a), List.of(), "RESOLVED"));
            groups.put(a, List.of(b, host(hostIndex))); groups.put(b, List.of(a));
            return a;
        }
        /** An address object the resolver cannot use; {@code 5} names no object at all. */
        String bad(int k) {
            String id = "o-bad-" + k;
            switch (k) {
                case 0 -> objects.putIfAbsent(id, new PolicyObject(id, "OBJ-B0", "host", List.of(), List.of(), "UNRESOLVED"));
                case 1 -> objects.putIfAbsent(id, new PolicyObject(id, "OBJ-B1", "address", List.of(), List.of(), "UNSUPPORTED"));
                case 2 -> objects.putIfAbsent(id, new PolicyObject(id, "OBJ-B2", "address", List.of(), List.of(), "DYNAMIC"));
                case 3 -> objects.putIfAbsent(id, new PolicyObject(id, "OBJ-B3", "network", List.of(), List.of("ip-netmask: 2001:db8::/32"), "RESOLVED"));
                case 4 -> objects.putIfAbsent(id, new PolicyObject(id, "OBJ-B4", "host", List.of(), List.of(), "RESOLVED"));
                default -> { return "o-missing-" + k; }
            }
            return id;
        }
        String vip(int a, int b) {
            String id = "o-vip-" + a + "-" + b;
            if (!objects.containsKey(id)) {
                String ext = a == b ? "ip-netmask: " + ip(a) + "/32" : "ip-range: " + ip(a) + "-" + ip(b);
                objects.put(id, new PolicyObject(id, "OBJ-V" + a + "-" + b, "address", List.of(), List.of(ext, "vip-mapped: 192.0.2.60"), "RESOLVED"));
                vipLeaf.put(id, bits(a, b));
            }
            return id;
        }
        String vipBad(int k) {
            String id = "o-vbad-" + k;
            switch (k) {
                case 0 -> objects.putIfAbsent(id, new PolicyObject(id, "OBJ-VB0", "address", List.of(), List.of(), "UNSUPPORTED"));
                case 1 -> objects.putIfAbsent(id, new PolicyObject(id, "OBJ-VB1", "address", List.of(), List.of(), "DYNAMIC"));
                default -> { return "o-vmissing"; }
            }
            return id;
        }
        void zone(String name) {
            objects.put("o-zone-" + name, new PolicyObject("o-zone-" + name, name, "zone", List.of(), List.of(), "RESOLVED"));
            zones.add(name);
        }
        String svcLeaf(int[][] spec) {
            StringBuilder key = new StringBuilder("o-svc"); List<String> values = new ArrayList<>(); long mask = 0;
            for (int[] e : spec) {
                String proto = e[0] == 0 ? "tcp" : "udp";
                key.append('-').append(proto).append(e[1]).append('-').append(e[2]);
                values.add("protocol/" + proto + "/port: " + (e[1] == e[2] ? "" + e[1] : e[1] + "-" + e[2]));
                for (int i = 0; i < 3; i++) if (e[1] <= PORTS[i] && PORTS[i] <= e[2]) mask |= 1L << (e[0] * 3 + i);
            }
            String id = key.toString();
            if (!objects.containsKey(id)) { objects.put(id, new PolicyObject(id, "OBJ-S" + objects.size(), "service", List.of(), values, "RESOLVED")); svcLeaf.put(id, mask); }
            return id;
        }
        String svcGroup(List<String> members) {
            String id = "o-sgrp-" + serial++;
            objects.put(id, new PolicyObject(id, "OBJ-SG" + serial, "service-group", members, List.of(), "RESOLVED"));
            svcGroups.put(id, List.copyOf(members));
            return id;
        }
        String svcBad(int k) {
            String id = "o-sbad-" + k;
            switch (k) {
                case 0 -> objects.putIfAbsent(id, new PolicyObject(id, "OBJ-SB0", "service", List.of(), List.of(), "UNRESOLVED"));
                case 1 -> objects.putIfAbsent(id, new PolicyObject(id, "OBJ-SB1", "service", List.of(), List.of(), "UNSUPPORTED"));
                case 2 -> objects.putIfAbsent(id, new PolicyObject(id, "OBJ-SB2", "service", List.of(), List.of(), "RESOLVED"));
                default -> { return "o-smissing"; }
            }
            return id;
        }

        // ---- what the objects truly cover (null = cannot be resolved) ----
        Long addr(String id) { return addr(id, new HashSet<>()); }
        private Long addr(String id, Set<String> path) {
            if (id.equals("o-any")) return -1L;
            Long m = leaf.get(id); if (m != null) return m;
            List<String> members = groups.get(id);
            if (members == null || members.isEmpty() || !path.add(id)) return null;
            long union = 0;
            for (String member : members) { Long v = addr(member, path); if (v == null) { path.remove(id); return null; } union |= v; }
            path.remove(id);
            return union;
        }
        Long cellMask(Cell c) {
            if (c.refs().isEmpty()) return null;
            long u = 0;
            for (String id : c.refs()) { Long v = addr(id); if (v == null) return null; u |= v; }
            return c.negated() ? ~u : u;
        }
        Long ext(String id) { Long m = vipLeaf.get(id); return m != null ? m : leaf.get(id); }
        Long extCellMask(Cell c) {
            if (c.refs().isEmpty()) return null;
            long u = 0;
            for (String id : c.refs()) { Long v = ext(id); if (v == null) return null; u |= v; }
            return c.negated() ? ~u : u;
        }
        Long svc(String id) {
            if (id.equals("o-any")) return -1L;
            Long m = svcLeaf.get(id); if (m != null) return m;
            List<String> members = svcGroups.get(id);
            if (members == null || members.isEmpty()) return null;
            long union = 0;
            for (String member : members) { Long v = svc(member); if (v == null) return null; union |= v; }
            return union;
        }
        Long svcCellMask(Cell c) {
            if (c.refs().isEmpty()) return null;
            long u = 0;
            for (String id : c.refs()) { Long v = svc(id); if (v == null) return null; u |= v; }
            return c.negated() ? ~u : u;
        }
    }
    /** Bit of a service point; bit 6 stands for every protocol other than tcp and udp. */
    static int svcBit(T t) {
        if (!t.proto().equals("tcp") && !t.proto().equals("udp")) return 6;
        for (int i = 0; i < 3; i++) if (PORTS[i] == t.port()) return (t.proto().equals("tcp") ? 0 : 3) + i;
        throw new IllegalStateException();
    }

    record AsaRule(String id, Boolean enabled, boolean unparsed, Cell src, List<String> mappedSrc, Cell dst, List<String> mappedDst) {}
    record Vip(String id, Boolean enabled, Cell ext, List<String> mapped) {}
    record Snat(String id, Boolean enabled, boolean unparsed, Cell src, Cell dst, List<String> pool) {}
    record Pol(String id, Boolean enabled, List<String> from, List<String> to, Cell src, Cell dst, Cell svc, List<String> app,
            boolean appNeg, String action, boolean snat, Map<String, List<String>> extras) {}

    static final class Case {
        final String branch; final long seed; final int index;
        T t; World w = new World(); String ingress = "", egress = "";
        final List<List<AsaRule>> asa = new ArrayList<>();
        final List<Vip> vips = new ArrayList<>(); final List<Snat> snats = new ArrayList<>(); final List<Pol> pols = new ArrayList<>();
        int polSplit;
        Case(String branch, long seed, int index) { this.branch = branch; this.seed = seed; this.index = index; }

        int asaRuleCount() { int n = 0; for (var s : asa) n += s.size(); return n; }
        int fgtNatRuleCount() { return vips.size() + snats.size(); }
        List<String> ruleIds() {
            List<String> ids = new ArrayList<>();
            for (var s : asa) for (var r : s) ids.add(r.id());
            for (var r : vips) ids.add(r.id());
            for (var r : snats) ids.add(r.id());
            for (var r : pols) ids.add(r.id());
            return ids;
        }
        String describe() {
            StringBuilder sb = new StringBuilder(branch + " seed " + seed + " case " + index + " tuple " + t + " ingress=" + ingress + " egress=" + egress + " zones=" + w.zones);
            for (var s : asa) for (var r : s) sb.append("\n  ").append(r);
            for (var r : vips) sb.append("\n  ").append(r);
            for (var r : snats) sb.append("\n  ").append(r);
            for (var r : pols) sb.append("\n  ").append(r);
            sb.append("\n  groups=").append(new TreeMap<>(w.groups)).append(" leaf=").append(new TreeMap<>(w.leaf).keySet());
            return sb.toString();
        }

        // ---- snapshot ----
        PolicySnapshot snapshot(Random shuffle) {
            Cell any = new Cell(List.of("o-any"), false), noApp = new Cell(List.of(), false);
            String vendor = branch.equals("ASA") ? "ASA" : "FGT";
            List<Section> sections = new ArrayList<>();
            int sec = 0;
            for (var list : asa) {
                List<Rule> rules = new ArrayList<>();
                for (int i = 0; i < list.size(); i++) rules.add(asaRule(list.get(i), i + 1, any, noApp));
                if (shuffle != null) Collections.shuffle(rules, shuffle);
                sections.add(new Section("sec-asa-" + sec++, "ASA NAT section " + sec, "ASA NAT", null, rules));
            }
            if (branch.equals("ASA")) {   // decoys: access rules and implicit sections are never NAT rules, whatever their cells hold
                Map<String, List<String>> hot = new LinkedHashMap<>();
                hot.put("translated-source", List.of(w.host(t.s())));
                hot.put("source-translation-type", List.of("static-ip"));
                Rule decoy = new Rule("r-decoy-asa", null, 1, "decoy", Boolean.TRUE, new Cell(List.of(w.host(t.s())), false), new Cell(List.of(w.host(t.d())), false), any, noApp, "permit", "", "", hot);
                sections.add(new Section("sec-acl", "ASA ACL", "ASA ACL", null, List.of(decoy)));
                sections.add(new Section("sec-imp", "ASA implicit", "ASA implicit", null, List.of(decoy)));
            }
            List<Section> nat = new ArrayList<>(), policy = new ArrayList<>();
            if (!vips.isEmpty()) {
                List<Rule> rules = new ArrayList<>();
                for (int i = 0; i < vips.size(); i++) rules.add(vipRule(vips.get(i), i + 1, any, noApp));
                if (shuffle != null) Collections.shuffle(rules, shuffle);
                nat.add(new Section("sec-vip", "FGT VIP", "FGT NAT", null, rules));
            }
            if (!snats.isEmpty()) {
                List<Rule> rules = new ArrayList<>();
                for (int i = 0; i < snats.size(); i++) rules.add(snatRule(snats.get(i), i + 1, any, noApp));
                if (shuffle != null) Collections.shuffle(rules, shuffle);
                nat.add(new Section("sec-snat", "FGT central SNAT", "FGT NAT", null, rules));
            }
            if (!pols.isEmpty()) {
                int split = polSplit > 0 && polSplit < pols.size() ? polSplit : pols.size();
                List<Rule> first = new ArrayList<>(), second = new ArrayList<>();
                for (int i = 0; i < pols.size(); i++) (i < split ? first : second).add(polRule(pols.get(i), i + 1, noApp));
                policy.add(new Section("sec-pol-1", "root policy", "FGT firewall policy", null, first));
                if (!second.isEmpty()) policy.add(new Section("sec-pol-2", "root policy 2", "FGT firewall policy", null, second));
            }
            if (!branch.equals("ASA")) {
                Map<String, List<String>> hot = new LinkedHashMap<>();
                hot.put("source-translation-type", List.of("dynamic-ip-and-port"));
                hot.put("from", List.of("any")); hot.put("to", List.of("any"));
                Rule decoy = new Rule("r-decoy-fgt", null, 1, "decoy", Boolean.TRUE, new Cell(List.of(w.host(t.s())), false), new Cell(List.of(w.host(t.d())), false), any, noApp, "accept", "", "", hot);
                sections.add(new Section("sec-fimp", "FGT implicit deny", "FGT implicit", null, List.of(decoy)));
                sections.add(new Section("sec-fne", "FGT not evaluated", "FGT not evaluated", null, List.of(decoy)));
            }
            if (shuffle != null) {   // NAT sections move freely; the policy sections keep their order as one block
                Collections.shuffle(nat, shuffle);
                nat.addAll(shuffle.nextInt(nat.size() + 1), policy);
                Collections.shuffle(sections, shuffle);
                sections.addAll(nat);
            } else { sections.addAll(policy); sections.addAll(nat); }
            var metadata = new Metadata("snap-1", "src-1", "SRC-1", vendor, "c-1", "CONT-1", "pol-1", "2026-11-29T00:00:00Z", "art-1", List.of());
            return new PolicySnapshot(metadata, sections, w.objects);
        }
        private Rule asaRule(AsaRule r, int number, Cell any, Cell noApp) {
            Map<String, List<String>> x = new LinkedHashMap<>();
            if (r.unparsed()) {
                x.put("asa-unparsed", List.of("true"));
                Cell u = new Cell(List.of(w.bad(0)), false);
                return new Rule(r.id(), null, number, "nat-rule-" + number, r.enabled(), u, u, u, noApp, "UNKNOWN", "", "", x);
            }
            x.put("asa-nat-type", List.of("static")); x.put("source-translation-type", List.of("static-ip"));
            if (r.mappedSrc() != null) x.put("translated-source", r.mappedSrc());
            if (r.dst() != null) x.put("translated-destination", r.mappedDst());
            if (number % 3 == 0) x.put("translated-service", List.of("o-any"));
            return new Rule(r.id(), null, number, "nat-rule-" + number, r.enabled(), r.src(), r.dst() != null ? r.dst() : any, any, noApp,
                r.dst() != null ? "source-and-destination-nat" : "source-nat", "", "", x);
        }
        private Rule vipRule(Vip v, int number, Cell any, Cell noApp) {
            Map<String, List<String>> x = new LinkedHashMap<>();
            x.put("from", List.of("any")); x.put("to", List.of("any"));
            if (v.mapped() != null) x.put("translated-destination", v.mapped());
            return new Rule(v.id(), null, number, "vip-rule-" + number, v.enabled(), any, v.ext(), any, noApp, "destination-nat", "", "", x);
        }
        private Rule snatRule(Snat s, int number, Cell any, Cell noApp) {
            Map<String, List<String>> x = new LinkedHashMap<>();
            x.put("fgt-central-snat", List.of("UNSUPPORTED"));
            if (s.unparsed()) x.put("fgt-unparsed", List.of("true"));
            if (s.pool() != null) x.put("translated-source", s.pool());
            return new Rule(s.id(), null, number, "snat-rule-" + number, s.enabled(), s.src(), s.dst(), any, noApp, "source-nat", "", "", x);
        }
        private Rule polRule(Pol p, int number, Cell noApp) {
            Map<String, List<String>> x = new LinkedHashMap<>(p.extras());
            if (p.from() != null) x.put("from", p.from());
            if (p.to() != null) x.put("to", p.to());
            if (p.snat()) x.putIfAbsent("source-translation-type", List.of("dynamic-ip-and-port"));
            return new Rule(p.id(), null, number, "policy-" + number, p.enabled(), p.src(), p.dst(), p.svc(), new Cell(p.app(), p.appNeg()), p.action(), "", "", x);
        }
    }

    // ------------------------------------------------------------------------------------------------------------------
    // The model verdicts
    // ------------------------------------------------------------------------------------------------------------------

    /** {@code unreachable}: reachable-looking SNAT policies set aside after a definite match; {@code dirtyBlocked}: a definite match that could not end the walk. */
    record Model(int cls, Set<String> ids, int unreachable, int dirtyBlocked) {}

    static int asaState(World w, AsaRule r, T t) {
        if (Boolean.FALSE.equals(r.enabled())) return NONE;
        if (r.unparsed()) return UNDEC;
        List<Cell> cells = new ArrayList<>();
        cells.add(r.src());
        cells.add(r.mappedSrc() == null ? null : new Cell(r.mappedSrc(), false));
        if (r.dst() != null) { cells.add(r.dst()); cells.add(new Cell(r.mappedDst(), false)); }
        boolean undecidable = false;
        for (Cell c : cells) {
            Long m = c == null ? null : w.cellMask(c);
            if (m == null) { undecidable = true; continue; }
            if (has(m, t.s()) || has(m, t.d())) return TOUCH;
        }
        return undecidable ? UNDEC : NONE;
    }
    static int vipState(World w, Vip v, T t) {
        if (Boolean.FALSE.equals(v.enabled())) return NONE;
        Long ext = w.extCellMask(v.ext());
        Long mapped = v.mapped() == null || v.mapped().isEmpty() ? null : w.cellMask(new Cell(v.mapped(), false));
        if (ext != null && (has(ext, t.s()) || has(ext, t.d())) || mapped != null && (has(mapped, t.s()) || has(mapped, t.d()))) return TOUCH;
        return ext == null || mapped == null ? UNDEC : NONE;
    }
    static int snatState(World w, Snat r, T t) {
        if (Boolean.FALSE.equals(r.enabled())) return NONE;
        if (r.unparsed()) return UNDEC;
        Long sm = w.cellMask(r.src()), dm = w.cellMask(r.dst());
        Long pm = r.pool() == null ? null : w.cellMask(new Cell(r.pool(), false));
        boolean excluded = sm != null && !has(sm, t.s()) || dm != null && !has(dm, t.d());
        boolean matches = sm != null && dm != null && has(sm, t.s()) && has(dm, t.d());
        boolean poolTouches = pm != null && (has(pm, t.s()) || has(pm, t.d()));
        if (matches || poolTouches) return TOUCH;
        boolean matchOpen = !excluded && (sm == null || dm == null);
        boolean poolOpen = r.pool() != null && pm == null;
        return matchOpen || poolOpen ? UNDEC : NONE;
    }

    static boolean known(String zone) { return zone != null && !zone.isEmpty(); }
    static boolean zonePlacement(World w, Pol p) {
        for (String v : p.from() == null ? List.<String>of() : p.from()) if (w.zones.contains(v)) return true;
        for (String v : p.to() == null ? List.<String>of() : p.to()) if (w.zones.contains(v)) return true;
        return false;
    }
    static boolean zoneExcludes(World w, Pol p, String ing, String egr) {
        if (zonePlacement(w, p)) return false;   // a zone is not compared by name
        if (p.from() != null && !p.from().isEmpty() && known(ing) && !p.from().contains("any") && !p.from().contains(ing)) return true;
        return p.to() != null && !p.to().isEmpty() && known(egr) && !p.to().contains("any") && !p.to().contains(egr);
    }
    static boolean zonesSure(World w, Pol p, String ing, String egr) {
        return !zonePlacement(w, p) && p.from() != null && !p.from().isEmpty() && p.to() != null && !p.to().isEmpty() && known(ing) && known(egr)
            && (p.from().contains("any") || p.from().contains(ing)) && (p.to().contains("any") || p.to().contains(egr));
    }
    /** -1 excluded, 0 unresolved, 1 contains the tuple. */
    static int cellState(World w, Pol p, int which, T t) {
        Long m = which == 0 ? w.cellMask(p.src()) : which == 1 ? w.cellMask(p.dst()) : w.svcCellMask(p.svc());
        if (m == null) return 0;
        int bit = which == 0 ? t.s() : which == 1 ? t.d() : svcBit(t);
        return has(m, bit) ? 1 : -1;
    }
    static boolean mayMatch(World w, Pol p, T t, String ing, String egr) {
        if (zoneExcludes(w, p, ing, egr)) return false;
        for (int i = 0; i < 3; i++) if (cellState(w, p, i, t) == -1) return false;
        return true;
    }
    static boolean allIn(World w, Pol p, T t) {
        for (int i = 0; i < 3; i++) if (cellState(w, p, i, t) != 1) return false;
        return true;
    }
    static boolean clean(World w, Pol p, String ing, String egr, boolean hasVip) {
        if (!Boolean.TRUE.equals(p.enabled()) || !(p.action().equals("accept") || p.action().equals("deny")) || !p.app().isEmpty() || p.appNeg()
                || zonePlacement(w, p) || p.from() == null || p.from().isEmpty() || p.to() == null || p.to().isEmpty() || !known(ing) || !known(egr)) return false;
        for (String key : p.extras().keySet()) {
            boolean inert = key.equals("source-translation-type") || key.equals("translated-source") || key.equals("fgt-match-vip") && !hasVip;
            if (!inert) return false;
        }
        return true;
    }

    static Model model(Case c) {
        T t = c.t; World w = c.w;
        Set<String> ids = new TreeSet<>(); boolean touch = false;
        int unreachable = 0, dirtyBlocked = 0;
        if (c.branch.equals("ASA")) {
            for (var s : c.asa) for (var r : s) {
                int st = asaState(w, r, t);
                if (st != NONE) { ids.add(r.id()); touch |= st == TOUCH; }
            }
        } else {
            boolean hasVip = !c.vips.isEmpty();
            for (var r : c.vips) { int st = vipState(w, r, t); if (st != NONE) { ids.add(r.id()); touch |= st == TOUCH; } }
            for (var r : c.snats) { int st = snatState(w, r, t); if (st != NONE) { ids.add(r.id()); touch |= st == TOUCH; } }
            boolean dirty = false, ended = false, blocked = false;
            for (Pol p : c.pols) {
                if (Boolean.FALSE.equals(p.enabled())) continue;
                boolean may = mayMatch(w, p, t, c.ingress, c.egress);
                if (ended) { if (p.snat() && !p.action().equals("deny") && may) unreachable++; continue; }
                if (p.snat()) {
                    if (p.action().equals("deny") || !may) continue;
                    ids.add(p.id());
                    if (blocked) dirtyBlocked++;
                    touch |= Boolean.TRUE.equals(p.enabled()) && allIn(w, p, t) && zonesSure(w, p, c.ingress, c.egress);
                    continue;
                }
                boolean isClean = clean(w, p, c.ingress, c.egress, hasVip);
                if (isClean && zonesSure(w, p, c.ingress, c.egress) && allIn(w, p, t)) {
                    if (!dirty) ended = true; else blocked = true;
                    continue;
                }
                if (may && !isClean) dirty = true;
            }
        }
        return new Model(ids.isEmpty() ? NONE : touch ? TOUCH : UNDEC, ids, unreachable, dirtyBlocked);
    }

    // ------------------------------------------------------------------------------------------------------------------
    // Generators
    // ------------------------------------------------------------------------------------------------------------------

    enum Kind { HOT, CLEAN, BAD }

    static final class Gen {
        final Random r; final Case c; final World w; final int s, d; final long hot;
        Gen(Random r, Case c) {
            this.r = r; this.c = c; this.w = c.w;
            s = r.nextInt(64);
            int x; do x = r.nextInt(64); while (x == s);
            d = x; hot = (1L << s) | (1L << d);
            if (r.nextInt(100) < 85) c.t = new T(s, d, r.nextBoolean() ? "tcp" : "udp", PORTS[r.nextInt(3)]);
            else c.t = new T(s, d, "icmp", 0);
        }
        int cleanIdx() { int i; do i = r.nextInt(64); while (i == s || i == d); return i; }
        Kind kind(double pHot, double pBad) { double x = r.nextDouble(); return x < pHot ? Kind.HOT : x < pHot + pBad ? Kind.BAD : Kind.CLEAN; }

        String cleanAddr(int depth) {
            int roll = r.nextInt(100);
            if (roll < 35) return w.host(cleanIdx());
            if (roll < 60) for (int k = 0; k < 20; k++) {
                int plen = r.nextBoolean() ? 28 : 27, base = r.nextInt(64);
                if ((World.netMask(base, plen) & hot) == 0) return w.net(base, plen);
            }
            if (roll < 72) for (int k = 0; k < 20; k++) {
                int a = r.nextInt(64), b = Math.min(63, a + r.nextInt(16));
                if ((World.bits(a, b) & hot) == 0) return w.range(a, b);
            }
            if (roll < 90 && depth < 2) {
                List<String> m = new ArrayList<>();
                for (int i = 0, n = 1 + r.nextInt(3); i < n; i++) m.add(cleanAddr(depth + 1));
                return w.group(m);
            }
            return w.host(cleanIdx());
        }
        String hotAddr(int depth, boolean allowAny) {
            int x = r.nextBoolean() ? s : d, roll = r.nextInt(100);
            if (roll < 28) return w.host(x);
            if (roll < 52) return w.net(x, 26 + r.nextInt(3));
            if (roll < 66) return w.range(Math.max(0, x - r.nextInt(8)), Math.min(63, x + r.nextInt(8)));
            if (roll < 84 && depth < 2) {
                List<String> m = new ArrayList<>(List.of(hotAddr(depth + 1, false)));
                for (int i = 0, n = r.nextInt(3); i < n; i++) m.add(cleanAddr(depth + 1));
                Collections.shuffle(m, r);
                return w.group(m);
            }
            if (roll < 90 && allowAny) return "o-any";
            return w.host(x);
        }
        String badAddr() {
            int roll = r.nextInt(100);
            if (roll < 60) return w.bad(r.nextInt(6));
            if (roll < 75) return w.cycle(cleanIdx());
            if (roll < 90) { List<String> m = new ArrayList<>(List.of(cleanAddr(1), w.bad(r.nextInt(6)))); Collections.shuffle(m, r); return w.group(m); }
            return w.group(List.of());
        }
        String addr(Kind k, boolean allowAny) { return k == Kind.HOT ? hotAddr(0, allowAny) : k == Kind.BAD ? badAddr() : cleanAddr(0); }
        List<String> refs(Kind k, boolean allowAny) {
            List<String> refs = new ArrayList<>(List.of(addr(k, allowAny)));
            if (r.nextInt(100) < 18) refs.add(cleanAddr(1));
            Collections.shuffle(refs, r);
            return refs;
        }
        Cell cell(Kind k, double negP, boolean allowAny) { return new Cell(refs(k, allowAny), r.nextDouble() < negP); }

        // ---- services ----
        int[][] spec(boolean wantHot) {
            for (int tries = 0; tries < 30; tries++) {
                int n = 1 + r.nextInt(2); int[][] spec = new int[n][];
                int first = r.nextInt(2);
                for (int i = 0; i < n; i++) {
                    int a = ENDS[r.nextInt(5)], b = ENDS[r.nextInt(5)];
                    spec[i] = new int[] {(first + i) % 2, Math.min(a, b), Math.max(a, b)};
                }
                boolean contains = false;
                if (!c.t.proto().equals("icmp")) {
                    int p = c.t.proto().equals("tcp") ? 0 : 1;
                    for (int[] e : spec) if (e[0] == p && e[1] <= c.t.port() && c.t.port() <= e[2]) contains = true;
                }
                if (contains == wantHot) return spec;
            }
            int p = c.t.proto().equals("tcp") ? 0 : 1;
            return wantHot ? new int[][] {{p, c.t.port(), c.t.port()}} : new int[][] {{1 - p, c.t.port() == 0 ? 80 : c.t.port(), c.t.port() == 0 ? 80 : c.t.port()}};
        }
        String svc(Kind k) {
            if (k == Kind.BAD) return w.svcBad(r.nextInt(4));
            if (k == Kind.HOT) {
                if (c.t.proto().equals("icmp") || r.nextInt(100) < 20) return "o-any";
                if (r.nextInt(100) < 80) return w.svcLeaf(spec(true));
                return w.svcGroup(new ArrayList<>(List.of(w.svcLeaf(spec(true)), w.svcLeaf(spec(false)))));
            }
            return r.nextInt(100) < 85 ? w.svcLeaf(spec(false)) : w.svcGroup(new ArrayList<>(List.of(w.svcLeaf(spec(false)), w.svcLeaf(spec(false)))));
        }
        Cell svcCell(Kind k, double negP) {
            List<String> refs = new ArrayList<>(List.of(svc(k)));
            if (r.nextInt(100) < 12 && k != Kind.HOT) refs.add(w.svcLeaf(spec(false)));
            return new Cell(refs, r.nextDouble() < negP);
        }
    }

    static double one(Random r, double... xs) { return xs[r.nextInt(xs.length)]; }

    static Case genAsa(long seed, int index) {
        Random r = new Random(seed * 1_000_003L + index);
        Case c = new Case("ASA", seed, index);
        Gen g = new Gen(r, c);
        double pHot = one(r, 0, 0, 0.005, 0.02, 0.08), pBad = one(r, 0, 0, 0.02, 0.08), pNeg = one(r, 0, 0, 0.05);
        boolean allowAny = r.nextInt(4) == 0;
        int n = r.nextInt(5) == 0 ? r.nextInt(4) : 8 + r.nextInt(33), sections = 1 + r.nextInt(3);
        for (int i = 0; i < sections; i++) c.asa.add(new ArrayList<>());
        for (int i = 0; i < n; i++) {
            Boolean enabled = r.nextInt(100) < 12 ? Boolean.FALSE : r.nextInt(100) < 3 ? null : Boolean.TRUE;
            boolean off = Boolean.FALSE.equals(enabled);
            double h = off ? 0.5 : pHot, b = off ? 0 : pBad;
            String id = "r-asa-" + i;
            if (!off && r.nextInt(100) < 3) { c.asa.get(r.nextInt(sections)).add(new AsaRule(id, r.nextBoolean() ? null : Boolean.TRUE, true, null, null, null, null)); continue; }
            Cell src = g.cell(g.kind(h, b), pNeg, allowAny);
            List<String> mappedSrc = r.nextInt(100) < 3 ? null : r.nextInt(100) < 2 ? List.of() : g.refs(g.kind(h, b), allowAny);
            Cell dst = null; List<String> mappedDst = null;
            if (r.nextInt(100) < 40) { dst = g.cell(g.kind(h, b), pNeg, allowAny); mappedDst = r.nextInt(100) < 2 ? List.of() : g.refs(g.kind(h, b), allowAny); }
            c.asa.get(r.nextInt(sections)).add(new AsaRule(id, enabled, false, src, mappedSrc, dst, mappedDst));
        }
        return c;
    }

    static Boolean enabled(Random r) { int x = r.nextInt(100); return x < 12 ? Boolean.FALSE : x < 15 ? null : Boolean.TRUE; }

    static void genVips(Gen g, int n, double pHot, double pBad, double pNeg) {
        Random r = g.r;
        for (int i = 0; i < n; i++) {
            Boolean enabled = enabled(r);
            boolean off = Boolean.FALSE.equals(enabled);
            Kind ek = g.kind(off ? 0.5 : pHot, off ? 0 : pBad), mk = g.kind(off ? 0.5 : pHot, off ? 0 : pBad);
            List<String> refs = new ArrayList<>();
            if (ek == Kind.BAD) refs.add(g.w.vipBad(r.nextInt(3)));
            else if (r.nextInt(100) < 10) refs.add(ek == Kind.HOT ? g.w.host(r.nextBoolean() ? g.s : g.d) : g.w.host(g.cleanIdx()));
            else if (ek == Kind.HOT) { int x = r.nextBoolean() ? g.s : g.d; refs.add(r.nextBoolean() ? g.w.vip(x, x) : g.w.vip(Math.max(0, x - r.nextInt(6)), Math.min(63, x + r.nextInt(6)))); }
            else { int x = g.cleanIdx(); refs.add(g.w.vip(x, x)); }
            if (r.nextInt(100) < 12 && ek != Kind.HOT) { int x = g.cleanIdx(); refs.add(g.w.vip(x, x)); }
            Cell ext = new Cell(refs, r.nextDouble() < pNeg);
            List<String> mapped = r.nextInt(100) < 3 ? null : r.nextInt(100) < 2 ? List.of() : g.refs(mk, false);
            g.c.vips.add(new Vip("r-vip-" + i, enabled, ext, mapped));
        }
    }
    static void genSnats(Gen g, int n, double pFull, double pPool, double pBad, double pNeg) {
        Random r = g.r;
        for (int i = 0; i < n; i++) {
            Boolean enabled = enabled(r);
            boolean off = Boolean.FALSE.equals(enabled);
            double u = r.nextDouble(); Kind sk, dk;
            if (off || u < pFull) { sk = Kind.HOT; dk = Kind.HOT; }
            else if (u < pFull + 0.25) { sk = Kind.HOT; dk = Kind.CLEAN; }
            else if (u < pFull + 0.5) { sk = Kind.CLEAN; dk = Kind.HOT; }
            else { sk = Kind.CLEAN; dk = Kind.CLEAN; }
            if (!off && r.nextDouble() < pBad) sk = Kind.BAD;
            if (!off && r.nextDouble() < pBad) dk = Kind.BAD;
            List<String> pool = null;
            if (r.nextInt(100) >= 55) pool = r.nextInt(100) < 1 ? List.of() : g.refs(off ? Kind.HOT : g.kind(pPool, pBad), false);
            g.c.snats.add(new Snat("r-snat-" + i, enabled, !off && r.nextInt(100) < 4, g.cell(sk, pNeg, true), g.cell(dk, pNeg, true), pool));
        }
    }

    enum Slot { DEFINITE, UNCLEAN_MATCH, MISS, SNAT_HIT, SNAT_MISS, SNAT_DENY, SNAT_BAD, DISABLED }
    static final String[] ZONE_NAMES = {"port1", "port2", "port3"};

    static String other(Random r, String x) { String o; do o = ZONE_NAMES[r.nextInt(3)]; while (o.equals(x)); return o; }

    static Pol makePol(Gen g, Slot slot, int n, boolean hasZones) {
        Random r = g.r; Case c = g.c;
        String ing = c.ingress, egr = c.egress;
        Kind sk = Kind.HOT, dk = Kind.HOT, vk = Kind.HOT;
        List<String> from = zoneList(r, ing), to = zoneList(r, egr);
        Map<String, List<String>> extras = new LinkedHashMap<>();
        String action = r.nextInt(100) < 70 ? "accept" : "deny";
        Boolean enabled = r.nextInt(100) < 5 ? null : Boolean.TRUE;
        List<String> app = List.of(); boolean appNeg = false, snat = false, negSrc = false;
        boolean any = r.nextInt(100) < 20;
        switch (slot) {
            case DEFINITE -> { if (r.nextInt(100) < 10) extras.put("fgt-match-vip", List.of("enable")); enabled = Boolean.TRUE; }
            case UNCLEAN_MATCH -> {
                switch (r.nextInt(12)) {
                    case 0 -> extras.put("user", List.of("u-1"));
                    case 1 -> app = List.of("app-1");
                    case 2 -> { app = List.of("app-1"); appNeg = true; }
                    case 3 -> action = "ipsec";
                    case 4 -> extras.put("fgt-missing-default", List.of("service"));
                    case 5 -> from = null;
                    case 6 -> enabled = null;
                    case 7 -> { switch (r.nextInt(3)) { case 0 -> sk = Kind.BAD; case 1 -> dk = Kind.BAD; default -> vk = Kind.BAD; } }
                    case 8 -> { if (hasZones) from = List.of("ZONE-A"); else extras.put("fgt-unknown-key", List.of("x")); }
                    case 9 -> { extras.put("fgt-unparsed", List.of("true")); sk = Kind.BAD; dk = Kind.BAD; vk = Kind.BAD; }
                    case 10 -> extras.put("fgt-match-vip", List.of("enable"));
                    default -> negSrc = true;
                }
            }
            case MISS, SNAT_MISS -> {
                switch (r.nextInt(5)) {
                    case 0 -> sk = Kind.CLEAN; case 1 -> dk = Kind.CLEAN; case 2 -> vk = Kind.CLEAN;
                    case 3 -> from = List.of(other(r, ing));
                    default -> to = List.of(other(r, egr));
                }
                snat = slot == Slot.SNAT_MISS;
            }
            case SNAT_HIT -> { snat = true; if (r.nextInt(100) < 20) action = "ipsec"; else action = "accept"; if (hasZones && r.nextInt(100) < 10) to = List.of("ZONE-B"); }
            case SNAT_DENY -> { snat = true; action = "deny"; }
            case SNAT_BAD -> { snat = true; action = "accept"; if (r.nextBoolean()) sk = Kind.BAD; else if (r.nextBoolean()) dk = Kind.BAD; else vk = Kind.BAD; }
            case DISABLED -> { enabled = Boolean.FALSE; snat = r.nextBoolean(); }
        }
        if (snat && r.nextInt(100) < 40) extras.put("translated-source", List.of(g.w.bad(1)));
        Cell src = g.cell(sk, 0, any), dst = g.cell(dk, 0, any);
        if (negSrc) src = new Cell(src.refs(), true);
        Cell svc = g.svcCell(vk, 0);
        return new Pol("r-pol-" + n, enabled, from, to, src, dst, svc, app, appNeg, action, snat, extras);
    }
    static List<String> zoneList(Random r, String zone) {
        int x = r.nextInt(100);
        if (!known(zone)) return x < 50 ? List.of("any") : List.of(ZONE_NAMES[r.nextInt(3)]);
        if (x < 35) return List.of(zone);
        if (x < 60) return List.of("any");
        if (x < 80) return List.of(zone, other(r, zone));
        return List.of(other(r, zone), zone);
    }

    static void genPols(Gen g, int n, boolean hasZones) {
        Random r = g.r;
        int[] weights = new int[Slot.values().length]; int total = 0;
        for (int i = 0; i < weights.length; i++) { weights[i] = new int[] {0, 0, 1, 2, 4}[r.nextInt(5)]; total += weights[i]; }
        if (total == 0) weights[Slot.MISS.ordinal()] = 3;
        List<Slot> bag = new ArrayList<>();
        for (int i = 0; i < n; i++) {
            int x = r.nextInt(Arrays.stream(weights).sum()), acc = 0;
            for (int s = 0; s < weights.length; s++) { acc += weights[s]; if (x < acc) { bag.add(Slot.values()[s]); break; } }
        }
        for (int i = 0; i < n; i++) g.c.pols.add(makePol(g, bag.get(i), i, hasZones));
        if (n > 3 && r.nextInt(100) < 20) g.c.polSplit = 1 + r.nextInt(n - 1);
    }

    static Case genFgt(long seed, int index) {
        Random r = new Random(seed * 1_000_003L + 7919L + index);
        int mode = index % 3;
        Case c = new Case(mode == 0 ? "FGT-NAT" : mode == 1 ? "FGT-POLICY" : "FGT-MIXED", seed, index);
        Gen g = new Gen(r, c);
        if (r.nextInt(100) < 85) { c.ingress = ZONE_NAMES[r.nextInt(3)]; c.egress = other(r, c.ingress); }
        else if (r.nextBoolean()) c.egress = ZONE_NAMES[r.nextInt(3)]; else c.ingress = ZONE_NAMES[r.nextInt(3)];
        boolean hasZones = r.nextInt(100) < 20;
        if (hasZones) { c.w.zone("ZONE-A"); c.w.zone("ZONE-B"); }
        if (mode != 1) {
            int nv = mode == 0 ? r.nextInt(13) : r.nextInt(5), ns = mode == 0 ? r.nextInt(13) : r.nextInt(5);
            genVips(g, nv, one(r, 0, 0, 0.02, 0.1, 0.3), one(r, 0, 0, 0.05), one(r, 0, 0, 0.05));
            genSnats(g, ns, one(r, 0, 0, 0.03, 0.12), one(r, 0, 0, 0.03, 0.1), one(r, 0, 0, 0.05), one(r, 0, 0, 0.05));
        } else if (r.nextInt(100) < 30) {   // a VDOM that has a VIP: fgt-match-vip is no longer inert
            genVips(g, 1 + r.nextInt(2), 0, 0, 0);
        }
        if (mode != 0) genPols(g, mode == 1 ? 4 + r.nextInt(27) : r.nextInt(13), hasZones);
        return c;
    }

    // ------------------------------------------------------------------------------------------------------------------
    // Checks
    // ------------------------------------------------------------------------------------------------------------------

    static Nat run(Case c, PolicySnapshot s, int limit) {
        return HopNatEvaluator.evaluate(s, DEVICE, Binding.NONE, c.t.tuple(), c.ingress, c.egress, "", limit);
    }

    static final class Stats {
        final String name; final Map<String, Integer> counts = new TreeMap<>(); final List<String> overExamples = new ArrayList<>();
        Stats(String name) { this.name = name; }
        void add(String key) { counts.merge(key, 1, Integer::sum); }
        int get(String key) { return counts.getOrDefault(key, 0); }
    }

    static void check(Case c, Stats st) {
        PolicySnapshot snapshot = c.snapshot(null);
        Nat a = run(c, snapshot, BIG);
        String where = "\n" + c.describe();
        assertEquals(a, run(c, snapshot, BIG), "same input twice must give equal output" + where);
        assertEquals(a, run(c, c.snapshot(null), BIG), "a rebuilt snapshot must give equal output" + where);
        assertTrue(a.status().equals(HopNatEvaluator.NO_TRANSLATION) || a.status().equals(HopNatEvaluator.UNKNOWN), "status " + a.status() + where);
        assertEquals(c.t.tuple(), a.original(), where);
        Model m = model(c);
        String vendor = c.branch.equals("ASA") ? "ASA" : "FGT";
        String notEvaluated = vendor.equals("ASA") ? HopNatEvaluator.ASA_NAT_NOT_EVALUATED : HopNatEvaluator.FGT_NAT_NOT_EVALUATED;
        String cls = m.cls() == TOUCH ? "touching" : m.cls() == UNDEC ? "undecidable-only" : "clean";
        st.add(cls);
        if (m.unreachable() > 0) st.add("unreachable-policy-seen");
        if (m.dirtyBlocked() > 0) st.add("definite-match-blocked-by-undecidable");

        if (a.status().equals(HopNatEvaluator.NO_TRANSLATION)) {
            assertEquals(NONE, m.cls(), "FALSE NO_TRANSLATION: the model says rules " + m.ids() + " may touch the tuple" + where);
            assertEquals(c.t.tuple(), a.translated(), where);
            assertEquals(HopNatEvaluator.NAT_NO_RULE_MATCHED, a.reason(), where);
            assertTrue(a.rules().isEmpty() && a.undecidableRules().isEmpty(), where);
            st.add("evaluator NO_TRANSLATION");
        } else {
            assertNull(a.translated(), where);
            assertEquals(notEvaluated, a.reason(), "UNKNOWN reason" + where);
            assertTrue(a.rules().isEmpty(), where);
            List<Map<String, Object>> rows = a.undecidableRules();
            assertFalse(rows.isEmpty(), "UNKNOWN without a named rule row" + where);
            assertTrue(rows.size() <= HopNatEvaluator.ASA_NAT_ROWS, "row cap" + where);
            Set<String> rowIds = new HashSet<>(), known = new HashSet<>(c.ruleIds());
            Set<String> secrets = new HashSet<>();
            for (var o : c.w.objects.values()) { secrets.add(o.id()); secrets.add(o.name()); secrets.addAll(o.values()); }
            for (Map<String, Object> row : rows) {
                assertTrue(ROW_KEYS.containsAll(row.keySet()), "row keys " + row.keySet() + where);
                assertTrue(ROW_REASONS.contains((String) row.get("pathReason")), "row reason " + row + where);
                assertTrue(rowIds.add((String) row.get("ruleId")), "duplicate row" + where);
                assertTrue(known.contains((String) row.get("ruleId")), "row names no rule of the case: " + row + where);
                for (Object v : row.values()) {
                    String text = String.valueOf(v);
                    assertFalse(secrets.contains(text) || text.contains("192.0.2.") || text.contains("ip-netmask") || text.contains("ip-range"), "row leaks a cell value or object name: " + row + where);
                }
            }
            if (rows.size() < HopNatEvaluator.ASA_NAT_ROWS) assertTrue(rowIds.containsAll(m.ids()), "a rule the model cannot exclude is missing from the rows: " + m.ids() + " vs " + rowIds + where);
            st.add("evaluator UNKNOWN");
            if (m.cls() == NONE) {
                st.add("over-conservative");
                boolean unresolvedOnly = rows.stream().allMatch(row -> HopNatEvaluator.NAT_RULE_SELECTOR_UNRESOLVED.equals(row.get("pathReason")));
                st.add("over-conservative: " + (c.polSplit > 0 ? "split policy sections" : unresolvedOnly ? "every named rule has an unresolved cell the model can exclude" : "a named rule the model excludes (the model ends the walk at a definite match through a negated cell)"));
                if (st.overExamples.size() < 4) st.overExamples.add("seed " + c.seed + " case " + c.index);
            }
        }

        // rule order does not change the verdict (policy order is meaningful and is kept)
        Random shuffle = new Random(c.seed * 31 + c.index);
        for (int k = 0; k < 2; k++) {
            Nat b = run(c, c.snapshot(shuffle), BIG);
            assertEquals(a.status(), b.status(), "shuffle changes the status" + where);
            assertEquals(a.reason(), b.reason(), "shuffle changes the reason" + where);
            if (a.undecidableRules().size() < HopNatEvaluator.ASA_NAT_ROWS && b.undecidableRules().size() < HopNatEvaluator.ASA_NAT_ROWS)
                assertEquals(ids(a), ids(b), "shuffle changes the named rules" + where);
        }

        // analysis budget: more rule work than workLimit is UNKNOWN NAT_ANALYSIS_BUDGET, never NO_TRANSLATION
        int lower = vendor.equals("ASA") ? c.asaRuleCount() : c.fgtNatRuleCount();
        int[] limits = {0, 1, 2, 3, 5, 8, 13, 21, 34, 55, 89, 144, 233, 400, 1000};
        boolean passedBefore = false;
        for (int limit : limits) {
            Nat b = run(c, snapshot, limit);
            boolean budget = b.status().equals(HopNatEvaluator.UNKNOWN) && b.reason().equals(HopNatEvaluator.NAT_ANALYSIS_BUDGET);
            if (limit < lower) { assertTrue(budget, "limit " + limit + " < " + lower + " rules must exhaust the budget, got " + b.status() + "/" + b.reason() + where); st.add("budget-exhausted"); }
            if (budget) {
                assertFalse(passedBefore, "budget is not monotone at limit " + limit + where);
                assertTrue(b.undecidableRules().isEmpty() && b.translated() == null, where);
            } else {
                passedBefore = true;
                assertEquals(a, b, "a limit that suffices must give the unlimited answer, limit " + limit + where);
            }
        }
    }
    static Set<Object> ids(Nat n) { Set<Object> s = new TreeSet<>(); for (var row : n.undecidableRules()) s.add(row.get("ruleId")); return s; }

    static void print(Stats st) { System.out.println("HopNatAsaFortiGateOracleTest " + st.name + " cases=" + st.counts.getOrDefault("cases", 0) + " " + st.counts + " overConservativeExamples=" + st.overExamples); }
    static void floor(Stats st, String key, int min) { assertTrue(st.get(key) >= min, st.name + ": non-vacuity floor '" + key + "' " + st.get(key) + " < " + min + " in " + st.counts); }

    @Test void asaNatNeverSaysNoTranslationWhenARuleCanTouchTheTuple() {
        Stats st = new Stats("ASA");
        for (long seed : SEEDS) for (int i = 0; i < CASES; i++) { st.add("cases"); check(genAsa(seed, i), st); }
        print(st);
        floor(st, "touching", 150); floor(st, "undecidable-only", 80); floor(st, "clean", 150); floor(st, "budget-exhausted", 300);
        floor(st, "evaluator NO_TRANSLATION", 150);
    }

    @Test void fortiGateVipAndCentralSnatNeverSayNoTranslationWhenARuleCanTouchTheTuple() {
        Stats st = new Stats("FGT-NAT");
        for (long seed : SEEDS) for (int i = 0; i < CASES * 3; i += 3) { st.add("cases"); check(genFgt(seed, i), st); }
        print(st);
        floor(st, "touching", 60); floor(st, "undecidable-only", 30); floor(st, "clean", 40); floor(st, "budget-exhausted", 150);
        floor(st, "evaluator NO_TRANSLATION", 40);
    }

    @Test void fortiGatePolicyModeSnatNeverSaysNoTranslationWhenAReachablePolicyCanTouchTheTuple() {
        Stats st = new Stats("FGT-POLICY+MIXED");
        for (long seed : SEEDS) for (int i = 0; i < CASES * 3; i++) {
            if (i % 3 == 0) continue;
            st.add("cases"); check(genFgt(seed, i), st);
        }
        print(st);
        floor(st, "touching", 150); floor(st, "undecidable-only", 80); floor(st, "clean", 100);
        floor(st, "unreachable-policy-seen", 60); floor(st, "definite-match-blocked-by-undecidable", 25);
        floor(st, "evaluator NO_TRANSLATION", 100);
    }

    // ------------------------------------------------------------------------------------------------------------------
    // Direct cases
    // ------------------------------------------------------------------------------------------------------------------

    static PolicySnapshot snap(String vendor, List<Section> sections, Map<String, PolicyObject> objects) {
        return new PolicySnapshot(new Metadata("snap-d", "src-d", "SRC-D", vendor, "c-d", "CONT-D", "pol-d", "2026-11-29T00:00:00Z", "art-d", List.of()), sections, objects);
    }
    static Map<String, PolicyObject> objects(World w) { return w.objects; }
    static Nat eval(PolicySnapshot s, Tuple t, int limit) { return HopNatEvaluator.evaluate(s, DEVICE, Binding.NONE, t, "port1", "port2", "", limit); }
    static final Cell ANY = new Cell(List.of("o-any"), false), NOAPP = new Cell(List.of(), false);

    /** Regression: a negated cell of an ASA NAT rule is never read as its plain object (here: the rule covers every address but one). */
    @Test void negatedAsaNatCellsAreUnresolvedNotTheirPlainObject() {
        World w = new World(); String h = w.host(1);
        Tuple t = new Tuple(ip(5), ip(6), "tcp", 80);   // neither address is 192.0.2.1: the negated cell covers both
        for (int which = 0; which < 2; which++) {
            Map<String, List<String>> x = new LinkedHashMap<>();
            x.put("translated-source", List.of(w.host(40)));
            if (which == 1) x.put("translated-destination", List.of(w.host(41)));
            Cell negated = new Cell(List.of(h), true);
            Rule rule = new Rule("r-neg", null, 1, "nat-rule-1", Boolean.TRUE, which == 0 ? negated : ANY, which == 1 ? negated : ANY, ANY, NOAPP, "source-nat", "", "", x);
            Nat n = eval(snap("ASA", List.of(new Section("s", "ASA NAT section 1", "ASA NAT", null, List.of(rule))), objects(w)), t, BIG);
            assertEquals(HopNatEvaluator.UNKNOWN, n.status(), "negated " + (which == 0 ? "source" : "destination") + " cell must keep the tuple UNKNOWN");
            assertEquals(HopNatEvaluator.ASA_NAT_NOT_EVALUATED, n.reason());
            assertEquals(List.of("r-neg"), n.undecidableRules().stream().map(row -> row.get("ruleId")).toList());
        }
    }

    /** Regression: a negated external cell of a FortiGate VIP rule is never read as its plain object. */
    @Test void negatedVipExternalCellIsUnresolvedNotTheirPlainObject() {
        World w = new World(); String ext = w.vip(1, 1);
        Tuple t = new Tuple(ip(5), ip(6), "tcp", 80);
        Map<String, List<String>> x = new LinkedHashMap<>();
        x.put("translated-destination", List.of(w.host(40)));
        Rule rule = new Rule("r-vneg", null, 1, "vip-rule-1", Boolean.TRUE, ANY, new Cell(List.of(ext), true), ANY, NOAPP, "destination-nat", "", "", x);
        Nat n = eval(snap("FGT", List.of(new Section("s", "FGT VIP", "FGT NAT", null, List.of(rule))), objects(w)), t, BIG);
        assertEquals(HopNatEvaluator.UNKNOWN, n.status());
        assertEquals(HopNatEvaluator.FGT_NAT_NOT_EVALUATED, n.reason());
        assertEquals(List.of("r-vneg"), n.undecidableRules().stream().map(row -> row.get("ruleId")).toList());
    }

    /**
     * OBSERVED today, not a proven rule: an empty {@code FGT NAT} section (the mapper emits one for a VDOM with
     * {@code central-nat enable} and no map entries, or one that has VIP groups only) is UNKNOWN with the reason
     * FGT_NAT_NOT_EVALUATED and no rule row. A0-FG-21 says a central-NAT VDOM stays unsupported until measured; the class
     * carries no comment for the empty section itself. Open question for the PO: is an empty central-NAT section "no
     * rule can touch" (NO_TRANSLATION) or "central NAT is on, so unevaluated" (UNKNOWN)? Fail-closed holds either way.
     */
    @Test void OBSERVED_anEmptyFgtNatSectionIsUnknownWithoutARuleRow() {
        World w = new World();
        Tuple t = new Tuple(ip(5), ip(6), "tcp", 80);
        for (String name : List.of("FGT VIP", "FGT central SNAT")) {
            Nat n = eval(snap("FGT", List.of(new Section("s", name, "FGT NAT", null, List.of())), objects(w)), t, BIG);
            assertEquals(HopNatEvaluator.UNKNOWN, n.status(), name);
            assertEquals(HopNatEvaluator.FGT_NAT_NOT_EVALUATED, n.reason(), name);
            assertTrue(n.undecidableRules().isEmpty(), name);
        }
    }

    @Test void noNatSectionAtAllIsNoTranslationAndEmptyAsaIsToo() {
        World w = new World();
        Tuple t = new Tuple(ip(5), ip(6), "tcp", 80);
        assertEquals(HopNatEvaluator.NO_TRANSLATION, eval(snap("FGT", List.of(), objects(w)), t, BIG).status());
        assertEquals(HopNatEvaluator.NO_TRANSLATION, eval(snap("ASA", List.of(new Section("s", "ASA NAT section 1", "ASA NAT", null, List.of())), objects(w)), t, BIG).status());
    }

    private static Rule policy(String id, Boolean enabled, List<String> from, List<String> to, Cell src, Cell dst, Cell svc, String action, boolean snat, Map<String, List<String>> extra) {
        Map<String, List<String>> x = new LinkedHashMap<>(extra);
        if (from != null) x.put("from", from);
        if (to != null) x.put("to", to);
        if (snat) x.put("source-translation-type", List.of("dynamic-ip-and-port"));
        return new Rule(id, null, 1, id, enabled, src, dst, svc, NOAPP, action, "", "", x);
    }
    private static Nat policyWalk(World w, Rule... rules) {
        return eval(snap("FGT", List.of(new Section("s", "root policy", "FGT firewall policy", null, List.of(rules))), objects(w)), new Tuple(ip(5), ip(6), "tcp", 80), BIG);
    }

    /** The reachability rule of policy-mode SNAT, case by case (the random sweep covers the same shapes in bulk). */
    @Test void policyModeSnatReachabilityTable() {
        World w = new World();
        Cell s5 = new Cell(List.of(w.host(5)), false), d6 = new Cell(List.of(w.host(6)), false), s9 = new Cell(List.of(w.host(9)), false);
        Cell svc80 = new Cell(List.of(w.svcLeaf(new int[][] {{0, 80, 80}})), false);
        List<String> p1 = List.of("port1"), p2 = List.of("port2"), any = List.of("any");
        Map<String, List<String>> none = Map.of();
        Rule definite = policy("definite", Boolean.TRUE, p1, p2, s5, d6, svc80, "accept", false, none);
        Rule snatHit = policy("snat-hit", Boolean.TRUE, any, any, ANY, ANY, ANY, "accept", true, none);
        // SNAT first: reachable, UNKNOWN
        assertEquals(HopNatEvaluator.UNKNOWN, policyWalk(w, snatHit).status());
        // a definite plain match before the SNAT policy ends the walk: nothing can translate
        assertEquals(HopNatEvaluator.NO_TRANSLATION, policyWalk(w, definite, snatHit).status());
        // ... but an earlier policy that might match and is not clean (a user criterion) keeps the walk open
        Rule undecidable = policy("undecidable", Boolean.TRUE, p1, p2, s5, d6, svc80, "accept", false, Map.of("user", List.of("u-1")));
        Nat open = policyWalk(w, undecidable, definite, snatHit);
        assertEquals(HopNatEvaluator.UNKNOWN, open.status());
        assertEquals(List.of("snat-hit"), open.undecidableRules().stream().map(row -> row.get("ruleId")).toList());
        // an earlier unclean policy that cannot match the tuple does not hold the walk open
        Rule farAway = policy("far", Boolean.TRUE, p1, p2, s9, d6, svc80, "accept", false, Map.of("user", List.of("u-1")));
        assertEquals(HopNatEvaluator.NO_TRANSLATION, policyWalk(w, farAway, definite, snatHit).status());
        // a deny SNAT policy and a disabled one translate nothing
        assertEquals(HopNatEvaluator.NO_TRANSLATION, policyWalk(w, policy("snat-deny", Boolean.TRUE, any, any, ANY, ANY, ANY, "deny", true, none)).status());
        assertEquals(HopNatEvaluator.NO_TRANSLATION, policyWalk(w, policy("snat-off", Boolean.FALSE, any, any, ANY, ANY, ANY, "accept", true, none)).status());
        // enabled unknown (null) can be enabled
        assertEquals(HopNatEvaluator.UNKNOWN, policyWalk(w, policy("snat-null", null, any, any, ANY, ANY, ANY, "accept", true, none)).status());
        // zone cells that differ only by any: "any" cannot be excluded, a named other zone can
        assertEquals(HopNatEvaluator.UNKNOWN, policyWalk(w, policy("z-any", Boolean.TRUE, any, p2, ANY, ANY, ANY, "accept", true, none)).status());
        assertEquals(HopNatEvaluator.NO_TRANSLATION, policyWalk(w, policy("z-other", Boolean.TRUE, List.of("port3"), p2, ANY, ANY, ANY, "accept", true, none)).status());
        // a zone placement is not compared by name
        World zw = new World(); zw.zone("ZONE-A");
        assertEquals(HopNatEvaluator.UNKNOWN, policyWalk(zw, policy("zone", Boolean.TRUE, List.of("ZONE-A"), p2, ANY, ANY, ANY, "accept", true, none)).status());
        // a definite match whose own placement is a zone is not definite: it cannot end the walk
        assertEquals(HopNatEvaluator.UNKNOWN, policyWalk(zw, policy("zdef", Boolean.TRUE, List.of("ZONE-A"), p2, s5, d6, svc80, "accept", false, none), snatHit).status());
        // fgt-match-vip is inert only in a VDOM without VIPs
        Rule matchVip = policy("mvip", Boolean.TRUE, p1, p2, s5, d6, svc80, "accept", false, Map.of("fgt-match-vip", List.of("enable")));
        assertEquals(HopNatEvaluator.NO_TRANSLATION, policyWalk(w, matchVip, snatHit).status());
        World vw = new World(); vw.vip(50, 50);
        Rule vipFar = new Rule("r-vip", null, 1, "vip", Boolean.TRUE, ANY, new Cell(List.of("o-vip-50-50"), false), ANY, NOAPP, "destination-nat", "", "",
            Map.of("from", List.of("any"), "to", List.of("any"), "translated-destination", List.of(vw.host(51))));
        Nat vipOpen = eval(snap("FGT", List.of(new Section("v", "FGT VIP", "FGT NAT", null, List.of(vipFar)),
            new Section("s", "root policy", "FGT firewall policy", null, List.of(matchVip, snatHit))), objects(vw)), new Tuple(ip(5), ip(6), "tcp", 80), BIG);
        assertEquals(HopNatEvaluator.UNKNOWN, vipOpen.status(), "with a VIP present a match-vip policy does not end the walk");
    }

    /**
     * Regression (shrunk from seed 20261129, FGT-POLICY case 1327): the policy list reached the evaluator as two
     * {@code FGT firewall policy} sections (the mapper writes one, a stored snapshot may not). An earlier policy that
     * might match and is not clean (here a user criterion in the first section) keeps the walk open for the policies after
     * it, in whichever section they stand; a definite match in the second section must not end the walk and hide a later
     * SNAT policy.
     */
    @Test void anUndecidablePolicyInAnEarlierSectionKeepsTheWalkOpen() {
        World w = new World();
        Cell s5 = new Cell(List.of(w.host(5)), false), d6 = new Cell(List.of(w.host(6)), false);
        Cell svc80 = new Cell(List.of(w.svcLeaf(new int[][] {{0, 80, 80}})), false);
        List<String> p1 = List.of("port1"), p2 = List.of("port2"), any = List.of("any");
        Rule undecidable = policy("undecidable", Boolean.TRUE, p1, p2, s5, d6, svc80, "accept", false, Map.of("user", List.of("u-1")));
        Rule definite = policy("definite", Boolean.TRUE, p1, p2, s5, d6, svc80, "accept", false, Map.of());
        Rule snatHit = policy("snat-hit", Boolean.TRUE, any, any, ANY, ANY, ANY, "accept", true, Map.of());
        Tuple t = new Tuple(ip(5), ip(6), "tcp", 80);
        Section first = new Section("s1", "root policy", "FGT firewall policy", null, List.of(undecidable));
        Section second = new Section("s2", "root policy 2", "FGT firewall policy", null, List.of(definite, snatHit));
        Nat open = eval(snap("FGT", List.of(first, second), objects(w)), t, BIG);
        assertEquals(HopNatEvaluator.UNKNOWN, open.status());
        assertEquals(List.of("snat-hit"), open.undecidableRules().stream().map(row -> row.get("ruleId")).toList());
        // controls: the same two policies without the undecidable one ahead end the walk, in one section or two
        assertEquals(HopNatEvaluator.NO_TRANSLATION, eval(snap("FGT", List.of(second), objects(w)), t, BIG).status());
        assertEquals(HopNatEvaluator.NO_TRANSLATION, eval(snap("FGT", List.of(new Section("s", "root policy", "FGT firewall policy", null, List.of(definite, snatHit))), objects(w)), t, BIG).status());
    }

    /** One rule with a wide nested group costs more than the limit: the answer is the budget, never NO_TRANSLATION; with room it is clean. */
    @Test void aHeavyCellExhaustsTheBudgetForBothVendors() {
        World w = new World();
        List<String> inner = new ArrayList<>();
        for (int g = 0; g < 6; g++) {
            List<String> hosts = new ArrayList<>();
            for (int h = 0; h < 8; h++) hosts.add(w.host(10 + g * 8 + h));
            inner.add(w.group(hosts));
        }
        Cell heavy = new Cell(List.of(w.group(inner)), false);
        Tuple t = new Tuple(ip(1), ip(2), "tcp", 80);
        Rule asa = new Rule("r-heavy", null, 1, "nat-rule-1", Boolean.TRUE, heavy, ANY, ANY, NOAPP, "source-nat", "", "", Map.of("translated-source", List.of(w.host(60))));
        PolicySnapshot a = snap("ASA", List.of(new Section("s", "ASA NAT section 1", "ASA NAT", null, List.of(asa))), objects(w));
        Rule snat = new Rule("r-heavy", null, 1, "snat-rule-1", Boolean.TRUE, heavy, ANY, ANY, NOAPP, "source-nat", "", "", Map.of("fgt-central-snat", List.of("UNSUPPORTED")));
        PolicySnapshot f = snap("FGT", List.of(new Section("s", "FGT central SNAT", "FGT NAT", null, List.of(snat))), objects(w));
        for (PolicySnapshot s : List.of(a, f)) {
            assertEquals(HopNatEvaluator.NO_TRANSLATION, eval(s, t, BIG).status());
            Nat tight = eval(s, t, 20);
            assertEquals(HopNatEvaluator.UNKNOWN, tight.status());
            assertEquals(HopNatEvaluator.NAT_ANALYSIS_BUDGET, tight.reason());
            assertTrue(tight.undecidableRules().isEmpty() && tight.translated() == null);
        }
    }
}
