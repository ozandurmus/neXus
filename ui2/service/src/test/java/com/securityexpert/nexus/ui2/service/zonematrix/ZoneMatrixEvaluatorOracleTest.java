package com.securityexpert.nexus.ui2.service.zonematrix;

import static com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixEvaluator.NOT_EVALUABLE_REASONS;
import static com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixEvaluator.OUTCOME_COMPLIANT;
import static com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixEvaluator.OUTCOME_NOT_EVALUABLE;
import static com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixEvaluator.OUTCOME_UNKNOWN;
import static com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixEvaluator.OUTCOME_VIOLATION;
import static com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixEvaluator.UNKNOWN_REASONS;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.securityexpert.nexus.ui2.policy.PolicySchedule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Cell;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Metadata;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.PolicyObject;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Section;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Target;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixEvaluator.CellViolation;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixEvaluator.CompiledVersion;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixEvaluator.EvaluationResult;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixEvaluator.RuleEvaluation;
import java.time.Instant;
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
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.function.LongPredicate;
import java.util.function.Supplier;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;

/**
 * Brute-force oracle for the Zone Matrix evaluator (docs/design/ZONE_MATRIX_CONTRACT.md, FROZEN rev 2, sections 5.2,
 * 5.4, 5.7 and criteria ZM-4, ZM-5, ZM-6, ZM-9): random small matrices and Check Point / Palo Alto rulebases are
 * evaluated by {@link ZoneMatrixEvaluator} and, independently, by an enumeration written here from the contract text
 * only (it shares no code with the engine and does not use the interval arithmetic or the partition of the engine).
 *
 * <p><b>Universe.</b> Zone blocks lie inside {@code 192.0.2.0/29} (eight hosts, three zones Z-ALPHA-01..03, longest
 * prefix wins, hosts without a block are UNASSIGNED). The oracle enumerates one probe address per address class: the
 * eight hosts, one unassigned address inside {@code 192.0.2.0/24}, one inside {@code 198.51.100.0/24} and one outside
 * both. The rule menu uses TCP/UDP service objects including ranges, so the service dimension is enumerated over the
 * full 65536 ports per protocol, not over four chosen ports. Documentation addresses only; no real names.</p>
 *
 * <p><b>Direction of each check.</b> Soundness (no false COMPLIANT) and "no invented VIOLATION" are asserted for every
 * rule. A rule with an undecidable part (unresolved object, empty or broken group, unusable negation, unknown enabled
 * state) must never be COMPLIANT, carries a reason from the fixed vocabulary, and a VIOLATION on it must be proven by
 * its decided parts alone. Completeness (the oracle finds a violating pair, so the engine must say VIOLATION; the oracle
 * finds none and no IPv6 part, so the engine must say COMPLIANT) is asserted only for rules whose match is exact, that
 * is, with no dropped narrowing constraint: where section 5.3 allows an upper bound the engine may answer
 * NOT_EVALUABLE in places the oracle could decide, so those rules are checked for soundness only. A time-limited or
 * identity-limited rule is an upper-bound rule, not an undecided one: when its upper bound is inside the matrix the
 * contract makes it COMPLIANT, so that is not treated as a fail-closed anchor. NAT views are not generated here (the
 * NAT dual view stays covered by the example tests); a NAT-only snapshot is checked for ZM-6.</p>
 */
class ZoneMatrixEvaluatorOracleTest {
    private static final Instant NOW = Instant.parse("2026-11-15T09:00:00Z");
    private static final int CASES_PER_VENDOR = 400;
    private static final long BASE = ip(192, 0, 2, 0);
    private static final long[] PROBES = {
        BASE, BASE + 1, BASE + 2, BASE + 3, BASE + 4, BASE + 5, BASE + 6, BASE + 7,
        ip(192, 0, 2, 200), ip(198, 51, 100, 1), ip(203, 0, 113, 9)};
    private static final String UNASSIGNED = "UNASSIGNED";
    private static final List<String> ZONE_IDS = List.of(
            "00000000-0000-4000-8000-000000000001",
            "00000000-0000-4000-8000-000000000002",
            "00000000-0000-4000-8000-000000000003");
    private static final String[] ZONE_NAMES = {"Z-ALPHA-01", "Z-ALPHA-02", "Z-ALPHA-03"};
    private static final List<String> CELL_ENTRY_POOL = List.of(
            "tcp/22", "tcp/80", "tcp/443", "tcp/8080", "tcp/80-443", "tcp/8000-8100", "udp/53", "udp/1-1000");
    private static final List<String> SEVERITIES = List.of("LOW", "MEDIUM", "HIGH", "CRITICAL");
    private static final Pattern PORT_ENTRY = Pattern.compile("(tcp|udp)/(\\d+)(?:-(\\d+))?");

    private static long ip(int a, int b, int c, int d) {
        return ((long) a << 24) | ((long) b << 16) | ((long) c << 8) | d;
    }

    private static long parseIp(String text) {
        String[] p = text.split("\\.");
        return ip(Integer.parseInt(p[0]), Integer.parseInt(p[1]), Integer.parseInt(p[2]), Integer.parseInt(p[3]));
    }

    // ---- The independent model of the matrix -------------------------------------------------------------------

    private record BlockSpec(int zone, int offset, int prefix) {
        int size() { return 1 << (32 - prefix); }
        boolean contains(long ip) { return ip >= BASE + offset && ip < BASE + offset + size(); }
        String text() { return "192.0.2." + offset + "/" + prefix; }
    }

    private record CellSpecModel(String source, String destination, String statement, String severity, List<String> entries) {}

    private static final class MatrixModel {
        final List<BlockSpec> blocks = new ArrayList<>();
        final Map<String, CellSpecModel> cells = new HashMap<>();
        String defaultStatement;
        String defaultSeverity;

        /** Longest prefix wins; an address in no block is UNASSIGNED (contract section 3.2, 3.3). */
        String zoneOf(long ip) {
            BlockSpec best = null;
            for (BlockSpec b : blocks) {
                if (b.contains(ip) && (best == null || b.prefix() > best.prefix())) best = b;
            }
            return best == null ? UNASSIGNED : ZONE_IDS.get(best.zone());
        }

        /** Statement in force (section 4.1, 3.3: UNASSIGNED to UNASSIGNED without a cell is DENY_ALL). */
        String statement(String src, String dst) {
            CellSpecModel c = cells.get(src + "->" + dst);
            if (c != null) return c.statement();
            if (UNASSIGNED.equals(src) && UNASSIGNED.equals(dst)) return "DENY_ALL";
            return defaultStatement;
        }

        String severity(String src, String dst) {
            CellSpecModel c = cells.get(src + "->" + dst);
            return c != null ? c.severity() : defaultSeverity;
        }

        PortSet allowed(String src, String dst) {
            CellSpecModel c = cells.get(src + "->" + dst);
            PortSet out = new PortSet();
            if (c != null) for (String e : c.entries()) out.addEntry(e);
            return out;
        }

        /** ZM-5 and section 5.7 step 4 for one pair and one service set. */
        boolean violates(String src, String dst, PortSet service) {
            switch (statement(src, dst)) {
                case "ALLOW_ANY":
                    return false;
                case "DENY_ALL":
                    return !service.isEmpty();
                case "ALLOW_LISTED":
                    if (service.any) return true;
                    return service.notIn(allowed(src, dst));
                default:
                    throw new IllegalStateException("unknown statement");
            }
        }
    }

    /** A set of TCP and UDP ports, enumerated over the full port range, plus the literal service "any". */
    private static final class PortSet {
        final BitSet tcp = new BitSet(65536);
        final BitSet udp = new BitSet(65536);
        boolean any;

        boolean isEmpty() { return !any && tcp.isEmpty() && udp.isEmpty(); }

        void addEntry(String entry) {
            Matcher m = PORT_ENTRY.matcher(entry);
            if (!m.matches()) throw new IllegalArgumentException(entry);
            int lo = Integer.parseInt(m.group(2));
            int hi = m.group(3) == null ? lo : Integer.parseInt(m.group(3));
            (m.group(1).equals("tcp") ? tcp : udp).set(lo, hi + 1);
        }

        void addAll(PortSet other) {
            tcp.or(other.tcp);
            udp.or(other.udp);
            any |= other.any;
        }

        /** True when this set holds a port the other does not (the service "any" is never inside a finite set). */
        boolean notIn(PortSet other) {
            if (any) return true;
            BitSet t = (BitSet) tcp.clone();
            t.andNot(other.tcp);
            BitSet u = (BitSet) udp.clone();
            u.andNot(other.udp);
            return !t.isEmpty() || !u.isEmpty();
        }

        boolean holds(String proto, int port) {
            return any || (proto.equals("tcp") ? tcp : udp).get(port);
        }
    }

    // ---- Object menu (fixed; the rules pick from it) -----------------------------------------------------------

    private record AddrObj(boolean decided, boolean v6, boolean isAny, LongPredicate matches) {}

    private static final Map<String, AddrObj> ADDR_MODEL = new LinkedHashMap<>();
    private static final Map<String, PortSet> SVC_MODEL = new LinkedHashMap<>();
    private static final Set<String> SVC_UNDECIDED = new HashSet<>(List.of("ghost-svc", "unres-svc"));
    private static final Map<String, PolicyObject> OBJECTS = new LinkedHashMap<>();
    private static final List<String> ADDR_DECIDED = new ArrayList<>();
    private static final List<String> ADDR_DECIDED_PLAIN = new ArrayList<>();
    private static final List<String> ADDR_ANCHORS = List.of("ghost-addr", "unres-addr", "empty-grp", "bad-grp");
    private static final List<String> SVC_DECIDED = new ArrayList<>();

    private static PolicyObject addrObject(String id, String... values) {
        return new PolicyObject(id, id.toUpperCase(), "address", List.of(), List.of(values), "RESOLVED");
    }

    private static void net(String id, long lo, long hi, String cidr) {
        OBJECTS.put(id, addrObject(id, "ip-netmask: " + cidr));
        ADDR_MODEL.put(id, new AddrObj(true, false, false, ip -> ip >= lo && ip <= hi));
        ADDR_DECIDED.add(id);
        ADDR_DECIDED_PLAIN.add(id);
    }

    private static void group(String id, boolean decided, boolean v6, List<String> members) {
        OBJECTS.put(id, new PolicyObject(id, id.toUpperCase(), "group", members, List.of(), "RESOLVED"));
        if (!decided) {
            ADDR_MODEL.put(id, new AddrObj(false, false, false, ip -> false));
            return;
        }
        LongPredicate any = ip -> false;
        for (String member : members) {
            LongPredicate prev = any;
            LongPredicate m = ADDR_MODEL.get(member).matches();
            any = ip -> prev.test(ip) || m.test(ip);
        }
        ADDR_MODEL.put(id, new AddrObj(true, v6, false, any));
        ADDR_DECIDED.add(id);
        if (!v6) ADDR_DECIDED_PLAIN.add(id);
    }

    private static void service(String id, String type, List<String> values, String... entries) {
        OBJECTS.put(id, new PolicyObject(id, id.toUpperCase(), type, List.of(), values, "RESOLVED"));
        PortSet set = new PortSet();
        for (String e : entries) set.addEntry(e);
        SVC_MODEL.put(id, set);
        SVC_DECIDED.add(id);
    }

    static {
        for (int k = 0; k < 8; k++) net("h" + k, BASE + k, BASE + k, "192.0.2." + k + "/32");
        net("n29", BASE, BASE + 7, "192.0.2.0/29");
        net("n30a", BASE, BASE + 3, "192.0.2.0/30");
        net("n30b", BASE + 4, BASE + 7, "192.0.2.4/30");
        net("n31a", BASE + 2, BASE + 3, "192.0.2.2/31");
        net("n31b", BASE + 6, BASE + 7, "192.0.2.6/31");
        net("far", ip(198, 51, 100, 0), ip(198, 51, 100, 255), "198.51.100.0/24");
        group("g-mix", true, false, List.of("h1", "h6"));
        group("g-nest", true, false, List.of("g-mix", "n31a", "far"));
        group("g-far", true, false, List.of("n30b", "far"));

        // IPv4 plus IPv6 in one object: the IPv4 part is evaluated, the IPv6 part never lets the rule be COMPLIANT.
        OBJECTS.put("v6mix", addrObject("v6mix", "ip-netmask: 192.0.2.3/32", "ip-netmask: 2001:db8::1/128"));
        ADDR_MODEL.put("v6mix", new AddrObj(true, true, false, ip -> ip == BASE + 3));
        ADDR_DECIDED.add("v6mix");
        OBJECTS.put("v6only", addrObject("v6only", "ip-netmask: 2001:db8:1::/48"));
        ADDR_MODEL.put("v6only", new AddrObj(true, true, false, ip -> false));
        ADDR_DECIDED.add("v6only");
        // The literal "any" includes IPv6 on both vendors (section 5.7 step 2).
        OBJECTS.put("obj-any", new PolicyObject("obj-any", "ANY", "any", List.of(), List.of("any"), "RESOLVED"));
        ADDR_MODEL.put("obj-any", new AddrObj(true, true, true, ip -> true));
        ADDR_DECIDED.add("obj-any");

        // Undecidable parts (anchors).
        ADDR_MODEL.put("ghost-addr", new AddrObj(false, false, false, ip -> false)); // absent from the snapshot
        OBJECTS.put("unres-addr", new PolicyObject("unres-addr", "UNRES", "unresolved", List.of(), List.of(), "UNRESOLVED"));
        ADDR_MODEL.put("unres-addr", new AddrObj(false, false, false, ip -> false));
        group("empty-grp", false, false, List.of());
        group("bad-grp", false, false, List.of("h2", "ghost-member"));

        service("s22", "service", List.of("protocol/tcp/port: 22"), "tcp/22");
        service("s80", "service", List.of("protocol/tcp/port: 80"), "tcp/80");
        service("s443", "service", List.of("protocol/tcp/port: 443"), "tcp/443");
        service("s8080", "service", List.of("protocol/tcp/port: 8080"), "tcp/8080");
        service("sudp53", "service", List.of("protocol/udp/port: 53"), "udp/53");
        service("srange", "service", List.of("protocol/tcp/port: 80-443"), "tcp/80-443");
        service("srange2", "service", List.of("protocol/tcp/port: 8000-8100"), "tcp/8000-8100");
        OBJECTS.put("sgrp", new PolicyObject("sgrp", "SGRP", "service-group", List.of("s22", "s443"), List.of(), "RESOLVED"));
        PortSet grp = new PortSet();
        grp.addAll(SVC_MODEL.get("s22"));
        grp.addAll(SVC_MODEL.get("s443"));
        SVC_MODEL.put("sgrp", grp);
        SVC_DECIDED.add("sgrp");
        PortSet all = new PortSet();
        all.any = true;
        all.tcp.set(0, 65536);
        all.udp.set(0, 65536);
        SVC_MODEL.put("obj-any", all);
        SVC_DECIDED.add("obj-any");
        OBJECTS.put("unres-svc", new PolicyObject("unres-svc", "UNRES-SVC", "unresolved", List.of(), List.of(), "UNRESOLVED"));

        OBJECTS.put("sched-ended", new PolicyObject("sched-ended", "OLD-MAINT", "schedule", List.of(), List.of(), "RESOLVED",
                new PolicySchedule("one-time", "2026-10-01T00:00:00Z", "2026-10-02T00:00:00Z", List.of(), "UTC", true)));
        OBJECTS.put("sched-rec", new PolicyObject("sched-rec", "NIGHTLY", "schedule", List.of(), List.of(), "RESOLVED",
                new PolicySchedule("recurring", null, null, List.of(), "UTC", true)));
    }

    // ---- Rule specs and cell models ----------------------------------------------------------------------------

    private enum Kind { NORMAL, DISABLED, DENY, ENABLED_UNKNOWN, ENDED }

    private enum Narrow { NONE, TIME, USER, CONDITION }

    private record RuleSpec(String id, int number, Kind kind, Boolean enabled, String action,
                            Cell src, Cell dst, Cell svc, Narrow narrow, String narrowRef) {}

    /** What the oracle knows about one address cell. */
    private record AddrCell(boolean decided, boolean v6, LongPredicate region) {}

    /** What the oracle knows about one service cell. */
    private record SvcCell(boolean decided, PortSet ports) {}

    private static AddrCell addrCell(Cell cell) {
        boolean decided = true;
        boolean v6 = false;
        boolean unusableForNegation = false;
        LongPredicate union = ip -> false;
        for (String ref : cell.refs()) {
            AddrObj o = ADDR_MODEL.get(ref);
            decided &= o.decided();
            if (!o.decided()) continue;
            v6 |= o.v6();
            unusableForNegation |= o.v6() || o.isAny();
            LongPredicate prev = union;
            LongPredicate m = o.matches();
            union = ip -> prev.test(ip) || m.test(ip);
        }
        if (!cell.negated()) return new AddrCell(decided, v6, union);
        // A negated cell is evaluated only when every member is a static IPv4 object (section 5.4 "negated selector").
        if (!decided || unusableForNegation) return new AddrCell(false, false, ip -> false);
        LongPredicate positive = union;
        return new AddrCell(true, true, ip -> !positive.test(ip)); // the complement still matches every IPv6 packet
    }

    private static SvcCell svcCell(Cell cell) {
        if (cell.negated()) return new SvcCell(false, new PortSet());
        boolean decided = true;
        PortSet out = new PortSet();
        for (String ref : cell.refs()) {
            if (SVC_UNDECIDED.contains(ref)) {
                decided = false;
                continue;
            }
            out.addAll(SVC_MODEL.get(ref));
        }
        return new SvcCell(decided, out);
    }

    private record Verdict(Set<String> touched, Set<String> violated) {}

    /** Enumerates every probe pair the rule can match and asks the matrix model (section 5.7 steps 3 and 4). */
    private static Verdict enumerate(MatrixModel matrix, AddrCell src, AddrCell dst, SvcCell svc) {
        Set<String> touched = new TreeSet<>();
        Set<String> violated = new TreeSet<>();
        if (svc.ports().isEmpty()) return new Verdict(touched, violated);
        for (long s : PROBES) {
            if (!src.region().test(s)) continue;
            for (long d : PROBES) {
                if (!dst.region().test(d)) continue;
                String a = matrix.zoneOf(s);
                String b = matrix.zoneOf(d);
                touched.add(a + "->" + b);
                if (matrix.violates(a, b, svc.ports())) violated.add(a + "->" + b);
            }
        }
        return new Verdict(touched, violated);
    }

    // ---- Case generation ---------------------------------------------------------------------------------------

    private static final class Case {
        final long seed;
        final String vendor;
        final MatrixModel matrix = new MatrixModel();
        final ZoneMatrixContent content;
        final List<RuleSpec> rules = new ArrayList<>();
        final String description;

        Case(long seed, String vendor) {
            this.seed = seed;
            this.vendor = vendor;
            Random r = new Random(seed);
            generateMatrix(r);
            this.content = buildContent();
            int n = 4 + r.nextInt(5);
            for (int i = 0; i < n; i++) rules.add(generateRule(r, i, vendor));
            this.description = describe();
        }

        private void generateMatrix(Random r) {
            Set<String> used = new HashSet<>();
            int blockCount = 1 + r.nextInt(6);
            for (int i = 0; i < blockCount; i++) {
                int prefix = 29 + r.nextInt(4);
                int size = 1 << (32 - prefix);
                int offset = (r.nextInt(8) / size) * size;
                if (!used.add(offset + "/" + prefix)) continue; // the same block in two zones is refused (section 3.2)
                matrix.blocks.add(new BlockSpec(r.nextInt(3), offset, prefix));
            }
            matrix.defaultStatement = r.nextInt(3) == 0 ? "ALLOW_LISTED" : "DENY_ALL";
            matrix.defaultSeverity = SEVERITIES.get(r.nextInt(4));
            List<String> endpoints = new ArrayList<>(ZONE_IDS);
            endpoints.add(UNASSIGNED);
            for (String s : endpoints) {
                for (String d : endpoints) {
                    if (r.nextInt(100) >= 80) continue;
                    int roll = r.nextInt(100);
                    String statement = roll < 12 ? "DENY_ALL" : roll < 55 ? "ALLOW_LISTED" : "ALLOW_ANY";
                    List<String> entries = new ArrayList<>();
                    if (statement.equals("ALLOW_LISTED")) {
                        for (String e : CELL_ENTRY_POOL) if (r.nextInt(100) < 60) entries.add(e);
                    }
                    matrix.cells.put(s + "->" + d, new CellSpecModel(s, d, statement, SEVERITIES.get(r.nextInt(4)), entries));
                }
            }
        }

        private ZoneMatrixContent buildContent() {
            List<ZoneMatrixContent.Zone> zones = new ArrayList<>();
            for (int z = 0; z < 3; z++) {
                List<ZoneBlock> blocks = new ArrayList<>();
                for (BlockSpec b : matrix.blocks) if (b.zone() == z) blocks.add(ZoneBlock.parse(b.text()));
                zones.add(new ZoneMatrixContent.Zone(ZONE_IDS.get(z), ZONE_NAMES[z], "", null, blocks));
            }
            List<ZoneMatrixContent.Cell> cells = new ArrayList<>();
            for (CellSpecModel c : matrix.cells.values()) {
                cells.add(new ZoneMatrixContent.Cell(c.source(), c.destination(), c.statement(), c.entries(), c.severity(),
                        "", "", "EMPTY", null, null));
            }
            return new ZoneMatrixContent(zones,
                    new ZoneMatrixContent.Matrix(matrix.defaultStatement, matrix.defaultSeverity, null, List.of(), cells));
        }

        private RuleSpec generateRule(Random r, int index, String vendor) {
            boolean cp = vendor.equals("CP");
            String allow = cp ? "Accept" : "allow";
            String deny = cp ? (r.nextBoolean() ? "Drop" : "Reject") : (r.nextBoolean() ? "deny" : "drop");
            int roll = r.nextInt(100);
            Kind kind = roll < 70 ? Kind.NORMAL : roll < 78 ? Kind.DISABLED : roll < 87 ? Kind.DENY
                    : roll < 90 ? Kind.ENABLED_UNKNOWN : Kind.ENDED;
            Boolean enabled = switch (kind) {
                case DISABLED -> Boolean.FALSE;
                case ENABLED_UNKNOWN -> null;
                default -> Boolean.TRUE;
            };
            String action = kind == Kind.DENY || (kind == Kind.DISABLED && r.nextBoolean()) ? deny : allow;
            boolean anchor = kind == Kind.NORMAL && r.nextInt(100) < 22;
            int anchorSlot = anchor ? r.nextInt(3) : -1;
            Cell src = addressCell(r, anchorSlot == 0);
            Cell dst = addressCell(r, anchorSlot == 1);
            Cell svc = serviceCell(r, anchorSlot == 2);
            Narrow narrow = Narrow.NONE;
            String narrowRef = null;
            if (kind == Kind.ENDED) {
                narrow = Narrow.TIME;
                narrowRef = "sched-ended";
            } else if (kind == Kind.NORMAL && r.nextInt(100) < 18) {
                narrow = cp ? (r.nextBoolean() ? Narrow.TIME : Narrow.CONDITION) : (r.nextBoolean() ? Narrow.TIME : Narrow.USER);
                narrowRef = narrow == Narrow.TIME ? (r.nextBoolean() ? "sched-rec" : "sched-ghost")
                        : narrow == Narrow.CONDITION ? "content-ghost" : "user-group-alpha";
            }
            return new RuleSpec("r" + index, index + 1, kind, enabled, action, src, dst, svc, narrow, narrowRef);
        }

        private Cell addressCell(Random r, boolean anchor) {
            if (anchor) {
                int roll = r.nextInt(3);
                if (roll == 0) { // a negation that cannot be evaluated: negated "any", or a negated IPv6 object
                    return new Cell(List.of(r.nextBoolean() ? "obj-any" : "v6mix"), true);
                }
                List<String> refs = new ArrayList<>();
                refs.add(ADDR_ANCHORS.get(r.nextInt(ADDR_ANCHORS.size())));
                if (r.nextBoolean()) refs.add(ADDR_DECIDED.get(r.nextInt(ADDR_DECIDED.size())));
                Collections.shuffle(refs, r);
                return new Cell(refs, r.nextInt(5) == 0); // a negation over an undecided member is itself undecided
            }
            int roll = r.nextInt(100);
            if (roll < 14) return new Cell(List.of("obj-any"), false);
            if (roll < 28) return new Cell(List.of(pick(r, ADDR_DECIDED_PLAIN)), true);
            int count = 1 + r.nextInt(2);
            List<String> refs = new ArrayList<>();
            for (int i = 0; i < count; i++) {
                String id = ADDR_DECIDED.get(r.nextInt(ADDR_DECIDED.size()));
                if (id.equals("obj-any") || (id.startsWith("v6") && r.nextInt(3) > 0)) id = pick(r, ADDR_DECIDED_PLAIN);
                if (!refs.contains(id)) refs.add(id);
            }
            return new Cell(refs, false);
        }

        private Cell serviceCell(Random r, boolean anchor) {
            if (anchor) {
                int roll = r.nextInt(3);
                if (roll == 0) return new Cell(List.of(pick(r, SVC_DECIDED)), true);
                if (roll == 1) return new Cell(List.of("ghost-svc"), false);
                return new Cell(List.of("unres-svc", pick(r, SVC_DECIDED)), false);
            }
            if (r.nextInt(100) < 14) return new Cell(List.of("obj-any"), false);
            int count = 1 + r.nextInt(2);
            List<String> refs = new ArrayList<>();
            for (int i = 0; i < count; i++) {
                String id = pick(r, SVC_DECIDED);
                if (id.equals("obj-any")) id = "s443";
                if (!refs.contains(id)) refs.add(id);
            }
            return new Cell(refs, false);
        }

        private static String pick(Random r, List<String> list) {
            return list.get(r.nextInt(list.size()));
        }

        private String describe() {
            StringBuilder sb = new StringBuilder("seed=").append(seed).append(" vendor=").append(vendor)
                    .append("\n  blocks=");
            for (BlockSpec b : matrix.blocks) sb.append(ZONE_NAMES[b.zone()]).append(':').append(b.text()).append(' ');
            sb.append("\n  default=").append(matrix.defaultStatement);
            for (CellSpecModel c : new TreeMap<>(matrix.cells).values()) {
                sb.append("\n  cell ").append(shortZone(c.source())).append("->").append(shortZone(c.destination()))
                        .append(' ').append(c.statement()).append(' ').append(c.entries());
            }
            for (RuleSpec rs : rules) {
                sb.append("\n  rule ").append(rs.id()).append(' ').append(rs.kind()).append(' ').append(rs.action())
                        .append(" src=").append(rs.src()).append(" dst=").append(rs.dst()).append(" svc=").append(rs.svc())
                        .append(" narrow=").append(rs.narrow());
            }
            return sb.toString();
        }

        PolicySnapshot snapshot(boolean reverseObjects) {
            boolean cp = vendor.equals("CP");
            String metaId = "pol-" + vendor.toLowerCase() + "-" + seed;
            Metadata meta = new Metadata(metaId, "src-1", "FW-TANGO-04", vendor, "dom-1", "DOM-BRAVO-02", "POL-" + metaId,
                    "2026-11-15T08:00:00Z", "art-1", List.of(new Target("gw-1", "FW-JULIET-06", "vsys1", "IN_SYNC")));
            List<Rule> out = new ArrayList<>();
            for (RuleSpec rs : rules) {
                Map<String, List<String>> extras = new LinkedHashMap<>();
                if (cp) extras.put("layer-name", List.of("Network"));
                switch (rs.narrow()) {
                    case TIME -> extras.put(cp ? "time" : "schedule", List.of(rs.narrowRef()));
                    case USER -> extras.put("source-user", List.of(rs.narrowRef()));
                    case CONDITION -> extras.put("content", List.of(rs.narrowRef()));
                    default -> { }
                }
                out.add(new Rule(rs.id(), "uid-" + rs.id(), rs.number(), "RULE-" + rs.id(), rs.enabled(), rs.src(), rs.dst(),
                        rs.svc(), new Cell(List.of("obj-any"), false), rs.action(), "Log", "", extras));
            }
            Section section = cp
                    ? new Section("s1", "Network", "CP access layer", null, out)
                    : new Section(PolicySnapshot.ref(metaId, "PAN device-group", "pre-rulebase"), "Pre rules",
                            "PAN device-group", null, out);
            Map<String, PolicyObject> objects = new LinkedHashMap<>();
            List<String> ids = new ArrayList<>(OBJECTS.keySet());
            if (reverseObjects) Collections.reverse(ids);
            for (String id : ids) objects.put(id, OBJECTS.get(id));
            return new PolicySnapshot(meta, List.of(section), objects);
        }
    }

    private static String shortZone(String id) {
        int i = ZONE_IDS.indexOf(id);
        return i < 0 ? id : ZONE_NAMES[i];
    }

    // ---- The checks --------------------------------------------------------------------------------------------

    private static final class Stats {
        int violation, compliant, notEvaluable, unknown, anchorRules, exactChecked, narrowedChecked, rules;
    }

    private static void check(boolean condition, Case c, RuleSpec rs, Supplier<String> what) {
        if (!condition) {
            throw new AssertionError(what.get() + "\n rule " + (rs == null ? "-" : rs.id()) + "\n" + c.description);
        }
    }

    private static void runVendor(String vendor, long baseSeed, Stats stats) {
        for (int i = 0; i < CASES_PER_VENDOR; i++) {
            Case c = new Case(baseSeed + i, vendor);
            checkCase(c, stats);
        }
    }

    private static void checkCase(Case c, Stats stats) {
        PolicySnapshot snapshot = c.snapshot(false);
        CompiledVersion compiled = ZoneMatrixEvaluator.compile("v-oracle", 1, c.content);
        EvaluationResult result = ZoneMatrixEvaluator.evaluate(snapshot, compiled, NOW);
        check(result.evaluated(), c, null, () -> "snapshot not evaluated: " + result.notEvaluatedReason());

        // ZM-9: same snapshot twice, a freshly compiled version, a re-built identical snapshot, and the objects of the
        // snapshot in another insertion order all give the same findings.
        EvaluationResult again = ZoneMatrixEvaluator.evaluate(snapshot, compiled, NOW);
        check(result.rules().equals(again.rules()), c, null, () -> "ZM-9: second evaluation differs");
        check(result.headline().equals(again.headline()), c, null, () -> "ZM-9: headline differs");
        EvaluationResult rebuilt = ZoneMatrixEvaluator.evaluate(new Case(c.seed, c.vendor).snapshot(false), "v-oracle", 1,
                new Case(c.seed, c.vendor).content, NOW);
        check(result.rules().equals(rebuilt.rules()), c, null, () -> "ZM-9: re-built identical snapshot differs");
        EvaluationResult reordered = ZoneMatrixEvaluator.evaluate(c.snapshot(true), compiled, NOW);
        check(result.rules().equals(reordered.rules()), c, null, () -> "ZM-9: object insertion order changes the findings");

        Map<String, RuleEvaluation> byId = new LinkedHashMap<>();
        for (RuleEvaluation e : result.rules()) {
            check(byId.put(e.ruleId(), e) == null, c, null, () -> "rule evaluated twice: " + e.ruleId());
        }

        int expectDisabled = 0, expectDeny = 0, expectEnded = 0;
        for (RuleSpec rs : c.rules) {
            stats.rules++;
            RuleEvaluation e = byId.get(rs.id());
            switch (rs.kind()) {
                case DISABLED -> {
                    expectDisabled++;
                    check(e == null, c, rs, () -> "ZM-6: a disabled rule is counted, never evaluated: " + e);
                }
                case DENY -> {
                    expectDeny++;
                    check(e == null, c, rs, () -> "ZM-6: a deny-type rule is counted, never evaluated: " + e);
                }
                case ENDED -> {
                    expectEnded++;
                    check(e == null, c, rs, () -> "an ended one-time window is NOT_APPLICABLE: " + e);
                }
                case ENABLED_UNKNOWN -> {
                    check(e != null, c, rs, () -> "unknown enabled state must be reported, not dropped");
                    check(OUTCOME_NOT_EVALUABLE.equals(e.outcome()) && "enabled state is unknown".equals(e.reason()), c, rs,
                            () -> "unknown enabled state must be NOT_EVALUABLE \"enabled state is unknown\", got " + e.outcome()
                                    + "/" + e.reason());
                    stats.notEvaluable++;
                }
                case NORMAL -> {
                    check(e != null, c, rs, () -> "an enabled allow rule must be evaluated");
                    checkNormalRule(c, rs, e, stats);
                }
            }
        }
        final int wantDisabled = expectDisabled, wantDeny = expectDeny, wantEnded = expectEnded;
        check(result.notApplicable().disabled() == wantDisabled, c, null,
                () -> "disabled count " + result.notApplicable().disabled() + " != " + wantDisabled);
        check(result.notApplicable().denyType() == wantDeny, c, null,
                () -> "deny-type count " + result.notApplicable().denyType() + " != " + wantDeny);
        check(result.notApplicable().scheduleEnded() == wantEnded, c, null,
                () -> "ended-schedule count " + result.notApplicable().scheduleEnded() + " != " + wantEnded);
    }

    private static void checkNormalRule(Case c, RuleSpec rs, RuleEvaluation e, Stats stats) {
        MatrixModel m = c.matrix;
        AddrCell src = addrCell(rs.src());
        AddrCell dst = addrCell(rs.dst());
        SvcCell svc = svcCell(rs.svc());
        boolean anchor = !src.decided() || !dst.decided() || !svc.decided();
        // The oracle of the decided parts: undecided objects of a cell contribute no proven region.
        Verdict v = enumerate(m, src, dst, svc);
        boolean v6 = src.v6() || dst.v6();
        boolean exact = rs.narrow() == Narrow.NONE;
        String outcome = e.outcome();

        // Universal invariants of the outcome vocabulary (section 5.4).
        switch (outcome) {
            case OUTCOME_VIOLATION -> {
                stats.violation++;
                check(!e.violatedCells().isEmpty(), c, rs, () -> "VIOLATION carries no violated cell");
            }
            case OUTCOME_COMPLIANT -> {
                stats.compliant++;
                check(e.violatedCells().isEmpty() && e.reason() == null, c, rs, () -> "COMPLIANT carries a violation or reason");
            }
            case OUTCOME_NOT_EVALUABLE -> {
                stats.notEvaluable++;
                check(e.reason() != null && NOT_EVALUABLE_REASONS.contains(e.reason()), c, rs,
                        () -> "NOT_EVALUABLE reason outside the fixed list: " + e.reason());
            }
            case OUTCOME_UNKNOWN -> {
                stats.unknown++;
                check(e.reason() != null && UNKNOWN_REASONS.contains(e.reason()), c, rs,
                        () -> "UNKNOWN reason outside the fixed list: " + e.reason());
            }
            default -> check(false, c, rs, () -> "unexpected outcome " + outcome);
        }

        // Soundness (ZM-4, ZM-5): a violating point, an undecided part or an IPv6 part is never COMPLIANT.
        if (!v.violated().isEmpty() || anchor || v6) {
            check(!OUTCOME_COMPLIANT.equals(outcome), c, rs, () -> "FALSE COMPLIANT: oracle violated=" + v.violated()
                    + " anchor=" + anchor + " v6=" + v6);
        }
        if (anchor) stats.anchorRules++;

        if (OUTCOME_VIOLATION.equals(outcome)) {
            // No invented VIOLATION: the proven pairs are violating pairs of the decided region of the rule.
            check(!v.violated().isEmpty(), c, rs, () -> "invented VIOLATION: oracle finds no violating point");
            Set<String> reported = new TreeSet<>();
            for (CellViolation cv : e.violatedCells()) {
                String key = cv.sourceZone() + "->" + cv.destinationZone();
                reported.add(key);
                checkWitness(c, rs, cv, key, src, dst, svc);
            }
            check(v.violated().containsAll(reported), c, rs, () -> "violated cells " + reported + " not all violating in the oracle "
                    + v.violated());
            check(reported.size() == e.violatedCells().size(), c, rs, () -> "a zone pair is reported twice");
            switch (rs.narrow()) {
                case TIME -> check(e.flags().contains("TIME_IGNORED"), c, rs, () -> "time-limited violation without TIME_IGNORED");
                case USER -> check(e.flags().contains("IDENTITY_IGNORED"), c, rs, () -> "user-limited violation without IDENTITY_IGNORED");
                case CONDITION -> check(e.flags().contains("CONDITION_IGNORED"), c, rs, () -> "condition-limited violation without CONDITION_IGNORED");
                default -> { }
            }
            if (v6 && !anchor) {
                check(e.undecidedParts().contains("IPv6 not evaluated"), c, rs, () -> "violation with an IPv6 part must list it as undecided");
            }
        }
        if (OUTCOME_NOT_EVALUABLE.equals(outcome) && v6 && !anchor && v.violated().isEmpty()) {
            check("IPv6 not evaluated".equals(e.reason()), c, rs, () -> "IPv6 part must give \"IPv6 not evaluated\", got " + e.reason());
        }
        for (String t : e.touchedPairs()) {
            check(v.touched().contains(t) || anchor, c, rs, () -> "engine touched pair " + t + " the oracle does not enumerate");
        }

        // Completeness, only where the match is exact and nothing is undecided (section 5.3: otherwise an upper bound
        // may legitimately be NOT_EVALUABLE where the oracle could decide).
        if (!anchor && exact) {
            stats.exactChecked++;
            if (!v.violated().isEmpty()) {
                check(OUTCOME_VIOLATION.equals(outcome), c, rs, () -> "oracle finds violating pairs " + v.violated() + ", engine says " + outcome);
                Set<String> reported = new TreeSet<>();
                for (CellViolation cv : e.violatedCells()) reported.add(cv.sourceZone() + "->" + cv.destinationZone());
                check(reported.equals(v.violated()), c, rs, () -> "engine reports cells " + reported + ", oracle " + v.violated());
            } else if (v6) {
                check(OUTCOME_NOT_EVALUABLE.equals(outcome), c, rs, () -> "IPv6 part without violation must be NOT_EVALUABLE, got " + outcome);
            } else {
                check(OUTCOME_COMPLIANT.equals(outcome), c, rs, () -> "oracle finds no violating pair and no undecided part, engine says " + outcome);
            }
            if (!outcome.equals(OUTCOME_NOT_EVALUABLE)) {
                check(new TreeSet<>(e.touchedPairs()).equals(v.touched()), c, rs,
                        () -> "touched pairs " + e.touchedPairs() + " != oracle " + v.touched());
            }
        } else if (!anchor) {
            stats.narrowedChecked++;
            // Narrowed rule (upper bound): when its upper bound is inside the matrix and nothing is undecided, the
            // contract makes it COMPLIANT; asserted as the sound direction only (no false VIOLATION above).
        }
    }

    private static void checkWitness(Case c, RuleSpec rs, CellViolation cv, String key, AddrCell src, AddrCell dst, SvcCell svc) {
        MatrixModel m = c.matrix;
        check(cv.statement().equals(m.statement(cv.sourceZone(), cv.destinationZone())), c, rs,
                () -> "statement of " + key + ": " + cv.statement());
        check(cv.severity().equals(m.severity(cv.sourceZone(), cv.destinationZone())), c, rs, () -> "severity of " + key);
        ZoneMatrixEvaluator.Witness w = cv.witness();
        check(w != null, c, rs, () -> "violated cell without witness: " + key);
        long s = w.sampleSourceIp(), d = w.sampleDestinationIp();
        check(src.region().test(s) && m.zoneOf(s).equals(cv.sourceZone()), c, rs, () -> "witness source address outside the rule match or the zone: " + key);
        check(dst.region().test(d) && m.zoneOf(d).equals(cv.destinationZone()), c, rs, () -> "witness destination address outside the rule match or the zone: " + key);
        checkRange(c, rs, w.sourceRange(), s, src.region(), cv.sourceZone(), "source");
        checkRange(c, rs, w.destinationRange(), d, dst.region(), cv.destinationZone(), "destination");

        // The witness service lies in the rule's service set and is not allowed by the cell (ZM-5).
        PortSet allowed = m.allowed(cv.sourceZone(), cv.destinationZone());
        String st = m.statement(cv.sourceZone(), cv.destinationZone());
        if (!w.service().equals("any")) {
            Matcher pm = PORT_ENTRY.matcher(w.service());
            check(pm.matches() && pm.group(3) == null, c, rs, () -> "witness service is not one port: " + w.service());
            String proto = pm.group(1);
            int port = Integer.parseInt(pm.group(2));
            check(svc.ports().holds(proto, port), c, rs, () -> "witness service " + w.service() + " is not matched by the rule");
            check(st.equals("DENY_ALL") || !allowed.holds(proto, port), c, rs, () -> "witness service " + w.service() + " is allowed by the cell");
        } else {
            check(svc.ports().any, c, rs, () -> "witness service \"any\" on a rule that does not permit any");
        }
        for (String part : cv.notAllowedServices()) {
            if (part.equals("any")) {
                check(svc.ports().any, c, rs, () -> "\"any\" listed as not allowed for a rule that does not permit any");
                continue;
            }
            Matcher pm = PORT_ENTRY.matcher(part);
            check(pm.matches(), c, rs, () -> "unparsable not-allowed part " + part);
            int lo = Integer.parseInt(pm.group(2));
            int hi = pm.group(3) == null ? lo : Integer.parseInt(pm.group(3));
            for (int port = lo; port <= hi; port++) {
                final int p = port;
                check(svc.ports().holds(pm.group(1), p), c, rs, () -> "not-allowed part " + part + " holds " + p + " the rule does not permit");
                check(st.equals("DENY_ALL") || !allowed.holds(pm.group(1), p), c, rs, () -> "not-allowed part " + part + " holds " + p + " the cell allows");
            }
        }
        if (st.equals("DENY_ALL")) {
            check(!cv.notAllowedServices().isEmpty(), c, rs, () -> "DENY_ALL cell without a not-allowed part");
        }
    }

    private static void checkRange(Case c, RuleSpec rs, String range, long sample, LongPredicate region, String zone, String side) {
        String[] parts = range.split("-");
        long lo = parseIp(parts[0]);
        long hi = parts.length > 1 ? parseIp(parts[1]) : lo;
        check(lo == sample && lo <= hi, c, rs, () -> "witness " + side + " range " + range + " does not start at the sample address");
        for (long p : PROBES) {
            if (p >= lo && p <= hi) {
                check(region.test(p) && c.matrix.zoneOf(p).equals(zone), c, rs,
                        () -> "witness " + side + " range " + range + " holds an address outside the rule match or the zone");
            }
        }
        check(region.test(lo) && region.test(hi), c, rs, () -> "witness " + side + " range ends outside the rule match");
    }

    // ---- Tests -------------------------------------------------------------------------------------------------

    private static void assertNotVacuous(String vendor, Stats stats) {
        // The oracle only means something when the generator reaches every outcome and both check directions.
        assertTrue(stats.violation >= 150, vendor + " violations reached: " + stats.violation);
        assertTrue(stats.compliant >= 150, vendor + " compliant reached: " + stats.compliant);
        assertTrue(stats.notEvaluable >= 150, vendor + " not-evaluable reached: " + stats.notEvaluable);
        assertTrue(stats.anchorRules >= 100, vendor + " rules with an undecided part: " + stats.anchorRules);
        assertTrue(stats.exactChecked >= 500, vendor + " exact rules checked for completeness: " + stats.exactChecked);
        assertTrue(stats.narrowedChecked >= 50, vendor + " narrowed rules checked: " + stats.narrowedChecked);
    }

    @Test
    void paloAltoRulebasesAgreeWithTheEnumerationOracle() {
        Stats stats = new Stats();
        runVendor("PAN", 20261129_0100L, stats);
        assertNotVacuous("PAN", stats);
    }

    @Test
    void checkPointRulebasesAgreeWithTheEnumerationOracle() {
        Stats stats = new Stats();
        runVendor("CP", 20261129_0200L, stats);
        assertNotVacuous("CP", stats);
    }

    /** ZM-5, stated on the enumeration itself: service any in an ALLOW_LISTED pair and any rule in a DENY_ALL pair. */
    @Test
    void oracleOwnSanityZm5() {
        MatrixModel m = new MatrixModel();
        m.defaultStatement = "DENY_ALL";
        m.defaultSeverity = "LOW";
        m.cells.put("A->B", new CellSpecModel("A", "B", "ALLOW_LISTED", "LOW", List.of("tcp/1-65535", "udp/1-65535")));
        m.cells.put("A->C", new CellSpecModel("A", "C", "ALLOW_ANY", "LOW", List.of()));
        PortSet one = new PortSet();
        one.addEntry("tcp/80");
        PortSet any = new PortSet();
        any.any = true;
        any.tcp.set(0, 65536);
        any.udp.set(0, 65536);
        assertTrue(!m.violates("A", "B", one));
        assertTrue(m.violates("A", "B", any), "any is never inside a finite list");
        assertTrue(m.violates("B", "A", one), "DENY_ALL is violated by any service");
        assertTrue(!m.violates("A", "C", any));
        assertEquals(UNASSIGNED, m.zoneOf(ip(198, 51, 100, 1)));
    }

    /** ZM-6: a NAT rule never produces a VIOLATION and is counted as outside the security rulebase. */
    @Test
    void natOnlySnapshotNeverProducesAViolation() {
        Case c = new Case(20261129_0300L, "PAN");
        String metaId = "pol-nat-only";
        Metadata meta = new Metadata(metaId, "src-1", "FW-TANGO-04", "PAN", "dom-1", "DOM-BRAVO-02", "POL-NAT",
                "2026-11-15T08:00:00Z", "art-1", List.of(new Target("gw-1", "FW-JULIET-06", "vsys1", "IN_SYNC")));
        Cell any = new Cell(List.of("obj-any"), false);
        Rule nat = new Rule("nat-1", "uid-nat-1", 1, "NAT-1", true, any, new Cell(List.of("far"), false), any, any,
                "destination-nat", "Log", "", Map.of("translated-destination", List.of("h1")));
        PolicySnapshot snap = new PolicySnapshot(meta,
                List.of(new Section("s-nat", PolicySnapshot.PAN_PRE_NAT, "PAN device-group", null, List.of(nat))), OBJECTS);
        EvaluationResult res = ZoneMatrixEvaluator.evaluate(snap, "v-oracle", 1, c.content, NOW);
        assertTrue(res.rules().stream().noneMatch(r -> OUTCOME_VIOLATION.equals(r.outcome())), "a NAT rule is never a VIOLATION");
        assertEquals(0, res.headline().distinctViolatingRules());
        assertEquals(1, res.notApplicable().outsideSecurityRulebase());
    }
}
