package com.securityexpert.nexus.ui2.policy.asa;

import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Section;

import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Collections;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.TreeMap;

import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Soundness oracle for ACL_NOT_BOUND (amendment 2026-11-14 section 16 FROZEN, PO decision 2026-11-23 item 2):
 * an ACL is {@code none} only when nothing names it; an ACL named by a line the parser does not read is UNKNOWN.
 *
 * <p>Seeded synthetic running-configs (documentation addresses, no wall clock) carry 0 to 3 placements per ACL, each
 * tagged with what the contract requires. The expectation is decided in this test from the placements alone, never from
 * the parser. Checked per config: S1 soundness (never {@code none} while a placement exists), S2 exactness of the
 * recognised label set, S3 completeness ({@code none} exactly when nothing names the ACL), S4 the "ASA not evaluated"
 * section (bound ACL absent, unbound present once), S5 independence of the order of top-level lines, S6 counters.
 * Placements whose class the Product Owner owns (descriptions, remark text, comments, case-different tokens, names on
 * lines the parser does read as something else) assert nothing; the observed class is printed in the report line.
 */
class AsaAclUseSoundnessOracleTest {

    private static final long SEED = 20261129L;
    private static final int CONFIGS = 400;

    /** Look-alikes: prefixes of one another and names that differ only in case. */
    private static final List<String> POOL = List.of(
            "ACL-ALPHA-01", "ACL-ALPHA-010", "ACL-ALPHA-0", "acl-alpha-01",
            "ACL-BRAVO-02", "ACL-BRAVO-02-X", "ACL-CHARLIE-03", "ACL-DELTA-04", "Acl-Delta-04",
            "ACL-ECHO-05", "ACL-FOXTROT-06", "ACL-GOLF-07", "ACL-HOTEL-08", "ACL-HOTEL-0");

    enum Cat { RECOGNISED, BOUND, UNRECOGNISED, INFO }

    enum Kind {
        CRYPTO_MAP(Cat.RECOGNISED, "crypto_map"),
        CAPTURE(Cat.RECOGNISED, "capture"),
        VPN_FILTER(Cat.RECOGNISED, "vpn_filter"),
        SPLIT_TUNNEL(Cat.RECOGNISED, "split_tunnel"),
        CLASS_MAP(Cat.RECOGNISED, "class_map"),
        ROUTE_MAP(Cat.RECOGNISED, "route_map"),
        BOUND_INTERFACE(Cat.BOUND, null),
        BOUND_GLOBAL(Cat.BOUND, null),
        UNREAD_TOP_LEVEL(Cat.UNRECOGNISED, null),
        UNREAD_BLOCK_CHILD(Cat.UNRECOGNISED, null),
        INTERFACE_SUBCOMMAND(Cat.UNRECOGNISED, null),
        LEGACY_NAT(Cat.UNRECOGNISED, null),
        OBJECT_NETWORK_CHILD(Cat.UNRECOGNISED, null),
        OBJECT_SERVICE_CHILD(Cat.UNRECOGNISED, null),
        OBJECT_GROUP_CHILD(Cat.UNRECOGNISED, null),
        SKIPPED_COMMAND_OPERAND(Cat.UNRECOGNISED, null),
        UNPARSED_ACCESS_GROUP(Cat.UNRECOGNISED, null),
        INDENTED_AFTER_PARSED_LINE(Cat.UNRECOGNISED, null),
        INFO_DESCRIPTION(Cat.INFO, null),
        INFO_REMARK_TEXT(Cat.INFO, null),
        INFO_CASE_DIFFERENT(Cat.INFO, null),
        INFO_COMMENT_LINE(Cat.INFO, null),
        INFO_PARSED_NAME_ALIAS(Cat.INFO, null),
        INFO_PARSED_OBJECT_NAME(Cat.INFO, null),
        INFO_PARSED_NAMEIF(Cat.INFO, null),
        INFO_PARSED_CAPTURE_NAME(Cat.INFO, null),
        INFO_PARSED_CRYPTO_MAP_NAME(Cat.INFO, null);

        final Cat cat;
        final String label;

        Kind(Cat cat, String label) {
            this.cat = cat;
            this.label = label;
        }
    }

    /** One ACL named by a placement. */
    record Role(String acl, Kind kind) {}

    /** A top-level unit: one top-level line or a block header with its children; moved as a whole in S5. */
    record Unit(Kind kind, List<String> lines, List<Role> roles) {}

    private static final String TS = "2026-11-29T10:00:00Z";

    // ---------------------------------------------------------------------------------------------- generator

    private static final class Gen {
        final Random rnd;
        final List<String> defined;
        /** Helper ACLs the placements define themselves (a remark carrier, a filler line); never named by a placement. */
        final List<String> helpers = new ArrayList<>();
        int seq = 0;

        Gen(Random rnd, List<String> defined) {
            this.rnd = rnd;
            this.defined = defined;
        }

        String ip() {
            return "192.0.2." + (1 + rnd.nextInt(250));
        }

        String pick(String... xs) {
            return xs[rnd.nextInt(xs.length)];
        }

        int next() {
            return ++seq;
        }

        String otherAcl(String not) {
            List<String> c = new ArrayList<>(defined);
            c.remove(not);
            return c.get(rnd.nextInt(c.size()));
        }
    }

    private static Unit unit(Kind k, List<String> lines, Role... roles) {
        return new Unit(k, lines, List.of(roles));
    }

    private static Unit build(Kind k, String x, Gen g) {
        int n = g.next();
        switch (k) {
            case CRYPTO_MAP:
                return unit(k, List.of("crypto " + g.pick("map", "dynamic-map") + " CM" + n + " " + (10 * n)
                        + " match address " + x), new Role(x, k));
            case CAPTURE:
                return unit(k, List.of(g.rnd.nextBoolean()
                        ? "capture CAP" + n + " interface inside access-list " + x
                        : "capture CAP" + n + " type raw-data access-list " + x + " interface outside"), new Role(x, k));
            case VPN_FILTER:
                return unit(k, List.of("group-policy GP" + n + " attributes",
                        " " + g.pick("vpn-filter", "ipv6-vpn-filter") + " value " + x), new Role(x, k));
            case SPLIT_TUNNEL:
                return unit(k, List.of("group-policy GP" + n + " attributes",
                        " split-tunnel-network-list value " + x), new Role(x, k));
            case CLASS_MAP:
                return unit(k, List.of("class-map CMAP" + n, " match access-list " + x), new Role(x, k));
            case ROUTE_MAP: {
                if (g.rnd.nextInt(5) < 2) {
                    String y = g.otherAcl(x);
                    return unit(k, List.of("route-map RM" + n + " permit 10", " match ip address " + x + " " + y),
                            new Role(x, k), new Role(y, k));
                }
                return unit(k, List.of("route-map RM" + n + " permit 10", " match ip address " + x), new Role(x, k));
            }
            case BOUND_INTERFACE:
                return unit(k, List.of("access-group " + x + " " + g.pick("in", "out") + " interface "
                        + g.pick("outside", "inside", "dmz")), new Role(x, k));
            case BOUND_GLOBAL:
                return unit(k, List.of("access-group " + x + " global"), new Role(x, k));
            case UNREAD_TOP_LEVEL: {
                String[] t = {
                    "snmp-server host-group %s", "service-policy %s global", "tunnel-group-map default-group %s",
                    "ssh access-class %s", "wccp 90 redirect-list %s", "aaa authentication match %s inside LOCAL",
                    "http server session-timeout 5 acl %s", "ntp access-group peer %s",
                    "mystery-feature binding %s 192.0.2.7", "webvpn-acl %s", "dynamic-filter classify-list %s",
                    "filter activex 80 192.0.2.0 255.255.255.0 access-list %s"};
                return unit(k, List.of(t[g.rnd.nextInt(t.length)].replace("%s", x)), new Role(x, k));
            }
            case UNREAD_BLOCK_CHILD:
                switch (g.rnd.nextInt(5)) {
                    case 0:
                        return unit(k, List.of("dynamic-access-policy-record DAP-" + n, " network-acl " + x), new Role(x, k));
                    case 1:
                        return unit(k, List.of("router ospf " + n, " distribute-list " + x + " in"), new Role(x, k));
                    case 2:
                        return unit(k, List.of("group-policy GP" + n + " attributes", " webvpn", "  filter value " + x),
                                new Role(x, k));
                    case 3:
                        return unit(k, List.of("route-map RM" + n + " permit 20", " match ip next-hop " + x), new Role(x, k));
                    default:
                        return unit(k, List.of("route-map RM" + n + " permit 30", " match ip route-source " + x), new Role(x, k));
                }
            case INTERFACE_SUBCOMMAND:
                return unit(k, List.of("interface GigabitEthernet0/" + (10 + n), " nameif spare" + n,
                        " security-level 50", " " + g.pick("igmp access-group", "pim neighbor-filter") + " " + x),
                        new Role(x, k));
            case LEGACY_NAT:
                return unit(k, List.of(g.pick(
                        "nat (inside) 1 access-list " + x,
                        "nat (inside) 0 access-list " + x,
                        "nat (inside) 1 access-list " + x + " outside",
                        "static (inside,outside) 192.0.2." + (10 + n) + " access-list " + x)), new Role(x, k));
            case OBJECT_NETWORK_CHILD:
                return unit(k, List.of("object network OBJ" + n, " host " + g.ip(), " binding-acl " + x), new Role(x, k));
            case OBJECT_SERVICE_CHILD:
                return unit(k, List.of("object service SVC" + n, " service tcp destination eq 443",
                        " inspect-acl " + x), new Role(x, k));
            case OBJECT_GROUP_CHILD:
                return unit(k, List.of("object-group network OG" + n, " network-object host " + g.ip(),
                        " acl-member " + x), new Role(x, k));
            case SKIPPED_COMMAND_OPERAND:
                return unit(k, List.of(g.pick(
                        "hostname " + x, "banner motd " + x, "domain-name " + x,
                        "logging host inside 192.0.2.9 " + x, "ntp server 192.0.2.2 key " + x)), new Role(x, k));
            case UNPARSED_ACCESS_GROUP:
                return unit(k, List.of(g.pick(
                        "access-group " + x + " in interface outside per-user-override",
                        "access-group " + x + " out interface inside extra-option extra-option",
                        "access-group " + x)), new Role(x, k));
            case INDENTED_AFTER_PARSED_LINE:
                g.helpers.add("ACL-FILLER-" + n);
                return unit(k, List.of(g.rnd.nextBoolean()
                        ? "name 192.0.2." + (10 + n) + " HOST" + n
                        : "access-list ACL-FILLER-" + n + " extended permit ip any any", " acl-ref " + x), new Role(x, k));
            case INFO_DESCRIPTION: {
                String d = " description reserved for " + x + " later";
                switch (g.rnd.nextInt(6)) {
                    case 0:
                        return unit(k, List.of("interface GigabitEthernet0/" + (10 + n), " nameif spare" + n,
                                " security-level 50", d), new Role(x, k));
                    case 1:
                        return unit(k, List.of("object network OBJ" + n, " host " + g.ip(), d), new Role(x, k));
                    case 2:
                        return unit(k, List.of("object service SVC" + n, " service tcp destination eq 443", d),
                                new Role(x, k));
                    case 3:
                        return unit(k, List.of("object-group network OG" + n, " network-object host " + g.ip(), d),
                                new Role(x, k));
                    case 4:
                        return unit(k, List.of("group-policy GP" + n + " attributes", d), new Role(x, k));
                    default:
                        return unit(k, List.of("dynamic-access-policy-record DAP-" + n, d), new Role(x, k));
                }
            }
            case INFO_REMARK_TEXT: {
                String o = "ACL-REMARK-" + n;
                g.helpers.add(o);
                return unit(k, List.of("access-list " + o + " remark see " + x + " for the matching rules",
                        "access-list " + o + " extended permit ip any any"), new Role(x, k));
            }
            case INFO_CASE_DIFFERENT: {
                String lower = x.toLowerCase();
                String upper = x.toUpperCase();
                String title = x.substring(0, 1).toUpperCase() + x.substring(1).toLowerCase();
                for (String v : List.of(lower, upper, title)) {
                    if (!v.equals(x) && !g.defined.contains(v)) {
                        return unit(k, List.of("wccp 91 redirect-list " + v), new Role(x, k));
                    }
                }
                return unit(k, List.of("! no case variant free for this name"));
            }
            case INFO_COMMENT_LINE:
                return unit(k, List.of(g.pick("! used by " + x, ": reserved for " + x)), new Role(x, k));
            case INFO_PARSED_NAME_ALIAS:
                return unit(k, List.of("name 192.0.2." + (10 + n) + " " + x), new Role(x, k));
            case INFO_PARSED_OBJECT_NAME:
                return unit(k, List.of("object network " + x, " host " + g.ip()), new Role(x, k));
            case INFO_PARSED_NAMEIF:
                return unit(k, List.of("interface GigabitEthernet0/" + (10 + n), " nameif " + x, " security-level 50"),
                        new Role(x, k));
            case INFO_PARSED_CAPTURE_NAME: {
                String z = g.otherAcl(x);
                return unit(k, List.of("capture " + x + " interface inside access-list " + z), new Role(x, k),
                        new Role(z, Kind.CAPTURE));
            }
            case INFO_PARSED_CRYPTO_MAP_NAME: {
                String z = g.otherAcl(x);
                return unit(k, List.of("crypto map " + x + " 10 match address " + z), new Role(x, k),
                        new Role(z, Kind.CRYPTO_MAP));
            }
            default:
                throw new IllegalStateException(String.valueOf(k));
        }
    }

    private record Config(int index, List<String> defined, List<String> helpers, List<Unit> units) {
        String text(List<Unit> order) {
            StringBuilder sb = new StringBuilder("ASA Version 9.18(4)\n");
            for (Unit u : order) {
                for (String l : u.lines()) {
                    sb.append(l).append('\n');
                }
            }
            return sb.toString();
        }
    }

    private static Config generate(int index, EnumSet<Kind> allowed, Map<Kind, Integer> generatedKinds) {
        Random rnd = new Random(SEED * 1_000_003L + index);
        List<String> pool = new ArrayList<>(POOL);
        Collections.shuffle(pool, rnd);
        int count = 3 + rnd.nextInt(6);
        List<String> defined = new ArrayList<>(pool.subList(0, count));
        // pull look-alike partners in often enough that prefix and case pairs meet in one config
        if (rnd.nextBoolean() && !defined.contains("ACL-ALPHA-01") && defined.size() > 2) {
            defined.set(0, "ACL-ALPHA-01");
            if (defined.contains("ACL-ALPHA-010") == false && defined.size() > 3) {
                defined.set(1, "ACL-ALPHA-010");
            }
        }
        defined = new ArrayList<>(new LinkedHashSet<>(defined));
        Gen g = new Gen(rnd, defined);

        List<Unit> units = new ArrayList<>();
        units.add(unit(Kind.CRYPTO_MAP, List.of("interface GigabitEthernet0/0", " nameif outside", " security-level 0")));
        units.add(unit(Kind.CRYPTO_MAP, List.of("interface GigabitEthernet0/1", " nameif inside", " security-level 100")));
        units.add(unit(Kind.CRYPTO_MAP, List.of("interface GigabitEthernet0/2", " nameif dmz", " security-level 50")));
        for (String acl : defined) {
            int aces = 1 + rnd.nextInt(3);
            List<String> lines = new ArrayList<>();
            for (int i = 0; i < aces; i++) {
                lines.add("access-list " + acl + " extended permit " + g.pick("ip", "tcp") + " host " + g.ip() + " any");
            }
            units.add(unit(Kind.CRYPTO_MAP, lines));
        }
        List<Kind> kinds = new ArrayList<>(allowed);
        for (String acl : defined) {
            int placements = rnd.nextInt(4);
            for (int i = 0; i < placements; i++) {
                Kind k = kinds.get(rnd.nextInt(kinds.size()));
                Unit u = build(k, acl, g);
                units.add(u);
                generatedKinds.merge(k, 1, Integer::sum);
            }
        }
        return new Config(index, defined, g.helpers, units);
    }

    // ---------------------------------------------------------------------------------------------- oracle

    private static final class Expect {
        boolean bound;
        final Set<String> labels = new LinkedHashSet<>();
        final List<Kind> kinds = new ArrayList<>();
        boolean unrec;
        boolean info;
        final Set<Kind> infoKinds = EnumSet.noneOf(Kind.class);

        boolean any() {
            return !labels.isEmpty() || unrec;
        }
    }

    private static Map<String, Expect> expectations(Config c) {
        Map<String, Expect> out = new LinkedHashMap<>();
        for (String a : c.defined()) {
            out.put(a, new Expect());
        }
        for (Unit u : c.units()) {
            for (Role r : u.roles()) {
                Expect e = out.get(r.acl());
                if (e == null) continue;
                e.kinds.add(r.kind());
                switch (r.kind().cat) {
                    case BOUND -> e.bound = true;
                    case RECOGNISED -> e.labels.add(r.kind().label);
                    case UNRECOGNISED -> e.unrec = true;
                    case INFO -> {
                        e.info = true;
                        e.infoKinds.add(r.kind());
                    }
                }
            }
        }
        return out;
    }

    private static final class Observed {
        final Map<String, List<String>> uses = new LinkedHashMap<>();
        final Map<String, Integer> occurrences = new HashMap<>();
    }

    private static Observed observe(String text) {
        AsaPolicyConfig parsed = AsaConfigPolicyParser.parse(text);
        PolicySnapshot snapshot = AsaPolicyMapper.map("dev-asa-01", "FW-TANGO-04", TS, "artefact-01", parsed);
        Observed o = new Observed();
        for (Section s : snapshot.sections()) {
            if (!"ASA not evaluated".equals(s.name())) continue;
            for (Rule r : s.rules()) {
                o.occurrences.merge(r.name(), 1, Integer::sum);
                o.uses.put(r.name(), r.extras().get("asa-acl-use"));
            }
        }
        return o;
    }

    private static String classOf(List<String> uses) {
        if (uses == null) return "ABSENT";
        if (uses.equals(List.of("none"))) return "NONE";
        if (uses.contains("unknown")) return "UNKNOWN";
        return "RECOGNISED";
    }

    private static String describe(Expect e) {
        return e.bound ? "BOUND" : e.labels.isEmpty() ? (e.unrec ? "UNKNOWN" : "NONE") : "RECOGNISED" + e.labels;
    }

    // ---------------------------------------------------------------------------------------------- the run

    private static final class Result {
        final List<String> messages = new ArrayList<>();
        final Map<String, Integer> violationsByRuleAndKind = new TreeMap<>();
        final Map<Kind, Integer> generatedKinds = new java.util.EnumMap<>(Kind.class);
        final Map<String, Integer> infoObserved = new TreeMap<>();
        int configs;
        int aclsChecked;
        int bound;
        int none;
        int unknown;
        int recognised;
    }

    private static void violation(Result res, Config c, String rule, String acl, Expect e, String observed,
            int shownLimit, String text) {
        String kinds = e == null ? "[]" : e.kinds.toString();
        res.violationsByRuleAndKind.merge(rule + " " + (e == null ? "-" : e.kinds.stream().distinct().toList()), 1, Integer::sum);
        if (res.messages.size() < shownLimit) {
            StringBuilder sb = new StringBuilder();
            sb.append('[').append(rule).append("] seed=").append(SEED).append(" config=").append(c.index())
                    .append(" acl=").append(acl).append(" placements=").append(kinds)
                    .append(" expected=").append(e == null ? "-" : describe(e)).append(" observed=").append(observed);
            long lines = text.chars().filter(ch -> ch == '\n').count();
            if (res.messages.size() < 2 && lines < 40) {
                sb.append("\n--- synthetic config ---\n").append(text);
            }
            res.messages.add(sb.toString());
        }
    }

    private static void check(Config c, List<Unit> order, boolean primary, Result res, Map<String, String> classes) {
        String text = c.text(order);
        Observed obs = observe(text);
        Map<String, Expect> exp = expectations(c);
        int expectedUnbound = 0;
        int classCount = 0;
        for (Map.Entry<String, Expect> en : exp.entrySet()) {
            String acl = en.getKey();
            Expect e = en.getValue();
            List<String> uses = obs.uses.get(acl);
            String cls = classOf(uses);
            classes.put(acl, uses == null ? "ABSENT" : cls + new java.util.TreeSet<>(uses));
            int occ = obs.occurrences.getOrDefault(acl, 0);
            if (primary) res.aclsChecked++;
            if (e.bound) {
                if (primary) res.bound++;
                // S4: a bound ACL is not in the "ASA not evaluated" section
                if (occ != 0) violation(res, c, "S4", acl, e, "listed " + occ + "x as " + uses, 8, text);
                continue;
            }
            expectedUnbound++;
            // S4: an unbound ACL is listed exactly once
            if (occ != 1) {
                violation(res, c, "S4", acl, e, "listed " + occ + "x", 8, text);
                continue;
            }
            classCount++;
            Set<String> got = new LinkedHashSet<>(uses);
            boolean gotUnparsed = got.remove(AsaConfigPolicyParser.UNPARSED_REFERENCE);
            if (primary) {
                switch (cls) {
                    case "NONE" -> res.none++;
                    case "UNKNOWN" -> res.unknown++;
                    default -> res.recognised++;
                }
            }
            if (!e.labels.isEmpty()) {
                // S2: recognised labels exact; unparsed_reference exactly when an unrecognised placement exists
                // (an information placement may add it)
                boolean unparsedOk = e.unrec ? gotUnparsed : (!gotUnparsed || e.info);
                if (!got.equals(e.labels) || !unparsedOk || cls.equals("NONE")) {
                    violation(res, c, "S2", acl, e, uses.toString(), 8, text);
                }
            } else if (e.unrec) {
                // S1 + exactness: UNKNOWN, never none
                if (cls.equals("NONE")) {
                    violation(res, c, "S1", acl, e, uses.toString(), 8, text);
                } else if (!uses.equals(List.of("unknown", "unparsed_reference"))) {
                    violation(res, c, "S2", acl, e, uses.toString(), 8, text);
                }
            } else if (e.info) {
                // PO-owned class: record only
                if (primary) {
                    for (Kind k : e.infoKinds) {
                        res.infoObserved.merge(k + " -> " + cls, 1, Integer::sum);
                    }
                }
                if (!cls.equals("NONE") && !cls.equals("UNKNOWN")) {
                    violation(res, c, "S3", acl, e, uses.toString(), 8, text);
                }
            } else {
                // S3: nothing names it, so none
                if (!uses.equals(List.of("none"))) {
                    violation(res, c, "S3", acl, e, uses.toString(), 8, text);
                }
            }
        }
        // S6: the classified unbound ACLs add up, and the section names nothing that is not a defined ACL
        Set<String> extra = new HashSet<>(obs.occurrences.keySet());
        extra.removeAll(c.defined());
        for (String h : c.helpers()) {
            if (obs.occurrences.containsKey(h)) {
                extra.remove(h);
                // a helper ACL is named by nothing: it must read none
                if (!obs.uses.get(h).equals(List.of("none"))) {
                    violation(res, c, "S3", h, null, obs.uses.get(h).toString(), 8, text);
                }
            }
        }
        if (!extra.isEmpty()) {
            violation(res, c, "S6", "<undefined names " + extra.size() + ">", null, extra.size() + " undefined", 8, text);
        }
        if (classCount != expectedUnbound) {
            violation(res, c, "S6", "<counters>", null, classCount + " classified of " + expectedUnbound + " unbound", 8, text);
        }
    }

    private static Result run(EnumSet<Kind> allowed) {
        Result res = new Result();
        for (int i = 0; i < CONFIGS; i++) {
            Config c = generate(i, allowed, res.generatedKinds);
            res.configs++;
            Map<String, String> original = new LinkedHashMap<>();
            check(c, c.units(), true, res, original);

            // S5: moving independent top-level units (whole blocks) changes nothing
            List<Unit> moved = new ArrayList<>(c.units());
            Collections.shuffle(moved, new Random(SEED + 7919L * i));
            Map<String, String> shuffled = new LinkedHashMap<>();
            Result scratch = new Result();
            check(c, moved, false, scratch, shuffled);
            for (Map.Entry<String, Integer> en : scratch.violationsByRuleAndKind.entrySet()) {
                res.violationsByRuleAndKind.merge("shuffled " + en.getKey(), en.getValue(), Integer::sum);
            }
            for (String m : scratch.messages) {
                if (res.messages.size() < 8) res.messages.add("(shuffled order) " + m);
            }
            if (!original.equals(shuffled)) {
                res.violationsByRuleAndKind.merge("S5 order-dependent", 1, Integer::sum);
                if (res.messages.size() < 8) {
                    res.messages.add("[S5] seed=" + SEED + " config=" + i + " original=" + original + " moved=" + shuffled);
                }
            }
        }
        return res;
    }

    private static String report(String title, Result r) {
        return title + ": configs=" + r.configs + " aclsChecked=" + r.aclsChecked + " bound=" + r.bound
                + " none=" + r.none + " unknown=" + r.unknown + " recognised=" + r.recognised
                + " placementsByKind=" + r.generatedKinds + " informationOnlyObserved=" + r.infoObserved
                + " violations=" + r.violationsByRuleAndKind;
    }

    // ---------------------------------------------------------------------------------------------- tests

    @Test
    void aclUseClassIsSoundExactAndOrderIndependentOverSeededConfigs() {
        EnumSet<Kind> allowed = EnumSet.allOf(Kind.class);
        Result r = run(allowed);
        System.out.println("AsaAclUseSoundnessOracle " + report("sound kinds", r));
        for (Kind k : allowed) {
            assertTrue(r.generatedKinds.getOrDefault(k, 0) >= 20, "placement kind not generated often enough: " + k);
        }
        assertTrue(r.none > 0 && r.unknown > 0 && r.recognised > 0 && r.bound > 0, "every class must be reached: " + report("", r));
        assertTrue(r.violationsByRuleAndKind.isEmpty(),
                "ACL use classification violations " + r.violationsByRuleAndKind + "\n" + String.join("\n", r.messages));
    }

    @Test
    void anIndentedLineUnderNoBlockThatNamesAnAclReadsUnknownNeverNone() {
        // regression for AsaConfigPolicyParser: an indented line after a parsed top-level command opens no block
        Observed o = observe("""
                access-list ACL-ALPHA-01 extended permit ip any any
                name 192.0.2.10 HOST-ONE
                 acl-ref ACL-ALPHA-01
                """);
        assertTrue(o.uses.get("ACL-ALPHA-01").equals(List.of("unknown", "unparsed_reference")), String.valueOf(o.uses));
    }

    // Hand-written cases for an unread child of an object, object service or object-group block (section 16).

    private static final String ACL_X = "ACL-ALPHA-01";

    private static String withBlock(String block) {
        return "access-list " + ACL_X + " extended permit ip any any\n"
                + "access-list ACL-BRAVO-02 extended permit ip any any\n" + block;
    }

    private static List<String> unknownReason() {
        return List.of("unknown", "unparsed_reference");
    }

    private static final List<String> UNREAD_CHILD_BLOCKS = List.of(
            "object network OBJ1\n host 192.0.2.10\n %s\n",
            "object service SVC1\n service tcp destination eq 443\n %s\n",
            "object-group network OG1\n network-object host 192.0.2.10\n %s\n");

    private static final List<String> UNREAD_CHILD_LINES =
            List.of("binding-acl %s", "inspect-acl %s", "acl-member %s");

    @Test
    void anUnreadObjectChildNamingAnAclReadsUnknownWithTheUnparsedReferenceReason() {
        for (int i = 0; i < UNREAD_CHILD_BLOCKS.size(); i++) {
            String block = UNREAD_CHILD_BLOCKS.get(i).formatted(UNREAD_CHILD_LINES.get(i).formatted(ACL_X));
            Observed o = observe(withBlock(block));
            assertTrue(o.uses.get(ACL_X).equals(unknownReason()), block + " -> " + o.uses);
            assertTrue(o.occurrences.get(ACL_X) == 1, "listed once as not evaluated: " + o.occurrences);
            assertTrue(o.uses.get("ACL-BRAVO-02").equals(List.of("none")), block + " -> " + o.uses);
        }
    }

    @Test
    void anUnreadObjectChildNamingNoDefinedAclLeavesTheOtherAclsNone() {
        for (int i = 0; i < UNREAD_CHILD_BLOCKS.size(); i++) {
            String block = UNREAD_CHILD_BLOCKS.get(i).formatted(UNREAD_CHILD_LINES.get(i).formatted("ACL-UNDEFINED-99"));
            Observed o = observe(withBlock(block));
            assertTrue(o.uses.get(ACL_X).equals(List.of("none")), block + " -> " + o.uses);
            assertTrue(o.uses.get("ACL-BRAVO-02").equals(List.of("none")), block + " -> " + o.uses);
        }
    }

    @Test
    void aDescriptionNamingAnAclAssertsNothingEvenInABlockWithAnUnreadChild() {
        for (int i = 0; i < UNREAD_CHILD_BLOCKS.size(); i++) {
            String block = UNREAD_CHILD_BLOCKS.get(i).formatted(UNREAD_CHILD_LINES.get(i).formatted("ACL-UNDEFINED-99"))
                    .replaceFirst("\n", "\n description uses " + ACL_X + "\n");
            Observed o = observe(withBlock(block));
            assertTrue(o.uses.get(ACL_X).equals(List.of("none")), block + " -> " + o.uses);
        }
    }

    @Test
    void aLookalikeNameInAnUnreadObjectChildIsNotTakenForTheAcl() {
        // identity law: no prefix match, no case folding
        for (String lookalike : List.of("ACL-ALPHA-010", "ACL-ALPHA-0", "acl-alpha-01", "ACL-ALPHA-01-X")) {
            for (int i = 0; i < UNREAD_CHILD_BLOCKS.size(); i++) {
                String block = UNREAD_CHILD_BLOCKS.get(i).formatted(UNREAD_CHILD_LINES.get(i).formatted(lookalike));
                Observed o = observe(withBlock(block));
                assertTrue(o.uses.get(ACL_X).equals(List.of("none")), block + " -> " + o.uses);
            }
        }
    }
}
