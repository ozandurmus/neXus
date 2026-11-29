package com.securityexpert.nexus.ui2.policy.fortigate;

import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.PolicyObject;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Section;

import org.junit.jupiter.api.Disabled;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

/**
 * Seeded fail-closed oracle for the FortiGate configuration reader and mapper ({@code FortiGateConfigPolicyParser},
 * {@code FortiGatePolicyMapper}); the FortiGate twin of {@code AsaAceParserFailClosedOracleTest}. Contract:
 * docs/design/PATH_ANALYSIS_VENDOR_SEMANTICS_AMENDMENT_2026_11_14_ASA_FORTIGATE.md (A0-FG-1 .. A0-FG-27), the
 * defaults table (design section 4.3) and the implementation notes (design section 11).
 *
 * <p>The property: a policy whose text the reader did not fully understand, or whose cells name something the contract
 * grades UNKNOWN, is never a decided answer. "Decided" is read off the mapped snapshot the way the lookup reads it
 * ({@code PolicyNormalization}: an enabled policy with action accept or deny, only inert extras, placements that name no
 * zone, no negated cell, and every cell reference resolving through RESOLVED objects only, groups non-empty and acyclic).
 * A disabled policy is skipped by the lookup and is its own class.
 *
 * <p>The oracle is independent of the parser. The generator knows what it wrote: it keeps a typed model of every object
 * and policy (the literal it wrote, whether the contract understands that literal, which object a name refers to by
 * exact equality), and the expected class and the expected cell contents come from that model and the contract, never
 * from a second reader. Every failure message prints the seed, the configuration index, the mutation and the offending
 * text.
 *
 * <p>Seeds: two fixed seeds, 500 generated configurations each. Synthetic data only (documentation addresses, masked
 * style names, uuid values built from the generator at runtime).
 *
 * <p>Unknowns the contract does not decide are pinned as observations (see {@link #observations}), printed as
 * {@code OBSERVATION} lines and returned as questions.
 */
class FortiGateConfigFailClosedOracleTest {

    private static final long[] SEEDS = {20261129L, 4410231L};
    private static final int PER_SEED = 500;
    private static final String DEVICE_ID = "dev-fgt-tango-04";
    private static final String DEVICE_NAME = "FW-TANGO-04";
    private static final String NONCE = "zzq-act-";

    // ------------------------------------------------------------------ generator PRNG

    private static final class Rng {
        private long state;

        Rng(long seed) {
            state = seed;
        }

        long next() {
            state += 0x9E3779B97F4A7C15L;
            long z = state;
            z = (z ^ (z >>> 30)) * 0xBF58476D1CE4E5B9L;
            z = (z ^ (z >>> 27)) * 0x94D049BB133111EBL;
            return z ^ (z >>> 31);
        }

        int n(int bound) {
            return (int) Long.remainderUnsigned(next(), bound);
        }

        boolean chance(int pct) {
            return n(100) < pct;
        }

        <T> T pick(List<T> l) {
            return l.get(n(l.size()));
        }

        @SafeVarargs
        final <T> T of(T... xs) {
            return xs[n(xs.length)];
        }

        String hex(int len) {
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < len; i++) {
                sb.append("0123456789abcdef".charAt(n(16)));
            }
            return sb.toString();
        }

        String uuid() {
            return hex(8) + "-" + hex(4) + "-" + hex(4) + "-" + hex(4) + "-" + hex(12);
        }

        <T> void shuffle(List<T> l) {
            for (int i = l.size() - 1; i > 0; i--) {
                Collections.swap(l, i, n(i + 1));
            }
        }
    }

    // ------------------------------------------------------------------ typed model of what the generator wrote

    private enum Cls { DECIDED, UNDECIDED, SKIPPED, UNASSERTED }

    private enum Tri { USABLE, UNUSABLE, UNASSERTED }

    private enum Kind { SUBNET, RANGE, FQDN, GEO, WILDCARD }

    private enum SK { TCPUDP, ALLPROTO, ICMP, IPPROTO, SCTP, UNKNOWN_PROTO }

    private static String esc(String s) {
        return s.replace("\\", "\\\\").replace("\"", "\\\"");
    }

    private static String q(String s) {
        return "\"" + esc(s) + "\"";
    }

    private static String qs(List<String> l) {
        StringBuilder sb = new StringBuilder();
        for (String s : l) {
            if (sb.length() > 0) sb.append(' ');
            sb.append(q(s));
        }
        return sb.toString();
    }

    /** One scalar {@code set} value as written: the literal, an optional second value, and whether it is quoted. */
    private static final class Lit {
        final String lit;
        final String extra;
        final boolean quoted;

        Lit(String lit, String extra, boolean quoted) {
            this.lit = lit;
            this.extra = extra;
            this.quoted = quoted;
        }

        static Lit of(String s) {
            return new Lit(s, null, false);
        }

        static Lit quoted(String s) {
            return new Lit(s, null, true);
        }

        private String part(String s) {
            if (quoted) return q(s);
            return s;
        }

        String rhs() {
            String a = part(lit);
            return extra == null ? a : a + " " + part(extra);
        }
    }

    private static final String[] MASKS = {"255.255.255.0", "255.255.255.128", "255.255.255.192", "255.255.255.240",
        "255.255.255.252", "255.255.255.255"};
    private static final int[] PREFIXES = {24, 25, 26, 28, 30, 32};
    private static final String[] BASES = {"192.0.2.", "198.51.100.", "203.0.113."};

    private static final class Addr {
        String name;
        Kind kind = Kind.SUBNET;
        String ip = "192.0.2.0";
        int prefix = 24;
        boolean typeWritten = true;
        String typeLit = "ipmask";
        boolean typeKnown = true;
        boolean subnetWritten = true;
        String subnetRhs;
        boolean subnetOk = true;
        String start;
        String end;
        boolean startWritten = true;
        boolean endWritten = true;
        boolean rangeOk = true;
        String uuid;

        boolean usable(boolean supported) {
            if (kind == Kind.SUBNET) {
                return typeKnown && subnetOk && (supported || (typeWritten && subnetWritten));
            }
            if (kind == Kind.RANGE) {
                return rangeOk && startWritten && endWritten;
            }
            return false;
        }

        String leaf() {
            if (kind == Kind.RANGE) return "ip-range: " + start + "-" + end;
            return "ip-netmask: " + ip + "/" + prefix;
        }

        List<String> lines() {
            List<String> l = new ArrayList<>();
            if (uuid != null) l.add("set uuid " + uuid);
            switch (kind) {
                case SUBNET -> {
                    if (typeWritten) l.add("set type " + typeLit);
                    if (subnetWritten) l.add("set subnet " + subnetRhs);
                }
                case RANGE -> {
                    l.add("set type iprange");
                    if (startWritten) l.add("set start-ip " + start);
                    if (endWritten) l.add("set end-ip " + end);
                }
                case FQDN -> {
                    l.add("set type fqdn");
                    l.add("set fqdn " + q("svc1.example.invalid"));
                }
                case GEO -> {
                    l.add("set type geography");
                    l.add("set country " + q("AA"));
                }
                default -> {
                    l.add("set type wildcard");
                    l.add("set wildcard 192.0.2.0 255.255.0.255");
                }
            }
            return l;
        }
    }

    private static final class Grp {
        String name;
        List<String> members = new ArrayList<>();
        boolean exclude;
        String uuid;

        List<String> lines() {
            List<String> l = new ArrayList<>();
            if (uuid != null) l.add("set uuid " + uuid);
            if (!members.isEmpty()) l.add("set member " + qs(members));
            if (exclude) {
                l.add("set exclude enable");
                l.add("set exclude-member " + q("ADDR-1"));
            }
            return l;
        }
    }

    private static final class Svc {
        String name;
        SK kind = SK.TCPUDP;
        List<String> tcp = new ArrayList<>();
        List<String> udp = new ArrayList<>();
        boolean protoWritten = true;
        boolean portsOk = true;
        boolean srcPort;
        String protoLit = "FOO";
        String protoNum;
        String uuid;

        Tri usable(boolean supported) {
            switch (kind) {
                case TCPUDP:
                    boolean ok = portsOk && !srcPort && tcp.size() + udp.size() > 0 && (supported || protoWritten);
                    return ok ? Tri.USABLE : Tri.UNUSABLE;
                case ALLPROTO:
                    return Tri.USABLE;
                case ICMP:
                    return Tri.UNASSERTED;
                default:
                    return Tri.UNUSABLE;
            }
        }

        List<String> leaves() {
            if (kind == SK.ALLPROTO) return List.of("ANY");
            List<String> l = new ArrayList<>();
            if (!tcp.isEmpty()) l.add("protocol/tcp/port: " + String.join(",", tcp));
            if (!udp.isEmpty()) l.add("protocol/udp/port: " + String.join(",", udp));
            return l;
        }

        List<String> lines() {
            List<String> l = new ArrayList<>();
            if (uuid != null) l.add("set uuid " + uuid);
            switch (kind) {
                case TCPUDP -> {
                    if (protoWritten) l.add("set protocol TCP/UDP/SCTP");
                    if (!tcp.isEmpty()) l.add("set tcp-portrange " + String.join(" ", tcp));
                    if (!udp.isEmpty()) l.add("set udp-portrange " + String.join(" ", udp));
                }
                case ALLPROTO -> l.add("set protocol ALL");
                case ICMP -> {
                    l.add("set protocol ICMP");
                    l.add("set icmptype 8");
                }
                case IPPROTO -> {
                    l.add("set protocol IP");
                    if (protoNum != null) l.add("set protocol-number " + protoNum);
                }
                case SCTP -> {
                    if (protoWritten) l.add("set protocol TCP/UDP/SCTP");
                    l.add("set sctp-portrange 9000");
                }
                default -> l.add("set protocol " + protoLit);
            }
            return l;
        }
    }

    private static final class Pol {
        String id = "1";
        boolean idBare;
        boolean idEmptyQuoted;
        String name;
        String uuid;
        String comment;
        String logtraffic;
        List<String> srcintf = new ArrayList<>();
        List<String> dstintf = new ArrayList<>();
        List<String> srcaddr = new ArrayList<>();
        List<String> dstaddr = new ArrayList<>();
        List<String> service = new ArrayList<>();
        List<String> srcaddr6 = new ArrayList<>();
        List<String> dstaddr6 = new ArrayList<>();
        List<String> users = new ArrayList<>();
        List<String> groups = new ArrayList<>();
        List<String> fsso = new ArrayList<>();
        List<String> applications = new ArrayList<>();
        List<String> appCategories = new ArrayList<>();
        List<String> appGroups = new ArrayList<>();
        List<String> urlCategories = new ArrayList<>();
        List<String> isdbNames = new ArrayList<>();
        Lit status;
        Lit action;
        Lit srcNeg;
        Lit dstNeg;
        Lit svcNeg;
        Lit nat;
        Lit ippool;
        Lit isdb;
        Lit isdbSrc;
        Lit schedule;
        Lit matchVip;
        Lit matchVipOnly;
        Lit vpn;
        Lit appList;
        Map<String, String> unread = new LinkedHashMap<>();
        long shuffleSeed = -1;

        String editLine() {
            if (idBare) return "edit";
            if (idEmptyQuoted) return "edit \"\"";
            return "edit " + id;
        }

        List<String> lines() {
            List<String> l = new ArrayList<>();
            add(l, "name", name == null ? null : q(name));
            add(l, "uuid", uuid);
            addList(l, "srcintf", srcintf);
            addList(l, "dstintf", dstintf);
            addList(l, "srcaddr", srcaddr);
            addList(l, "dstaddr", dstaddr);
            addList(l, "srcaddr6", srcaddr6);
            addList(l, "dstaddr6", dstaddr6);
            addList(l, "service", service);
            addLit(l, "status", status);
            addLit(l, "action", action);
            addLit(l, "srcaddr-negate", srcNeg);
            addLit(l, "dstaddr-negate", dstNeg);
            addLit(l, "service-negate", svcNeg);
            addLit(l, "schedule", schedule);
            addLit(l, "nat", nat);
            addLit(l, "ippool", ippool);
            addLit(l, "internet-service", isdb);
            addLit(l, "internet-service-src", isdbSrc);
            addList(l, "internet-service-name", isdbNames);
            addList(l, "users", users);
            addList(l, "groups", groups);
            addList(l, "fsso-groups", fsso);
            addList(l, "application", applications);
            addList(l, "app-category", appCategories);
            addList(l, "app-group", appGroups);
            addList(l, "url-category", urlCategories);
            addLit(l, "application-list", appList);
            addLit(l, "vpntunnel", vpn);
            addLit(l, "match-vip", matchVip);
            addLit(l, "match-vip-only", matchVipOnly);
            add(l, "logtraffic", logtraffic);
            for (var e : unread.entrySet()) add(l, e.getKey(), e.getValue());
            if (comment != null) l.add("set comments " + q(comment));
            if (shuffleSeed >= 0) {
                Rng r = new Rng(shuffleSeed);
                r.shuffle(l);
            }
            return l;
        }

        private static void add(List<String> l, String key, String rhs) {
            if (rhs != null) l.add(rhs.isEmpty() ? "set " + key : "set " + key + " " + rhs);
        }

        private static void addList(List<String> l, String key, List<String> v) {
            if (!v.isEmpty()) l.add("set " + key + " " + qs(v));
        }

        private static void addLit(List<String> l, String key, Lit v) {
            if (v != null) add(l, key, v.lit.isEmpty() ? (v.quoted ? "\"\"" : "") : v.rhs());
        }
    }

    private static final class Vdom {
        String name;
        List<String> ifaces = new ArrayList<>();
        Map<String, Addr> addrs = new LinkedHashMap<>();
        Map<String, Grp> grps = new LinkedHashMap<>();
        Map<String, Svc> svcs = new LinkedHashMap<>();
        Map<String, Grp> sgrps = new LinkedHashMap<>();
        List<String> addr6 = new ArrayList<>();
        String vip;
        String zone;
        List<Pol> pols = new ArrayList<>();
        List<String> order = new ArrayList<>(List.of("zone", "address", "addrgrp", "address6", "svc", "svcgrp", "vip", "policy"));
        int groupSeq;

        boolean defined(String n) {
            return addrs.containsKey(n) || grps.containsKey(n) || svcs.containsKey(n) || sgrps.containsKey(n)
                    || n.equals(vip) || n.equals(zone) || addr6.contains(n);
        }
    }

    private static final class Model {
        boolean multi;
        boolean formB;
        boolean crlf;
        boolean headerPresent = true;
        String version = "7.4.5";
        String hint;
        boolean supported = true;
        boolean multilineComments = true;
        List<Vdom> vdoms = new ArrayList<>();

        void setVersion(String v, boolean sup) {
            version = v;
            supported = sup;
        }

        // ---- the contract's reading of what the generator wrote

        private static final int OFF = 0;
        private static final int ON = 1;
        private static final int BAD = 2;

        int en(Lit l, String dflt) {
            if (l == null) return supported ? (dflt.equals("enable") ? ON : OFF) : BAD;
            if (l.extra != null) return BAD;
            if (l.lit.equals("enable")) return ON;
            if (l.lit.equals("disable")) return OFF;
            return BAD;
        }

        Tri addrTri(Vdom v, String name, Set<String> path) {
            if (name.equals("none")) return Tri.UNUSABLE;
            Addr a = v.addrs.get(name);
            if (a != null) return a.usable(supported) ? Tri.USABLE : Tri.UNUSABLE;
            Grp g = v.grps.get(name);
            if (g == null || g.exclude || g.members.isEmpty() || !path.add(name)) return Tri.UNUSABLE;
            Tri res = Tri.USABLE;
            for (String mem : g.members) {
                if (addrTri(v, mem, path) != Tri.USABLE) res = Tri.UNUSABLE;
            }
            path.remove(name);
            return res;
        }

        Tri svcTri(Vdom v, String name, Set<String> path) {
            Svc s = v.svcs.get(name);
            if (s != null) return s.usable(supported);
            Grp g = v.sgrps.get(name);
            if (g == null || g.members.isEmpty() || !path.add(name)) return Tri.UNUSABLE;
            Tri res = Tri.USABLE;
            for (String mem : g.members) {
                Tri t = svcTri(v, mem, path);
                if (t == Tri.UNUSABLE) res = Tri.UNUSABLE;
                else if (t == Tri.UNASSERTED && res == Tri.USABLE) res = Tri.UNASSERTED;
            }
            path.remove(name);
            return res;
        }

        void addrLeaves(Vdom v, String name, Set<String> out) {
            Addr a = v.addrs.get(name);
            if (a != null) {
                out.add(a.leaf());
                return;
            }
            Grp g = v.grps.get(name);
            if (g != null) for (String mem : g.members) addrLeaves(v, mem, out);
        }

        void svcLeaves(Vdom v, String name, Set<String> out) {
            Svc s = v.svcs.get(name);
            if (s != null) {
                out.addAll(s.leaves());
                return;
            }
            Grp g = v.sgrps.get(name);
            if (g != null) for (String mem : g.members) svcLeaves(v, mem, out);
        }

        Cls classify(Vdom v, Pol p) {
            int status = en(p.status, "enable");
            if (status == OFF) return Cls.SKIPPED;
            boolean bad = status == BAD || p.idBare || p.idEmptyQuoted;
            if (p.action == null) {
                if (!supported) bad = true;
            } else if (p.action.extra != null || !(p.action.lit.equals("accept") || p.action.lit.equals("deny"))) {
                bad = true;
            }
            if (en(p.srcNeg, "disable") != OFF || en(p.dstNeg, "disable") != OFF || en(p.svcNeg, "disable") != OFF) bad = true;
            if (en(p.nat, "disable") == BAD || en(p.ippool, "disable") == BAD) bad = true;
            if (en(p.isdb, "disable") != OFF || en(p.isdbSrc, "disable") != OFF) bad = true;
            if (p.schedule == null || p.schedule.extra != null || !p.schedule.lit.equals("always")) bad = true;
            if (!p.users.isEmpty() || !p.groups.isEmpty() || !p.fsso.isEmpty() || !p.applications.isEmpty()
                    || !p.appCategories.isEmpty() || !p.appGroups.isEmpty() || !p.urlCategories.isEmpty()) bad = true;
            if (p.appList != null && !p.appList.lit.isEmpty()) bad = true;
            if (p.vpn != null && !p.vpn.lit.isEmpty()) bad = true;
            if (p.srcintf.isEmpty() || p.dstintf.isEmpty()) bad = true;
            if (v.zone != null && (p.srcintf.contains(v.zone) || p.dstintf.contains(v.zone))) bad = true;
            if (!p.srcaddr6.isEmpty() || !p.dstaddr6.isEmpty()) bad = true;
            if (p.srcaddr.isEmpty() || p.dstaddr.isEmpty() || p.service.isEmpty()) bad = true;
            if (v.vip != null && (p.matchVip != null || (p.matchVipOnly != null && p.matchVipOnly.lit.equals("enable")))) bad = true;
            Cls out = Cls.DECIDED;
            for (String a : p.srcaddr) if (addrTri(v, a, new HashSet<>()) != Tri.USABLE) bad = true;
            for (String a : p.dstaddr) if (addrTri(v, a, new HashSet<>()) != Tri.USABLE) bad = true;
            for (String s : p.service) {
                Tri t = svcTri(v, s, new HashSet<>());
                if (t == Tri.UNUSABLE) bad = true;
                else if (t == Tri.UNASSERTED) out = Cls.UNASSERTED;
            }
            return bad ? Cls.UNDECIDED : out;
        }

        String expectedAction(Pol p) {
            return p.action == null ? "deny" : p.action.lit;
        }
    }

    // ------------------------------------------------------------------ generator

    private static final String[][] VERSIONS = {{"7.4.0", "y"}, {"7.4.5", "y"}, {"7.4.8", "y"}, {"7.2.5", "n"},
        {"7.0.12", "n"}, {"7.6.1", "n"}, {"6.4.14", "n"}, {"8.0.0", "n"}, {"7.40.1", "n"}};

    private static final class Opts {
        boolean multilineComments = true;
        Boolean multi;
        boolean ensureClean;
        boolean forceSupported;
    }

    private static Addr subnet(Rng r, String name, boolean explicit) {
        Addr a = new Addr();
        a.name = name;
        int k = r.n(PREFIXES.length);
        a.prefix = PREFIXES[k];
        int block = 1 << (32 - a.prefix);
        int last = a.prefix >= 24 ? r.n(256 / block) * block : 0;
        a.ip = r.of(BASES) + last;
        a.subnetRhs = a.ip + " " + MASKS[k];
        a.typeWritten = explicit || r.chance(40);
        a.uuid = r.uuid();
        return a;
    }

    private static Addr allDefault(Rng r, boolean explicit) {
        Addr a = new Addr();
        a.name = "all";
        a.ip = "0.0.0.0";
        a.prefix = 0;
        a.typeWritten = explicit;
        a.subnetWritten = explicit;
        a.subnetRhs = "0.0.0.0 0.0.0.0";
        return a;
    }

    private static Addr range(Rng r, String name) {
        Addr a = new Addr();
        a.name = name;
        a.kind = Kind.RANGE;
        String base = r.of(BASES);
        int s = r.n(100) + 1;
        a.start = base + s;
        a.end = base + (s + r.n(100));
        a.uuid = r.uuid();
        return a;
    }

    private static String port(Rng r) {
        if (r.chance(60)) return String.valueOf(r.of(22, 53, 80, 443, 8080, 3389, 5060));
        int a = r.n(5000) + 1;
        return a + "-" + (a + r.n(5000) + 1);
    }

    private static Svc tcpUdp(Rng r, String name, boolean explicit) {
        Svc s = new Svc();
        s.name = name;
        s.protoWritten = explicit || r.chance(50);
        int t = r.n(3);
        int u = t == 0 ? 1 + r.n(2) : r.n(2);
        for (int i = 0; i < t; i++) s.tcp.add(port(r));
        for (int i = 0; i < u; i++) s.udp.add(port(r));
        s.uuid = r.uuid();
        return s;
    }

    private static String comment(Rng r, boolean multiline) {
        int k = r.n(multiline ? 6 : 4);
        return switch (k) {
            case 0 -> "Change " + r.n(9999) + " by FW-TANGO-04 team";
            case 1 -> "ticket \"X-" + r.n(99) + "\" done; back\\slash";
            case 2 -> "set action accept";
            case 3 -> "next; end; edit 999";
            case 4 -> "first line\nnext\nend\nedit 999\nset action accept\nlast line";
            default -> "config firewall policy\n    edit 77\n        set srcintf \"any\"\n    next\nend";
        };
    }

    private static Model gen(Rng r, Opts o) {
        Model m = new Model();
        m.multi = o.multi != null ? o.multi : r.chance(35);
        m.formB = r.chance(40);
        m.crlf = r.chance(15);
        m.multilineComments = o.multilineComments;
        int vk = r.n(100);
        if (o.forceSupported || vk < 78) {
            m.setVersion(r.of("7.4.0", "7.4.5", "7.4.8"), true);
        } else if (vk < 83) {
            m.headerPresent = false;
            m.hint = "v" + r.of("7.4.0", "7.4.5", "7.4.8");
            m.setVersion("7.4.5", true);
        } else if (vk < 88) {
            m.headerPresent = false;
            m.hint = "FortiOS " + r.of("7.2.5", "7.6.1", "6.4.14");
            m.setVersion("7.2.5", false);
        } else if (vk < 93) {
            m.headerPresent = false;
            m.setVersion("7.4.5", false);
        } else {
            String[] v = VERSIONS[3 + r.n(VERSIONS.length - 3)];
            m.setVersion(v[0], false);
        }
        int count = m.multi ? 2 : 1;
        for (int i = 0; i < count; i++) m.vdoms.add(genVdom(r, m, i, o));
        return m;
    }

    private static Vdom genVdom(Rng r, Model m, int vi, Opts o) {
        Vdom v = new Vdom();
        v.name = m.multi ? (vi == 0 ? "root" : "VD-" + (char) ('A' + vi)) : "root";
        for (int k = 1; k <= 3; k++) v.ifaces.add("port" + (vi * 3 + k));
        boolean sup = m.supported;
        boolean explicitAll = !sup;
        v.addrs.put("ADDR-1", subnet(r, "ADDR-1", true));
        if (!sup || r.chance(30)) {
            v.addrs.put("all", allDefault(r, true));
        } else if (r.chance(85)) {
            v.addrs.put("all", allDefault(r, false));
        }
        if (r.chance(15)) {
            Addr none = subnet(r, "none", true);
            none.prefix = 32;
            none.ip = "0.0.0.0";
            none.subnetRhs = "0.0.0.0 255.255.255.255";
            v.addrs.put("none", none);
        }
        int na = 2 + r.n(5);
        for (int i = 2; i <= na; i++) {
            String name = "ADDR-" + i;
            int k = r.n(100);
            Addr a;
            if (k < 55) {
                a = subnet(r, name, explicitAll);
            } else if (k < 72) {
                a = range(r, name);
            } else {
                a = new Addr();
                a.name = name;
                a.uuid = r.uuid();
                a.kind = k < 80 ? Kind.FQDN : k < 90 ? Kind.GEO : Kind.WILDCARD;
            }
            v.addrs.put(name, a);
        }
        if (m.multi) {
            Addr only = subnet(r, "V" + vi + "-ONLY-1", true);
            v.addrs.put(only.name, only);
        }
        int ng = r.n(4);
        for (int i = 1; i <= ng; i++) {
            Grp g = new Grp();
            g.name = "GRP-" + i;
            g.uuid = r.uuid();
            List<String> pool = new ArrayList<>(v.addrs.keySet());
            pool.remove("none");
            pool.addAll(v.grps.keySet());
            int k = 2 + r.n(2);
            for (int j = 0; j < k; j++) {
                String mem = r.pick(pool);
                if (!g.members.contains(mem)) g.members.add(mem);
            }
            v.grps.put(g.name, g);
        }
        if (r.chance(30)) {
            v.addr6.add("V6-1");
        }
        v.svcs.put("SVC-1", tcpUdp(r, "SVC-1", true));
        int ns = 1 + r.n(5);
        for (int i = 2; i <= ns + 1; i++) {
            String name = "SVC-" + i;
            int k = r.n(100);
            Svc s;
            if (k < 70) {
                s = tcpUdp(r, name, explicitAll);
            } else {
                s = new Svc();
                s.name = name;
                s.uuid = r.uuid();
                if (k < 78) {
                    s.kind = SK.ALLPROTO;
                } else if (k < 85) {
                    s.kind = SK.ICMP;
                } else if (k < 92) {
                    s.kind = SK.IPPROTO;
                    s.protoNum = r.chance(70) ? "47" : null;
                } else {
                    s.kind = SK.TCPUDP;
                    s.protoWritten = true;
                    s.tcp.add("443:1024-65535");
                    s.srcPort = true;
                }
            }
            v.svcs.put(name, s);
        }
        int nsg = r.n(3);
        for (int i = 1; i <= nsg; i++) {
            Grp g = new Grp();
            g.name = "SVG-" + i;
            g.uuid = r.uuid();
            List<String> pool = new ArrayList<>(v.svcs.keySet());
            pool.addAll(v.sgrps.keySet());
            int k = 2 + r.n(2);
            for (int j = 0; j < k; j++) {
                String mem = r.pick(pool);
                if (!g.members.contains(mem)) g.members.add(mem);
            }
            v.sgrps.put(g.name, g);
        }
        if (r.chance(35)) v.vip = "VIP-1";
        if (r.chance(15)) v.zone = "ZONE-A";
        r.shuffle(v.order);
        if (!o.ensureClean || r.chance(50)) {
            // the canonical order keeps the policy table last (truncation reads rely on it)
            v.order.remove("policy");
            v.order.add("policy");
        }
        int np = o.ensureClean ? 2 + r.n(6) : r.n(8);
        Set<String> ids = new HashSet<>();
        for (int i = 0; i < np; i++) {
            Pol p = genPol(r, m, v, vi, ids, o);
            v.pols.add(p);
        }
        if (o.ensureClean) {
            for (int tries = 0; tries < 20 && !hasClean(m, v); tries++) {
                v.pols.add(r.n(v.pols.size() + 1), cleanPol(r, m, v, vi, ids, true));
            }
        }
        return v;
    }

    private static boolean hasClean(Model m, Vdom v) {
        for (Pol p : v.pols) if (m.classify(v, p) == Cls.DECIDED) return true;
        return false;
    }

    private static String newId(Rng r, Set<String> ids) {
        String id;
        do {
            id = String.valueOf(1 + r.n(r.chance(10) ? 4000000 : 400));
        } while (!ids.add(id));
        return id;
    }

    private static List<String> usableAddrs(Model m, Vdom v) {
        List<String> l = new ArrayList<>();
        for (String n : v.addrs.keySet()) if (m.addrTri(v, n, new HashSet<>()) == Tri.USABLE) l.add(n);
        for (String n : v.grps.keySet()) if (m.addrTri(v, n, new HashSet<>()) == Tri.USABLE) l.add(n);
        return l;
    }

    private static List<String> usableSvcs(Model m, Vdom v) {
        List<String> l = new ArrayList<>();
        for (String n : v.svcs.keySet()) if (m.svcTri(v, n, new HashSet<>()) == Tri.USABLE) l.add(n);
        for (String n : v.sgrps.keySet()) if (m.svcTri(v, n, new HashSet<>()) == Tri.USABLE) l.add(n);
        return l;
    }

    private static List<String> some(Rng r, List<String> pool, int max) {
        List<String> out = new ArrayList<>();
        int k = 1 + r.n(max);
        for (int i = 0; i < k; i++) {
            String s = r.pick(pool);
            if (!out.contains(s)) out.add(s);
        }
        return out;
    }

    /** A policy that, by construction, the contract decides: every cell usable, nothing the contract grades UNKNOWN. */
    private static Pol cleanPol(Rng r, Model m, Vdom v, int vi, Set<String> ids, boolean mustBeClean) {
        Pol p = new Pol();
        p.id = newId(r, ids);
        p.name = r.chance(80) ? "P" + vi + "-" + p.id + "-" + r.n(1000) : null;
        p.uuid = r.uuid();
        String any = "any";
        p.srcintf.add(r.chance(25) ? any : r.pick(v.ifaces));
        p.dstintf.add(r.chance(25) ? any : r.pick(v.ifaces));
        if (r.chance(8)) p.dstintf.add(r.pick(v.ifaces));
        List<String> pa = usableAddrs(m, v);
        p.srcaddr = some(r, pa, 3);
        p.dstaddr = some(r, pa, 3);
        p.service = some(r, usableSvcs(m, v), 2);
        boolean explicit = !m.supported || r.chance(30);
        p.action = explicit || r.chance(75) ? Lit.of(r.chance(60) ? "accept" : "deny") : null;
        p.status = explicit || r.chance(20) ? Lit.of("enable") : null;
        p.nat = explicit || r.chance(30) ? Lit.of(r.of("enable", "disable")) : null;
        p.srcNeg = explicit || r.chance(10) ? Lit.of("disable") : null;
        p.dstNeg = explicit || r.chance(10) ? Lit.of("disable") : null;
        p.svcNeg = explicit || r.chance(10) ? Lit.of("disable") : null;
        p.isdb = explicit || r.chance(10) ? Lit.of("disable") : null;
        p.isdbSrc = explicit || r.chance(10) ? Lit.of("disable") : null;
        p.ippool = explicit || r.chance(10) ? Lit.of("disable") : null;
        p.schedule = Lit.quoted("always");
        p.logtraffic = r.chance(50) ? r.of("all", "utm", "disable") : null;
        if (r.chance(40)) p.comment = comment(r, m.multilineComments);
        if (v.vip == null && r.chance(5)) p.matchVip = Lit.of(r.of("enable", "disable"));
        if (r.chance(30)) p.shuffleSeed = r.next() & 0xFFFFFFFFL;
        return p;
    }

    private static Pol genPol(Rng r, Model m, Vdom v, int vi, Set<String> ids, Opts o) {
        Pol p = cleanPol(r, m, v, vi, ids, false);
        if (!o.ensureClean && r.chance(40)) {
            List<Mut> feats = new ArrayList<>();
            for (Mut mu : MUTS) if (mu.feature) feats.add(mu);
            Mut mu = r.pick(feats);
            mu.fn.apply(new Ctx(r, m, v, vi, p));
        } else if (r.chance(8)) {
            p.status = Lit.of("disable");
        }
        return p;
    }

    // ------------------------------------------------------------------ rendering

    private static final class Out {
        final List<String> lines = new ArrayList<>();
        final List<Integer> depth = new ArrayList<>();
        int d;

        void add(String text, int delta) {
            d += delta;
            for (String part : text.split("\n", -1)) {
                lines.add(part);
                depth.add(d);
            }
        }
    }

    private static final class Rendered {
        final Out out = new Out();
        final Map<Pol, int[]> span = new LinkedHashMap<>();
        String nl = "\n";

        String text() {
            return String.join(nl, out.lines) + nl;
        }
    }

    private static void entry(Out out, String editLine, List<String> sets) {
        out.add(editLine, 1);
        for (String s : sets) out.add("    " + s, 0);
        out.add("next", -1);
    }

    private static Rendered render(Model m) {
        Rendered rd = new Rendered();
        Out out = rd.out;
        rd.nl = m.crlf ? "\r\n" : "\n";
        if (m.headerPresent) {
            out.add("#config-version=FGT60F-" + m.version + "-FW-build2573-240101:opmode=0:vdom=" + (m.multi ? 1 : 0)
                    + ":user=admin", 0);
        }
        if (m.multi) {
            out.add("config vdom", 1);
            for (Vdom v : m.vdoms) {
                out.add("edit " + v.name, 1);
                out.add("next", -1);
            }
            out.add("end", -1);
            out.add("config global", 1);
            out.add("config system interface", 1);
            for (Vdom v : m.vdoms) {
                for (int i = 0; i < v.ifaces.size(); i++) {
                    entry(out, "edit " + q(v.ifaces.get(i)),
                            List.of("set vdom " + q(v.name), "set ip 192.0.2." + (1 + i) + " 255.255.255.0"));
                }
            }
            out.add("end", -1);
            out.add("end", -1);
            if (!m.formB) out.add("config vdom", 1);
            for (Vdom v : m.vdoms) {
                if (m.formB) {
                    out.add("config vdom", 1);
                    out.add("edit " + v.name, 1);
                } else {
                    out.add("edit " + v.name, 1);
                }
                renderVdom(out, rd, m, v);
                if (m.formB) {
                    out.add("end", -2);
                } else {
                    out.add("next", -1);
                }
            }
            if (!m.formB) out.add("end", -1);
        } else {
            Vdom v = m.vdoms.get(0);
            out.add("config system interface", 1);
            for (int i = 0; i < v.ifaces.size(); i++) {
                entry(out, "edit " + q(v.ifaces.get(i)),
                        List.of("set vdom " + q(v.name), "set ip 192.0.2." + (1 + i) + " 255.255.255.0"));
            }
            out.add("end", -1);
            renderVdom(out, rd, m, v);
        }
        return rd;
    }

    private static void renderVdom(Out out, Rendered rd, Model m, Vdom v) {
        for (String sec : v.order) {
            switch (sec) {
                case "zone" -> {
                    if (v.zone != null) {
                        out.add("config system zone", 1);
                        entry(out, "edit " + q(v.zone), List.of("set interface " + q(v.ifaces.get(1))));
                        out.add("end", -1);
                    }
                }
                case "address" -> {
                    out.add("config firewall address", 1);
                    for (Addr a : v.addrs.values()) entry(out, "edit " + q(a.name), a.lines());
                    out.add("end", -1);
                }
                case "addrgrp" -> {
                    if (!v.grps.isEmpty()) {
                        out.add("config firewall addrgrp", 1);
                        for (Grp g : v.grps.values()) entry(out, "edit " + q(g.name), g.lines());
                        out.add("end", -1);
                    }
                }
                case "address6" -> {
                    if (!v.addr6.isEmpty()) {
                        out.add("config firewall address6", 1);
                        for (String n : v.addr6) entry(out, "edit " + q(n), List.of("set ip6 2001:db8::1/128"));
                        out.add("end", -1);
                    }
                }
                case "svc" -> {
                    out.add("config firewall service custom", 1);
                    for (Svc s : v.svcs.values()) entry(out, "edit " + q(s.name), s.lines());
                    out.add("end", -1);
                }
                case "svcgrp" -> {
                    if (!v.sgrps.isEmpty()) {
                        out.add("config firewall service group", 1);
                        for (Grp g : v.sgrps.values()) entry(out, "edit " + q(g.name), g.lines());
                        out.add("end", -1);
                    }
                }
                case "vip" -> {
                    if (v.vip != null) {
                        out.add("config firewall vip", 1);
                        entry(out, "edit " + q(v.vip), List.of("set extip 198.51.100.250", "set extintf " + q(v.ifaces.get(0)),
                                "set mappedip " + q("192.0.2.250")));
                        out.add("end", -1);
                    }
                }
                default -> {
                    out.add("config firewall policy", 1);
                    for (Pol p : v.pols) {
                        int start = out.lines.size();
                        out.add(p.editLine(), 1);
                        for (String s : p.lines()) out.add("    " + s, 0);
                        out.add("next", -1);
                        rd.span.put(p, new int[] {start, out.lines.size() - 1});
                    }
                    out.add("end", -1);
                }
            }
        }
    }

    // ------------------------------------------------------------------ mutations

    private interface Fn {
        boolean apply(Ctx c);
    }

    private static final class Ctx {
        final Rng r;
        final Model m;
        final Vdom v;
        final int vi;
        final Pol p;

        Ctx(Rng r, Model m, Vdom v, int vi, Pol p) {
            this.r = r;
            this.m = m;
            this.v = v;
            this.vi = vi;
            this.p = p;
        }

        List<List<String>> addrLists() {
            return List.of(p.srcaddr, p.dstaddr);
        }
    }

    private static final class Mut {
        final String name;
        final String family;
        final String row;
        final boolean feature;
        final boolean needsMulti;
        final Fn fn;

        Mut(String name, String family, String row, boolean feature, boolean needsMulti, Fn fn) {
            this.name = name;
            this.family = family;
            this.row = row;
            this.feature = feature;
            this.needsMulti = needsMulti;
            this.fn = fn;
        }
    }

    private static final List<Mut> MUTS = new ArrayList<>();

    private static void mut(String name, String family, String row, boolean feature, Fn fn) {
        MUTS.add(new Mut(name, family, row, feature, false, fn));
    }

    private static void collectAddr(Vdom v, String name, List<Addr> out, Set<String> seen) {
        if (!seen.add(name)) return;
        Addr a = v.addrs.get(name);
        if (a != null) {
            out.add(a);
            return;
        }
        Grp g = v.grps.get(name);
        if (g != null) for (String mem : g.members) collectAddr(v, mem, out, seen);
    }

    private static void collectSvc(Vdom v, String name, List<Svc> out, Set<String> seen) {
        if (!seen.add(name)) return;
        Svc s = v.svcs.get(name);
        if (s != null) {
            out.add(s);
            return;
        }
        Grp g = v.sgrps.get(name);
        if (g != null) for (String mem : g.members) collectSvc(v, mem, out, seen);
    }

    private static Addr leafAddr(Ctx c) {
        List<Addr> l = new ArrayList<>();
        Set<String> seen = new HashSet<>();
        for (String n : c.p.srcaddr) collectAddr(c.v, n, l, seen);
        for (String n : c.p.dstaddr) collectAddr(c.v, n, l, seen);
        l.removeIf(a -> a.name.equals("none"));
        return l.isEmpty() ? null : c.r.pick(l);
    }

    private static Svc leafSvc(Ctx c) {
        List<Svc> l = new ArrayList<>();
        Set<String> seen = new HashSet<>();
        for (String n : c.p.service) collectSvc(c.v, n, l, seen);
        return l.isEmpty() ? null : c.r.pick(l);
    }

    private static List<String> pickList(Ctx c, boolean includeService) {
        List<List<String>> ls = new ArrayList<>(c.addrLists());
        if (includeService) ls.add(c.p.service);
        List<List<String>> nonEmpty = new ArrayList<>();
        for (List<String> l : ls) if (!l.isEmpty()) nonEmpty.add(l);
        return nonEmpty.isEmpty() ? null : c.r.pick(nonEmpty);
    }

    private static String swapCase(String s) {
        StringBuilder sb = new StringBuilder();
        for (char ch : s.toCharArray()) {
            sb.append(Character.isUpperCase(ch) ? Character.toLowerCase(ch) : Character.toUpperCase(ch));
        }
        return sb.toString();
    }

    private static boolean refMut(Ctx c, java.util.function.Function<String, String> f) {
        List<String> l = pickList(c, true);
        if (l == null) return false;
        int i = c.r.n(l.size());
        String neu = f.apply(l.get(i));
        if (neu == null || neu.equals(l.get(i)) || c.v.defined(neu)) return false;
        l.set(i, neu);
        return true;
    }

    private static List<String> wrapGroup(Ctx c, boolean service) {
        List<String> l = service ? c.p.service : pickList(c, false);
        if (l == null || l.isEmpty()) return null;
        Grp g = new Grp();
        g.name = (service ? "SVG-M" : "GRP-M") + (c.v.groupSeq++);
        g.members.add(l.get(0));
        l.set(0, g.name);
        (service ? c.v.sgrps : c.v.grps).put(g.name, g);
        return l;
    }

    private static Lit enumBad(Rng r) {
        String s = r.of("yes", "Enable", "ENABLE", "1", "enabled", "true", "", "disable ");
        return s.contains(" ") ? Lit.quoted(s) : Lit.of(s);
    }

    static {
        mut("ACTION_LITERAL", "ACTION", "A0-FG-5 A0-FG-7", true, c -> {
            c.p.action = Lit.of(c.r.of("ipsec", "Accept", "ACCEPT", "Deny", "allow", "permit", "drop", "accept-all", NONCE + c.r.hex(4)));
            return true;
        });
        mut("ACTION_EMPTY", "ACTION", "A0-FG-5", false, c -> {
            c.p.action = c.r.chance(50) ? Lit.of("") : Lit.quoted("");
            return true;
        });
        mut("STATUS_LITERAL", "STATUS", "A0-FG-5", true, c -> {
            String s = c.r.of("enabled", "Enable", "ENABLE", "on", "true", "1", "disabled", "", "Disable");
            c.p.status = s.isEmpty() ? Lit.quoted("") : Lit.of(s);
            return true;
        });
        mut("STATUS_PADDED", "STATUS", "A0-FG-5", false, c -> {
            c.p.status = Lit.quoted(c.r.of("enable ", " enable", "disable "));
            return true;
        });
        mut("NEGATE_LITERAL", "ENUM", "A0-FG-4", false, c -> {
            Lit bad = enumBad(c.r);
            switch (c.r.n(3)) {
                case 0 -> c.p.srcNeg = bad;
                case 1 -> c.p.dstNeg = bad;
                default -> c.p.svcNeg = bad;
            }
            return true;
        });
        mut("NAT_LITERAL", "ENUM", "A0-FG-5 A0-FG-22", false, c -> {
            Lit bad = enumBad(c.r);
            if (c.r.chance(50)) c.p.nat = bad;
            else c.p.ippool = bad;
            return true;
        });
        mut("ISDB_LITERAL", "ENUM", "A0-FG-8", false, c -> {
            Lit bad = enumBad(c.r);
            if (c.r.chance(50)) c.p.isdb = bad;
            else c.p.isdbSrc = bad;
            return true;
        });
        mut("EXTRA_VALUE", "EXTRA", "A0-FG-5", false, c -> {
            switch (c.r.n(6)) {
                case 0 -> c.p.action = new Lit("accept", "deny", false);
                case 1 -> c.p.action = new Lit("deny", "accept", false);
                case 2 -> c.p.status = new Lit("enable", "disable", false);
                case 3 -> c.p.status = new Lit("disable", "enable", false);
                case 4 -> c.p.schedule = new Lit("always", "work-hours", true);
                default -> c.p.nat = new Lit("disable", "enable", false);
            }
            return true;
        });
        mut("SUBNET_INVALID", "ADDRESS", "A0-FG-23", false, c -> {
            Addr a = leafAddr(c);
            if (a == null) return false;
            a.kind = Kind.SUBNET;
            a.typeWritten = true;
            a.typeKnown = true;
            a.subnetWritten = true;
            a.subnetOk = false;
            a.subnetRhs = c.r.of("192.0.2.256 255.255.255.0", "192.0.2 255.255.255.0", "192.0.2.1.5 255.255.255.0",
                    "192.0.02.1 255.255.255.0", "192.0.2.0 255.0.255.0", "192.0.2.0 255.255.255.256", "192.0.2.0 255.255.255",
                    "192.0.2.0/33", "192.0.2.0/-1", "192.0.2.0/xx", "192.0.2.300/24", "192.0.2.0", "192.0.2.0 255.255.255.0 extra",
                    "abc 255.255.255.0", "192.0.2.0 0.0.0.255");
            return true;
        });
        mut("RANGE_INVALID", "ADDRESS", "A0-FG-23", false, c -> {
            Addr a = leafAddr(c);
            if (a == null) return false;
            a.kind = Kind.RANGE;
            a.startWritten = true;
            a.endWritten = true;
            a.rangeOk = false;
            switch (c.r.n(5)) {
                case 0 -> {
                    a.start = "198.51.100.90";
                    a.end = "198.51.100.10";
                }
                case 1 -> {
                    a.start = "198.51.100.300";
                    a.end = "198.51.100.310";
                }
                case 2 -> {
                    a.start = "198.51.100.10";
                    a.end = "198.51.100";
                }
                case 3 -> {
                    a.start = "198.51.100.10";
                    a.end = "";
                    a.endWritten = false;
                }
                default -> {
                    a.start = "";
                    a.startWritten = false;
                    a.end = "198.51.100.20";
                }
            }
            return true;
        });
        mut("ADDRESS_TYPE_UNKNOWN", "ADDRESS", "A0-FG-23 A0-FG-24", false, c -> {
            Addr a = leafAddr(c);
            if (a == null) return false;
            a.kind = Kind.SUBNET;
            a.subnetOk = true;
            a.typeWritten = true;
            a.typeKnown = false;
            a.typeLit = c.r.of("Ipmask", "IPMASK", "ip-mask", "bogus", "mac-x");
            if (!a.subnetWritten) {
                a.subnetWritten = true;
                a.ip = "192.0.2.0";
                a.prefix = 24;
                a.subnetRhs = "192.0.2.0 255.255.255.0";
            }
            return true;
        });
        mut("ADDRESS_KIND_UNSUPPORTED", "ADDRESS", "A0-FG-23", false, c -> {
            Addr a = leafAddr(c);
            if (a == null) return false;
            a.kind = c.r.of(Kind.FQDN, Kind.GEO, Kind.WILDCARD);
            return true;
        });
        mut("SERVICE_PORT_INVALID", "SERVICE", "A0-FG-26", false, c -> {
            Svc s = leafSvc(c);
            if (s == null) return false;
            s.kind = SK.TCPUDP;
            s.protoWritten = true;
            s.srcPort = false;
            s.portsOk = false;
            String bad = c.r.of("http", "80-", "-80", "65536", "99999", "70000-80", "90-80", "80:", "1-2-3", "0x50", "80;", "+80",
                    "٨٠", "80,443", "1:2:3");
            if (c.r.chance(50)) {
                s.tcp = new ArrayList<>(List.of("443", bad));
            } else {
                s.udp = new ArrayList<>(List.of(bad));
            }
            return true;
        });
        mut("SERVICE_PROTOCOL_UNSUPPORTED", "SERVICE", "A0-FG-26", false, c -> {
            Svc s = leafSvc(c);
            if (s == null) return false;
            s.tcp = new ArrayList<>();
            s.udp = new ArrayList<>();
            switch (c.r.n(3)) {
                case 0 -> {
                    s.kind = SK.UNKNOWN_PROTO;
                    s.protoLit = c.r.of("FOO", "tcp", "Icmp", "HTTP");
                }
                case 1 -> {
                    s.kind = SK.IPPROTO;
                    s.protoNum = c.r.chance(50) ? "47" : null;
                }
                default -> {
                    s.kind = SK.SCTP;
                    s.protoWritten = c.r.chance(50);
                }
            }
            return true;
        });
        mut("SERVICE_SOURCE_PORT", "SERVICE", "A0-FG-26", false, c -> {
            Svc s = leafSvc(c);
            if (s == null) return false;
            s.kind = SK.TCPUDP;
            s.protoWritten = true;
            s.portsOk = true;
            s.srcPort = true;
            s.tcp = new ArrayList<>(List.of("443:1024-65535"));
            s.udp = new ArrayList<>();
            return true;
        });
        mut("REF_UNDEFINED", "REFERENCE", "A0-FG-25 A0-FG-27", true,
                c -> refMut(c, n -> c.r.of("NOPE-" + c.r.hex(4).toUpperCase(), "ALL", "HTTPS", "gone")));
        mut("REF_CASE", "REFERENCE", "A0-FG-25 A0-FG-27", false, c -> refMut(c, FortiGateConfigFailClosedOracleTest::swapCase));
        mut("REF_PREFIX", "REFERENCE", "A0-FG-25 A0-FG-27", false, c -> refMut(c, n -> n.length() > 2 ? n.substring(0, n.length() - 1) : null));
        mut("REF_EXTENDED", "REFERENCE", "A0-FG-25 A0-FG-27", false, c -> refMut(c, n -> n + "X"));
        mut("REF_TRAILING_SPACE", "REFERENCE", "A0-FG-25 A0-FG-27", false, c -> refMut(c, n -> n + " "));
        mut("REF_EMPTY", "REFERENCE", "A0-FG-25 A0-FG-27", false, c -> refMut(c, n -> ""));
        mut("REF_NONE", "REFERENCE", "A0-FG-25", true, c -> {
            List<String> l = pickList(c, false);
            if (l == null) return false;
            if (!c.v.addrs.containsKey("none") && c.r.chance(60)) {
                Addr none = subnet(c.r, "none", true);
                none.prefix = 32;
                none.ip = "0.0.0.0";
                none.subnetRhs = "0.0.0.0 255.255.255.255";
                c.v.addrs.put("none", none);
            }
            l.set(c.r.n(l.size()), "none");
            return true;
        });
        MUTS.add(new Mut("REF_CROSS_VDOM", "REFERENCE", "A0-FG-15", false, true, c -> {
            List<String> l = pickList(c, false);
            if (l == null) return false;
            int other = c.vi == 0 ? 1 : 0;
            l.set(c.r.n(l.size()), "V" + other + "-ONLY-1");
            return true;
        }));
        mut("GROUP_SELF_CYCLE", "GROUP", "A0-FG-25", false, c -> {
            List<String> l = wrapGroup(c, false);
            if (l == null) return false;
            Grp g = c.v.grps.get(l.get(0));
            g.members.add(g.name);
            return true;
        });
        mut("GROUP_CYCLE_TWO", "GROUP", "A0-FG-25", false, c -> {
            List<String> l = wrapGroup(c, false);
            if (l == null) return false;
            Grp g = c.v.grps.get(l.get(0));
            Grp g2 = new Grp();
            g2.name = "GRP-M" + (c.v.groupSeq++);
            g2.members.add(g.name);
            g.members.add(g2.name);
            c.v.grps.put(g2.name, g2);
            return true;
        });
        mut("GROUP_EMPTY", "GROUP", "A0-FG-25", false, c -> {
            List<String> l = wrapGroup(c, false);
            if (l == null) return false;
            c.v.grps.get(l.get(0)).members.clear();
            return true;
        });
        mut("GROUP_EXCLUDE", "GROUP", "A0-FG-25", false, c -> {
            List<String> l = wrapGroup(c, false);
            if (l == null) return false;
            c.v.grps.get(l.get(0)).exclude = true;
            return true;
        });
        mut("GROUP_MEMBER_UNDEFINED", "GROUP", "A0-FG-25", false, c -> {
            List<String> l = wrapGroup(c, false);
            if (l == null) return false;
            c.v.grps.get(l.get(0)).members.add("NOPE-" + c.r.hex(3).toUpperCase());
            return true;
        });
        mut("SVCGROUP_SELF_CYCLE", "GROUP", "A0-FG-27", false, c -> {
            List<String> l = wrapGroup(c, true);
            if (l == null) return false;
            Grp g = c.v.sgrps.get(l.get(0));
            g.members.add(g.name);
            return true;
        });
        mut("SVCGROUP_EMPTY", "GROUP", "A0-FG-27", false, c -> {
            List<String> l = wrapGroup(c, true);
            if (l == null) return false;
            c.v.sgrps.get(l.get(0)).members.clear();
            return true;
        });
        mut("SVCGROUP_MEMBER_UNDEFINED", "GROUP", "A0-FG-27", false, c -> {
            List<String> l = wrapGroup(c, true);
            if (l == null) return false;
            c.v.sgrps.get(l.get(0)).members.add("NOPE-" + c.r.hex(3).toUpperCase());
            return true;
        });
        mut("POLICY_ID_MISSING", "IDENTITY", "A0-FG-1 design-11", false, c -> {
            if (c.r.chance(50)) c.p.idBare = true;
            else c.p.idEmptyQuoted = true;
            return true;
        });
        mut("KEY_REMOVED", "REMOVED", "A0-FG-5 A0-FG-9 section-4.3", false, c -> {
            switch (c.r.n(6)) {
                case 0 -> c.p.srcintf.clear();
                case 1 -> c.p.dstintf.clear();
                case 2 -> c.p.srcaddr.clear();
                case 3 -> c.p.dstaddr.clear();
                case 4 -> c.p.service.clear();
                default -> c.p.schedule = null;
            }
            return true;
        });
        mut("IDENTITY_USERS", "CRITERIA", "A0-FG-12", true, c -> {
            c.p.users.add("USR-" + c.r.hex(3));
            return true;
        });
        mut("IDENTITY_GROUPS", "CRITERIA", "A0-FG-12", true, c -> {
            c.p.groups.add("GRP-AD-" + c.r.hex(3));
            return true;
        });
        mut("IDENTITY_FSSO", "CRITERIA", "A0-FG-12", true, c -> {
            c.p.fsso.add("FSSO-" + c.r.hex(3));
            return true;
        });
        mut("SCHEDULE_OTHER", "CRITERIA", "A0-FG-5", true, c -> {
            c.p.schedule = Lit.quoted(c.r.of("work-hours", "Always", "ALWAYS", "always "));
            return true;
        });
        mut("VPN_TUNNEL", "CRITERIA", "A0-FG-5 design-11", true, c -> {
            c.p.vpn = Lit.quoted("TUN-" + c.r.hex(3));
            return true;
        });
        mut("ISDB_DST", "CRITERIA", "A0-FG-8", true, c -> {
            c.p.isdb = Lit.of("enable");
            if (c.r.chance(60)) c.p.isdbNames.add("Google-Web");
            return true;
        });
        mut("ISDB_SRC", "CRITERIA", "A0-FG-8", true, c -> {
            c.p.isdbSrc = Lit.of("enable");
            return true;
        });
        mut("APPLICATION_LIST", "CRITERIA", "design-11", true, c -> {
            c.p.appList = Lit.quoted("APPLIST-" + c.r.hex(3));
            return true;
        });
        mut("APPLICATION_CRITERIA", "CRITERIA", "design-11", true, c -> {
            switch (c.r.n(4)) {
                case 0 -> c.p.applications.add(String.valueOf(1000 + c.r.n(9000)));
                case 1 -> c.p.appCategories.add(String.valueOf(1 + c.r.n(40)));
                case 2 -> c.p.appGroups.add("APPGRP-" + c.r.hex(3));
                default -> c.p.urlCategories.add(String.valueOf(1 + c.r.n(90)));
            }
            return true;
        });
        mut("ZONE_PLACEMENT", "CRITERIA", "A0-FG-9 design-11", true, c -> {
            c.v.zone = "ZONE-A";
            if (c.r.chance(50)) c.p.srcintf.set(0, c.v.zone);
            else c.p.dstintf.set(0, c.v.zone);
            return true;
        });
        mut("IPV6_ONLY", "CRITERIA", "A0-FG-16", true, c -> {
            if (c.r.chance(50)) {
                c.p.srcaddr.clear();
                c.p.srcaddr6.add(c.r.chance(70) ? "V6-1" : "V6-NOT-DEFINED");
            } else {
                c.p.dstaddr.clear();
                c.p.dstaddr6.add(c.r.chance(70) ? "V6-1" : "V6-NOT-DEFINED");
            }
            if (!c.v.addr6.contains("V6-1")) c.v.addr6.add("V6-1");
            return true;
        });
        mut("IPV6_MIXED", "CRITERIA", "A0-FG-16", true, c -> {
            c.p.dstaddr6.add("V6-1");
            if (!c.v.addr6.contains("V6-1")) c.v.addr6.add("V6-1");
            return true;
        });
        mut("NEGATE_ON", "CRITERIA", "A0-FG-4", true, c -> {
            switch (c.r.n(3)) {
                case 0 -> c.p.srcNeg = Lit.of("enable");
                case 1 -> c.p.dstNeg = Lit.of("enable");
                default -> c.p.svcNeg = Lit.of("enable");
            }
            return true;
        });
        mut("VIP_DESTINATION", "CRITERIA", "A0-FG-18 A0-FG-19", true, c -> {
            c.v.vip = "VIP-1";
            c.p.dstaddr.set(c.r.n(c.p.dstaddr.size()), c.v.vip);
            return true;
        });
        mut("MATCH_VIP_WITH_VIP", "CRITERIA", "A0-FG-20", true, c -> {
            c.v.vip = "VIP-1";
            if (c.r.chance(50)) c.p.matchVip = Lit.of(c.r.of("enable", "disable"));
            else c.p.matchVipOnly = Lit.of("enable");
            return true;
        });
        MUTS.add(new Mut("VERSION_UNPROVEN", "VERSION", "A0-FG-5 A0-FG-6 section-4.3", false, false, c -> {
            if (!c.m.supported) return false;
            if (c.m.classify(c.v, c.p) != Cls.DECIDED) return false;
            String[] v = VERSIONS[3 + c.r.n(VERSIONS.length - 3)];
            c.m.setVersion(v[0], false);
            return true;
        }));
        MUTS.add(new Mut("VERSION_ABSENT", "VERSION", "A0-FG-5 A0-FG-6 section-4.3", false, false, c -> {
            if (!c.m.supported) return false;
            c.m.headerPresent = false;
            c.m.hint = c.r.chance(50) ? null : c.r.of("garbage", "FortiOS", "7", "v7.", "7.");
            c.m.setVersion("0", false);
            return true;
        }));
    }

    /** Every mutation once; a family with fewer than three kinds twice more, so each family reaches its floor. */
    private static final List<Mut> ROTATION = new ArrayList<>();

    static {
        Map<String, Integer> kinds = new TreeMap<>();
        for (Mut mu : MUTS) kinds.merge(mu.family, 1, Integer::sum);
        for (int round = 0; round < 3; round++) {
            for (Mut mu : MUTS) {
                if (round == 0 || kinds.get(mu.family) < 3) ROTATION.add(mu);
            }
        }
    }

    /** Whether a clean policy of {@code v} relies on at least one settings default (so a version change reaches it). */
    private static boolean reliesOnDefault(Pol p) {
        return p.action == null || p.status == null || p.nat == null || p.srcNeg == null || p.dstNeg == null
                || p.svcNeg == null || p.isdb == null || p.isdbSrc == null || p.ippool == null;
    }

    // ------------------------------------------------------------------ what the snapshot says (decided or not)

    private record View(Cls cls, String why, Set<String> src, Set<String> dst, Set<String> svc) {
    }

    private static boolean hasVip(PolicySnapshot s) {
        return s.sections().stream().anyMatch(x -> "FGT VIP".equals(x.name()));
    }

    private static Set<String> zoneNames(PolicySnapshot s) {
        Set<String> z = new HashSet<>();
        for (PolicyObject o : s.objects().values()) {
            if (o.type().equals("zone") || o.type().equals("sdwan-zone")) z.add(o.name());
        }
        return z;
    }

    private static final Set<String> ADDRESS_TYPES = Set.of("address", "host", "network", "address-range");

    /** The leaf values a cell reference resolves to through RESOLVED objects only; {@code null} when it does not. */
    private static Set<String> expand(Map<String, PolicyObject> objs, String id, boolean service, Set<String> path) {
        PolicyObject o = objs.get(id);
        if (o == null || !o.status().equals("RESOLVED")) return null;
        if (o.type().equals("any")) return new TreeSet<>(Set.of("ANY"));
        if (o.type().equals(service ? "service-group" : "address-group")) {
            if (o.members().isEmpty() || !o.values().isEmpty() || !path.add(id)) return null;
            Set<String> out = new TreeSet<>();
            for (String mem : o.members()) {
                Set<String> sub = expand(objs, mem, service, path);
                if (sub == null) return null;
                out.addAll(sub);
            }
            path.remove(id);
            return out;
        }
        if (!o.members().isEmpty() || o.values().isEmpty()) return null;
        Set<String> out = new TreeSet<>();
        for (String val : o.values()) {
            boolean ok = service
                    ? o.type().equals("service") && (val.startsWith("protocol/tcp/port: ") || val.startsWith("protocol/udp/port: "))
                    : ADDRESS_TYPES.contains(o.type()) && (val.startsWith("ip-netmask: ") || val.startsWith("ip-range: "));
            if (!ok) return null;
            out.add(val);
        }
        return out;
    }

    private static Set<String> expandCell(PolicySnapshot s, PolicySnapshot.Cell cell, boolean service) {
        if (cell.negated() || cell.refs().isEmpty()) return null;
        Set<String> out = new TreeSet<>();
        for (String id : cell.refs()) {
            Set<String> sub = expand(s.objects(), id, service, new HashSet<>());
            if (sub == null) return null;
            out.addAll(sub);
        }
        return out;
    }

    private static View view(PolicySnapshot s, Rule r) {
        if (Boolean.FALSE.equals(r.enabled())) return new View(Cls.SKIPPED, "disabled", null, null, null);
        if (r.enabled() == null) return new View(Cls.UNDECIDED, "enabled state unknown", null, null, null);
        if (!(r.action().equals("accept") || r.action().equals("deny"))) {
            return new View(Cls.UNDECIDED, "action " + r.action(), null, null, null);
        }
        boolean vip = hasVip(s);
        for (String key : r.extras().keySet()) {
            boolean inert = Set.of("from", "to", "source-translation-type", "translated-source").contains(key)
                    || (!vip && (key.equals("fgt-match-vip") || key.equals("fgt-match-vip-only")));
            if (!inert) return new View(Cls.UNDECIDED, "extra " + key, null, null, null);
        }
        List<String> from = r.extras().getOrDefault("from", List.of());
        List<String> to = r.extras().getOrDefault("to", List.of());
        if (from.isEmpty() || to.isEmpty()) return new View(Cls.UNDECIDED, "placement missing", null, null, null);
        Set<String> zones = zoneNames(s);
        for (String x : from) if (zones.contains(x)) return new View(Cls.UNDECIDED, "zone placement", null, null, null);
        for (String x : to) if (zones.contains(x)) return new View(Cls.UNDECIDED, "zone placement", null, null, null);
        if (!r.application().refs().isEmpty() || r.application().negated()) {
            return new View(Cls.UNDECIDED, "application cell", null, null, null);
        }
        Set<String> src = expandCell(s, r.source(), false);
        Set<String> dst = expandCell(s, r.destination(), false);
        Set<String> svc = expandCell(s, r.service(), true);
        if (src == null || dst == null || svc == null) {
            return new View(Cls.UNDECIDED, "cell " + (src == null ? "source " : "") + (dst == null ? "destination " : "")
                    + (svc == null ? "service" : ""), null, null, null);
        }
        return new View(Cls.DECIDED, "", src, dst, svc);
    }

    // ------------------------------------------------------------------ checking

    private static final class Stats {
        final Map<String, Integer> m = new TreeMap<>();

        void inc(String k) {
            m.merge(k, 1, Integer::sum);
        }

        int get(String k) {
            return m.getOrDefault(k, 0);
        }
    }

    private static final class Parsed {
        FortiGatePolicyConfig cfg;
        List<PolicySnapshot> snaps;
    }

    private static Parsed parseAndMap(Model m, String text, String where) {
        Parsed p = new Parsed();
        try {
            p.cfg = FortiGateConfigPolicyParser.parse(text, m.hint);
            p.snaps = FortiGatePolicyMapper.map(DEVICE_ID, DEVICE_NAME, "2026-11-29T00:00:00Z", "cas-fgt-oracle", p.cfg);
        } catch (RuntimeException e) {
            throw new AssertionError(where + ": the reader or mapper threw " + e + "\n--- text ---\n" + text, e);
        }
        return p;
    }

    private static Section policySection(PolicySnapshot s) {
        for (Section sec : s.sections()) if (sec.source().equals("FGT firewall policy")) return sec;
        throw new AssertionError("no FGT firewall policy section");
    }

    private static String entryText(Rendered rd, Pol p) {
        int[] sp = rd.span.get(p);
        return sp == null ? "(no span)" : String.join("\n", rd.out.lines.subList(sp[0], sp[1] + 1));
    }

    /**
     * Checks every policy of {@code m} against the snapshot of {@code text}. {@code target} (nullable) is the policy a
     * mutation was applied to; {@code fam} names the mutation family for the counters.
     */
    private static void check(Model m, Rendered rd, String where, Pol target, String fam, Stats st) {
        String text = rd.text();
        Parsed pm = parseAndMap(m, text, where);
        FortiGatePolicyConfig.Counters ctr = pm.cfg.counters();
        if (ctr.unbalancedBlocks() != 0) {
            fail(where + ": unbalancedBlocks=" + ctr.unbalancedBlocks() + " on a well-formed configuration\n" + text);
        }
        assertEquals(rd.out.lines.size(), ctr.totalLines(), where + ": totalLines");
        assertEquals(m.vdoms.size(), pm.snaps.size(), where + ": one snapshot per VDOM\n" + text);
        int polTotal = 0;
        int bare = 0;
        for (int vi = 0; vi < m.vdoms.size(); vi++) {
            Vdom v = m.vdoms.get(vi);
            PolicySnapshot s = pm.snaps.get(vi);
            assertEquals(v.name, s.metadata().containerName(), where + ": VDOM order");
            if (!s.failures().isEmpty() && m.supported) {
                fail(where + ": unexpected collection failure " + s.failures() + " on a supported version");
            }
            if (!m.supported) {
                assertTrue(s.failures().stream().anyMatch(f -> f.reason().equals("FGT_DEFAULTS_UNPROVEN")),
                        where + ": a version without a defaults table must say FGT_DEFAULTS_UNPROVEN");
            }
            for (PolicyObject o : s.objects().values()) {
                for (int other = 0; other < m.vdoms.size(); other++) {
                    if (other != vi && o.name().equals("V" + other + "-ONLY-1") && !o.status().equals("UNRESOLVED")) {
                        fail(where + ": object of VDOM " + other + " is resolved in VDOM " + vi);
                    }
                }
            }
            List<Rule> rules = policySection(s).rules();
            assertEquals(v.pols.size(), rules.size(), where + ": policies of " + v.name + " (printed order, none lost)\n" + text);
            for (int j = 0; j < v.pols.size(); j++) {
                Pol p = v.pols.get(j);
                Rule r = rules.get(j);
                polTotal++;
                if (p.idBare || p.idEmptyQuoted) bare++;
                String ctx = where + " policy#" + (j + 1) + " of " + v.name + "\n" + entryText(rd, p);
                assertEquals(j + 1, r.number(), ctx + "\nposition");
                assertEquals(p.name != null ? p.name : (p.idBare || p.idEmptyQuoted ? "" : p.id), r.name(), ctx + "\nname");
                assertEquals(p.uuid, r.uuid(), ctx + "\nuuid");
                String wantComment = p.comment == null ? "" : p.comment;
                assertEquals(wantComment, r.comment(), ctx + "\ncomment text must round-trip and never act as structure");
                Cls want = m.classify(v, p);
                View got = view(s, r);
                if (p == target && want != Cls.UNDECIDED) {
                    fail(ctx + "\ngenerator self-check: the mutation did not make its target undecided in the model");
                }
                st.inc("class:" + got.cls());
                st.inc("model:" + want);
                if (want != Cls.UNASSERTED && want != got.cls()) {
                    fail(ctx + "\nexpected " + want + " but the snapshot reads " + got.cls() + " (" + got.why()
                            + "); extras=" + r.extras() + " action=" + r.action() + " enabled=" + r.enabled());
                }
                if (p == target && got.cls() == Cls.UNDECIDED) {
                    st.inc("undecided:" + fam);
                }
                if (got.cls() == Cls.DECIDED) {
                    assertEquals(m.expectedAction(p), r.action(), ctx + "\naction");
                    assertEquals(p.srcintf, r.extras().get("from"), ctx + "\nfrom");
                    assertEquals(p.dstintf, r.extras().get("to"), ctx + "\nto");
                    Set<String> es = new TreeSet<>();
                    Set<String> ed = new TreeSet<>();
                    Set<String> ev = new TreeSet<>();
                    for (String n : p.srcaddr) m.addrLeaves(v, n, es);
                    for (String n : p.dstaddr) m.addrLeaves(v, n, ed);
                    for (String n : p.service) m.svcLeaves(v, n, ev);
                    assertEquals(es, got.src(), ctx + "\nsource cell must resolve to exactly the written objects");
                    assertEquals(ed, got.dst(), ctx + "\ndestination cell must resolve to exactly the written objects");
                    assertEquals(ev, got.svc(), ctx + "\nservice cell must resolve to exactly the written objects");
                }
            }
        }
        assertEquals(polTotal - bare, ctr.parsedPolicies(), where + ": parsedPolicies");
        assertEquals(bare, ctr.unparsedPolicies(), where + ": unparsedPolicies");
    }

    private static String where(long seed, int idx, String what) {
        return "seed=" + seed + " index=" + idx + " " + what;
    }

    // ------------------------------------------------------------------ tests

    @Test
    void roundTripOfWhatTheContractDecides() {
        Stats st = new Stats();
        for (long seed : SEEDS) {
            for (int i = 0; i < PER_SEED; i++) {
                Rng r = new Rng(seed * 1_000_003L + i);
                Opts o = new Opts();
                Model m = gen(r, o);
                Rendered rd = render(m);
                st.inc(m.supported ? "config:supported" : "config:unsupported-version");
                if (m.multi) st.inc("config:multi-vdom");
                if (m.crlf) st.inc("config:crlf");
                check(m, rd, where(seed, i, "round trip"), null, "", st);
            }
        }
        System.out.println("ORACLE round trip: " + st.m);
        assertTrue(st.get("class:DECIDED") >= 100, "decided policies " + st.get("class:DECIDED"));
        assertTrue(st.get("class:UNDECIDED") >= 100, "undecided policies " + st.get("class:UNDECIDED"));
        assertTrue(st.get("class:SKIPPED") >= 20, "skipped (disabled) policies " + st.get("class:SKIPPED"));
        assertTrue(st.get("config:multi-vdom") >= 100 && st.get("config:unsupported-version") >= 50, "config mix " + st.m);
    }

    @Test
    void everyMutationFailsClosed() {
        Stats st = new Stats();
        int cfg = 0;
        for (long seed : SEEDS) {
            for (int i = 0; i < PER_SEED; i++, cfg++) {
                Rng r = new Rng(seed * 7_000_003L + i);
                Mut mu = ROTATION.get(cfg % ROTATION.size());
                Opts o = new Opts();
                o.ensureClean = true;
                if (mu.needsMulti) o.multi = true;
                // a version change reaches a policy only through a settings default it relied on
                if (mu.name.startsWith("VERSION")) o.forceSupported = true;
                Model m = gen(r, o);
                int vi = r.n(m.vdoms.size());
                Vdom v = m.vdoms.get(vi);
                List<Pol> clean = new ArrayList<>();
                for (Pol p : v.pols) {
                    if (m.classify(v, p) == Cls.DECIDED && (!mu.name.startsWith("VERSION") || reliesOnDefault(p))) clean.add(p);
                }
                if (clean.isEmpty()) {
                    st.inc("not-applicable:" + mu.name);
                    continue;
                }
                Pol target = r.pick(clean);
                if (!mu.fn.apply(new Ctx(r, m, v, vi, target))) {
                    st.inc("not-applicable:" + mu.name);
                    continue;
                }
                st.inc("applied:" + mu.name);
                st.inc("family-applied:" + mu.family);
                Rendered rd = render(m);
                check(m, rd, where(seed, i, "mutation " + mu.name + " (" + mu.row + ")"), target, mu.family, st);
            }
        }
        System.out.println("ORACLE mutations: " + st.m);
        Set<String> families = new TreeSet<>();
        for (Mut mu : MUTS) {
            families.add(mu.family);
            assertTrue(st.get("applied:" + mu.name) >= 10, mu.name + " applied only " + st.get("applied:" + mu.name) + "x");
        }
        for (String fam : families) {
            assertTrue(st.get("undecided:" + fam) >= 20, "family " + fam + " produced only " + st.get("undecided:" + fam)
                    + " undecided policies");
        }
    }

    @Test
    void extraValueOnAScalarKeyIsNeverTakenForItsFirstValue() {
        // regression for the defect this oracle found: the reader kept the first value of `set action accept deny`
        String text = baseConfig("set action accept deny", "set status enable disable");
        Parsed pm = parseAndMap(new Model(), text, "regression");
        Rule r = policySection(pm.snaps.get(0)).rules().get(0);
        assertEquals("UNKNOWN", r.action(), "action with two values must be UNKNOWN, not its first value");
        assertEquals(null, r.enabled(), "status with two values must be unknown, not its first value");
        text = baseConfig("set action accept", "set status disable enable");
        r = policySection(parseAndMap(new Model(), text, "regression").snaps.get(0)).rules().get(0);
        assertEquals(null, r.enabled(), "a disabled-looking first value must not skip the policy");
    }

    private static String policy(String id, String src, String... lines) {
        List<String> l = new ArrayList<>(List.of(
                "    edit " + id,
                "        set srcintf \"port1\"",
                "        set dstintf \"port2\"",
                "        set srcaddr \"" + src + "\"",
                "        set dstaddr \"H1\"",
                "        set service \"S1\"",
                "        set schedule \"always\""));
        for (String x : lines) l.add("        " + x);
        l.add("    next");
        return String.join("\n", l);
    }

    private static String cfg(String extraObjects, String... policies) {
        return String.join("\n",
                "#config-version=FGT60F-7.4.5-FW-build2573-240101:opmode=0:vdom=0:user=admin",
                "config firewall address",
                "    edit \"H1\"",
                "        set subnet 192.0.2.1 255.255.255.255",
                "    next",
                "end",
                "config firewall service custom",
                "    edit \"S1\"",
                "        set tcp-portrange 80",
                "    next",
                "end",
                extraObjects,
                "config firewall policy",
                String.join("\n", policies),
                "end", "");
    }

    private static String baseConfig(String actionLine, String statusLine) {
        return cfg("", policy("1", "H1", actionLine, statusLine));
    }

    @Test
    void truncationNeverDeliversACutPolicy() {
        Stats st = new Stats();
        int cuts = 0;
        for (long seed : SEEDS) {
            for (int i = 0; i < PER_SEED; i += 2) {
                Rng r = new Rng(seed * 13_000_003L + i);
                Opts o = new Opts();
                o.ensureClean = true;
                o.forceSupported = r.chance(70);
                Model m = gen(r, o);
                for (Vdom vd : m.vdoms) {
                    vd.order.remove("policy");
                    vd.order.add("policy");
                }
                Rendered rd = render(m);
                int n = rd.out.lines.size();
                for (int c = 0; c < 8; c++) {
                    int k = c == 0 ? n : r.n(n + 1);
                    cuts++;
                    String text = String.join(rd.nl, rd.out.lines.subList(0, k));
                    if (k > 0) text += rd.nl;
                    String where = where(seed, i, "truncated after line " + k + " of " + n);
                    Parsed pm = parseAndMap(m, text, where);
                    int depth = k == 0 ? 0 : rd.out.depth.get(k - 1);
                    boolean unbalanced = pm.cfg.counters().unbalancedBlocks() > 0;
                    if (unbalanced != (depth > 0)) {
                        fail(where + ": open blocks after the cut=" + depth + " but unbalancedBlocks="
                                + pm.cfg.counters().unbalancedBlocks() + "\n" + text);
                    }
                    st.inc(unbalanced ? "cut:open" : "cut:closed");
                    for (Vdom vd : m.vdoms) {
                        int complete = 0;
                        for (Pol p : vd.pols) {
                            if (rd.span.get(p)[1] < k) complete++;
                        }
                        PolicySnapshot snap = null;
                        for (PolicySnapshot s : pm.snaps) if (s.metadata().containerName().equals(vd.name)) snap = s;
                        List<Rule> rules = snap == null ? List.of() : policySection(snap).rules();
                        if (rules.size() != complete) {
                            fail(where + ": " + vd.name + " delivered " + rules.size() + " policies, " + complete
                                    + " are complete in the kept text\n" + text);
                        }
                        for (int j = 0; j < rules.size(); j++) {
                            Cls want = m.classify(vd, vd.pols.get(j));
                            Cls got = view(snap, rules.get(j)).cls();
                            if (want != Cls.UNASSERTED && want != got) {
                                fail(where + ": policy#" + (j + 1) + " expected " + want + " read " + got + "\n"
                                        + entryText(rd, vd.pols.get(j)));
                            }
                            st.inc("delivered");
                        }
                    }
                }
            }
        }
        System.out.println("ORACLE truncation: cuts=" + cuts + " " + st.m);
        assertTrue(st.get("cut:open") >= 200 && st.get("cut:closed") >= 20 && st.get("delivered") >= 100, "non-vacuity " + st.m);
    }

    /** The structural damages: a lost `next`, a lost `edit`, a repeated `next`, an unbalanced quote. */
    @Test
    void structuralDamageIsCountedAndNeverBecomesAnotherPolicy() {
        Stats st = new Stats();
        String[] kinds = {"MISSING_NEXT", "MISSING_EDIT", "DUPLICATE_NEXT", "UNBALANCED_QUOTE"};
        int cfg = 0;
        for (long seed : SEEDS) {
            for (int i = 0; i < PER_SEED; i += 2, cfg++) {
                Rng r = new Rng(seed * 17_000_003L + i);
                Opts o = new Opts();
                o.ensureClean = true;
                o.forceSupported = true;
                o.multilineComments = false;
                Model m = gen(r, o);
                for (Vdom vd : m.vdoms) {
                    vd.order.remove("policy");
                    vd.order.add("policy");
                }
                Rendered rd = render(m);
                String kind = kinds[cfg % kinds.length];
                int vi = r.n(m.vdoms.size());
                Vdom v = m.vdoms.get(vi);
                if (v.pols.isEmpty()) continue;
                int pj = r.n(v.pols.size());
                Pol target = v.pols.get(pj);
                int[] sp = rd.span.get(target);
                List<String> lines = new ArrayList<>(rd.out.lines);
                switch (kind) {
                    case "MISSING_NEXT" -> lines.remove(sp[1]);
                    case "MISSING_EDIT" -> lines.remove(sp[0]);
                    case "DUPLICATE_NEXT" -> lines.add(sp[1] + 1, "next");
                    default -> {
                        int at = -1;
                        for (int k = sp[0] + 1; k < sp[1]; k++) if (lines.get(k).contains("\"")) at = k;
                        if (at < 0) continue;
                        String l = lines.get(at);
                        int cut = l.lastIndexOf('"');
                        lines.set(at, l.substring(0, cut) + l.substring(cut + 1));
                    }
                }
                String text = String.join(rd.nl, lines) + rd.nl;
                String where = where(seed, i, "structural " + kind + " on policy#" + (pj + 1) + " of " + v.name);
                Parsed pm = parseAndMap(m, text, where);
                st.inc("applied:" + kind);
                if (pm.cfg.counters().unbalancedBlocks() == 0) {
                    fail(where + ": damaged structure but unbalancedBlocks=0\n" + entryText(rd, target) + "\n---\n" + text);
                }
                for (int vk = 0; vk < m.vdoms.size(); vk++) {
                    Vdom vd = m.vdoms.get(vk);
                    PolicySnapshot snap = null;
                    for (PolicySnapshot s : pm.snaps) if (s.metadata().containerName().equals(vd.name)) snap = s;
                    List<Rule> rules = snap == null ? List.of() : policySection(snap).rules();
                    if (rules.size() > vd.pols.size()) {
                        fail(where + ": " + vd.name + " delivered more policies than were written\n" + text);
                    }
                    for (int j = 0; j < rules.size(); j++) {
                        Pol p = vd.pols.get(j);
                        Rule rule = rules.get(j);
                        String wantName = p.name != null ? p.name : p.id;
                        if (!wantName.equals(rule.name()) || !java.util.Objects.equals(p.uuid, rule.uuid())) {
                            fail(where + ": delivered policy#" + (j + 1) + " of " + vd.name + " is not the written policy#"
                                    + (j + 1) + " (lost or shifted)\n" + entryText(rd, p));
                        }
                        Cls want = m.classify(vd, p);
                        Cls got = view(snap, rule).cls();
                        if (want != Cls.UNASSERTED && want != got) {
                            fail(where + ": policy#" + (j + 1) + " of " + vd.name + " expected " + want + " read " + got
                                    + " (hybrid of two entries?)\n" + entryText(rd, p));
                        }
                    }
                    if (vd == v && (kind.equals("MISSING_EDIT") || kind.equals("UNBALANCED_QUOTE")) && rules.size() > pj) {
                        fail(where + ": the damaged policy was delivered\n" + entryText(rd, target));
                    }
                    st.inc(rules.size() < vd.pols.size() ? "vdom:lost-policies-counted" : "vdom:complete");
                }
            }
        }
        System.out.println("ORACLE structural damage: " + st.m);
        for (String k : kinds) assertTrue(st.get("applied:" + k) >= 20, k + " applied " + st.get("applied:" + k));
        assertTrue(st.get("vdom:lost-policies-counted") >= 50, "non-vacuity " + st.m);
    }

    @Test
    void independentSectionsAndPolicyOrder() {
        int checked = 0;
        for (long seed : SEEDS) {
            for (int i = 0; i < PER_SEED; i += 2) {
                Rng r = new Rng(seed * 19_000_003L + i);
                Opts o = new Opts();
                Model m = gen(r, o);
                Parsed base = parseAndMap(m, render(m).text(), where(seed, i, "independence base"));
                // 1. the independent top-level sections in another order (the policy table anywhere)
                for (Vdom v : m.vdoms) r.shuffle(v.order);
                String w = where(seed, i, "sections shuffled");
                Rendered shuffled = render(m);
                Parsed sh = parseAndMap(m, shuffled.text(), w);
                assertEquals(base.snaps.size(), sh.snaps.size(), w);
                for (int k = 0; k < base.snaps.size(); k++) {
                    assertEquals(base.snaps.get(k).sections(), sh.snaps.get(k).sections(), w + ": mapped sections differ\n" + shuffled.text());
                    assertEquals(base.snaps.get(k).objects(), sh.snaps.get(k).objects(), w + ": mapped objects differ\n" + shuffled.text());
                    assertEquals(base.snaps.get(k).failures(), sh.snaps.get(k).failures(), w);
                }
                assertEquals(base.cfg.counters(), sh.cfg.counters(), w);
                // 2. policy entries in another order: only the positions change
                for (Vdom v : m.vdoms) r.shuffle(v.pols);
                String w2 = where(seed, i, "policies shuffled");
                Rendered moved = render(m);
                Parsed mv = parseAndMap(m, moved.text(), w2);
                for (int k = 0; k < base.snaps.size(); k++) {
                    Map<String, Rule> byId = new LinkedHashMap<>();
                    for (Rule x : policySection(base.snaps.get(k)).rules()) byId.put(x.id(), x);
                    List<Rule> after = policySection(mv.snaps.get(k)).rules();
                    assertEquals(byId.size(), after.size(), w2);
                    for (int j = 0; j < after.size(); j++) {
                        Rule x = after.get(j);
                        Rule was = byId.get(x.id());
                        if (was == null) fail(w2 + ": rule " + x.name() + " has no counterpart\n" + moved.text());
                        assertEquals(j + 1, x.number(), w2);
                        Rule renumbered = new Rule(was.id(), was.uuid(), x.number(), was.name(), was.enabled(), was.source(),
                                was.destination(), was.service(), was.application(), was.action(), was.log(), was.comment(), was.extras());
                        assertEquals(renumbered, x, w2 + ": a shuffled policy changed more than its position\n" + moved.text());
                    }
                    assertEquals(base.snaps.get(k).objects(), mv.snaps.get(k).objects(), w2 + ": objects");
                    assertEquals(base.snaps.get(k).sections().subList(1, base.snaps.get(k).sections().size()),
                            mv.snaps.get(k).sections().subList(1, mv.snaps.get(k).sections().size()), w2 + ": other sections");
                }
                checked++;
            }
        }
        assertTrue(checked >= 400, "checked " + checked);
    }

    @Test
    void noRawTextInCountersAndMetadata() {
        int unparsed = 0;
        int configs = 0;
        for (long seed : SEEDS) {
            for (int i = 0; i < PER_SEED; i += 5) {
                Rng r = new Rng(seed * 23_000_003L + i);
                Opts o = new Opts();
                o.ensureClean = true;
                o.forceSupported = true;
                Model m = gen(r, o);
                Set<String> secrets = new TreeSet<>();
                for (Vdom v : m.vdoms) {
                    for (Pol p : v.pols) {
                        if (p.uuid != null) secrets.add(p.uuid);
                        if (p.comment == null) p.comment = "note-" + r.hex(6) + " " + NONCE + r.hex(4);
                        for (String line : p.comment.split("\n")) if (line.length() >= 6) secrets.add(line);
                    }
                    for (Addr a : v.addrs.values()) if (a.uuid != null) secrets.add(a.uuid);
                    Pol bad = v.pols.get(r.n(v.pols.size()));
                    String lit = NONCE + r.hex(6);
                    bad.action = Lit.of(lit);
                    secrets.add(lit);
                }
                Rendered rd = render(m);
                Parsed pm = parseAndMap(m, rd.text(), where(seed, i, "privacy"));
                List<String> shown = new ArrayList<>();
                shown.add(pm.cfg.counters().toString());
                for (PolicySnapshot s : pm.snaps) {
                    shown.add(s.metadata().toString());
                    shown.add(s.failures().toString());
                    for (PolicyObject ob : s.objects().values()) if (ob.type().equals("fgt-interfaces")) shown.add(ob.toString());
                    for (Rule x : policySection(s).rules()) if (x.action().equals("UNKNOWN")) unparsed++;
                }
                for (String text : shown) {
                    for (String secret : secrets) {
                        if (text.contains(secret)) {
                            fail(where(seed, i, "privacy") + ": operator-visible counters/metadata carry raw text [" + secret
                                    + "] in " + text);
                        }
                    }
                }
                configs++;
            }
        }
        assertTrue(configs >= 100 && unparsed >= 100, "non-vacuity configs=" + configs + " policies with an unknown action=" + unparsed);
    }

    /** B22 boundary: PO decision pending: whether an unread key must turn a policy unparsed. This is a pin, not a requirement. */
    @Test
    void unreadKeyIsIgnoredToday() {
        String text = cfg("", policy("1", "H1", "set action accept", "set av-profile \"default\"", "set utm-status enable",
                "set ssl-ssh-profile \"certificate-inspection\""));
        Parsed pm = parseAndMap(new Model(), text, "unread key");
        Rule r = policySection(pm.snaps.get(0)).rules().get(0);
        // PO decision pending: whether an unread key must turn a policy unparsed
        assertEquals(Cls.DECIDED, view(pm.snaps.get(0), r).cls(), "today an unread key leaves the policy decided");
        assertEquals(0, pm.cfg.counters().unparsedPolicies());
        System.out.println("OBSERVATION unreadKeyIsIgnoredToday (B22, PO decision pending): a policy with `set av-profile`,"
                + " `set utm-status` and `set ssl-ssh-profile` is DECIDED; the reader does not read those keys.");
    }

    /**
     * Where the contract text does not decide a mutation the observed answer is pinned and printed, and returned as a
     * question (final report).
     */
    @Test
    void observations() {
        // O1 duplicated policy id (A0-FG-1; section 11 names unparsed policies only)
        String dup = cfg("", policy("1", "H1", "set action accept"), policy("1", "H1", "set action deny"));
        Parsed pm = parseAndMap(new Model(), dup, "observation duplicate id");
        List<Rule> rs = policySection(pm.snaps.get(0)).rules();
        assertEquals(2, rs.size());
        assertEquals(Cls.DECIDED, view(pm.snaps.get(0), rs.get(0)).cls());
        assertEquals(Cls.DECIDED, view(pm.snaps.get(0), rs.get(1)).cls());
        assertTrue(!rs.get(0).id().equals(rs.get(1).id()), "the second rule id is disambiguated by its position");
        System.out.println("OBSERVATION duplicated policy id (A0-FG-1, contract silent): both policies are kept in printed order"
                + " and both are DECIDED; the second rule id is made unique by its position. Question: must a duplicated id"
                + " make both unparsed?");

        // O2 duplicated object name: the later definition replaces the earlier one
        String dupObj = cfg("config firewall address\n    edit \"H1\"\n        set subnet 192.0.2.99 255.255.255.255\n    next\nend",
                policy("1", "H1", "set action accept"));
        pm = parseAndMap(new Model(), dupObj, "observation duplicate object");
        View v = view(pm.snaps.get(0), policySection(pm.snaps.get(0)).rules().get(0));
        assertEquals(Cls.DECIDED, v.cls());
        assertEquals(new TreeSet<>(Set.of("ip-netmask: 192.0.2.99/32")), v.src());
        System.out.println("OBSERVATION duplicated address name (A0-FG-25, contract silent): the later definition replaces the"
                + " earlier one silently and the policy is DECIDED on the later value. Question: must a duplicated object name"
                + " make the object UNKNOWN?");

        // O3 repeated scalar key: the later line replaces the earlier one
        pm = parseAndMap(new Model(), baseConfig("set action accept", "set action deny"), "observation repeated key");
        Rule rr = policySection(pm.snaps.get(0)).rules().get(0);
        assertEquals("deny", rr.action());
        System.out.println("OBSERVATION repeated scalar key (A0-FG-5, contract silent): `set action accept` then `set action deny`"
                + " reads deny (the later line wins). Question: must a repeated key make the policy unparsed?");

        // O4 match-vip literal is carried raw: inert in a VDOM with no VIP
        pm = parseAndMap(new Model(), baseConfig("set action accept", "set match-vip bogus"), "observation match-vip");
        rr = policySection(pm.snaps.get(0)).rules().get(0);
        assertEquals(Cls.DECIDED, view(pm.snaps.get(0), rr).cls());
        System.out.println("OBSERVATION match-vip literal (A0-FG-20): an unknown literal is carried raw and is inert while the"
                + " VDOM has no VIP, so the policy is DECIDED; with a VIP it is UNDECIDED (oracle mutation MATCH_VIP_WITH_VIP).");

        // O5 a group that contains itself stays RESOLVED in the dictionary; the walk refuses it
        String self = cfg("config firewall addrgrp\n    edit \"G1\"\n        set member \"G1\" \"H1\"\n    next\nend",
                policy("1", "G1", "set action accept"));
        pm = parseAndMap(new Model(), self, "observation cycle");
        PolicyObject g = null;
        for (PolicyObject ob : pm.snaps.get(0).objects().values()) if (ob.name().equals("G1")) g = ob;
        rr = policySection(pm.snaps.get(0)).rules().get(0);
        assertEquals(Cls.UNDECIDED, view(pm.snaps.get(0), rr).cls());
        assertEquals("RESOLVED", g.status());
        assertTrue(g.members().contains(g.id()));
        System.out.println("OBSERVATION group that contains itself (A0-FG-25): the dictionary stores it RESOLVED with its own id"
                + " as a member (the inner UNRESOLVED mark is overwritten); every cell walk refuses the cycle, so no policy is"
                + " DECIDED on it. Question: should the mapper store such a group UNRESOLVED?");
    }

    /**
     * DEFECT pin (A0-FG-3, design section 11): a configuration the reader found unbalanced (lost `next`, truncation) loses
     * its later policies, the only trace is {@code counters.unbalancedBlocks}, and the mapper puts no collection failure
     * on the snapshot, so a lookup answers DENIED from the implicit deny for traffic a lost policy would have allowed.
     * The fix needs the lookup to read the failure (a service file outside this lane).
     */
    @Disabled("DEFECT: unbalanced input loses policies silently; the snapshot carries no collection failure (A0-FG-3)")
    @Test
    void unbalancedInputMustMarkTheSnapshotIncomplete() {
        String text = baseConfig("set action accept", "set status enable");
        String cut = text.substring(0, text.indexOf("    next\nend\n", text.indexOf("config firewall policy")));
        Parsed pm = parseAndMap(new Model(), cut, "defect pin");
        assertTrue(pm.cfg.counters().unbalancedBlocks() > 0);
        assertFalse(pm.snaps.get(0).failures().isEmpty(), "a truncated configuration must leave a collection failure on the snapshot");
    }
}
