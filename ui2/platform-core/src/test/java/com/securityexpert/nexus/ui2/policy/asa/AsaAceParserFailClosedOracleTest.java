package com.securityexpert.nexus.ui2.policy.asa;

import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.PolicyObject;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Section;
import com.securityexpert.nexus.ui2.policy.asa.AsaPolicyConfig.Ace;
import com.securityexpert.nexus.ui2.policy.asa.AsaPolicyConfig.AddressSpec;
import com.securityexpert.nexus.ui2.policy.asa.AsaPolicyConfig.PortOp;
import com.securityexpert.nexus.ui2.policy.asa.AsaPolicyConfig.ProtocolSpec;

import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Seeded fail-closed oracle for the ASA extended-ACE reader ({@code AsaConfigPolicyParser#parseAce}): A0-ASA-8,
 * A0-ASA-11/12, A0-ASA-15 and A0-ASA-16 (docs/design/PATH_ANALYSIS_VENDOR_SEMANTICS_AMENDMENT_2026_11_14_ASA_FORTIGATE.md).
 *
 * <p>The property: an ACE line the reader did not fully understand is {@code unparsed} (so every lookup, hygiene and
 * zone answer on it is UNKNOWN), and a parsed ACE carries every token of its line that can change what it matches.
 * The oracle is independent of the parser: the generator knows what it wrote, so the expected {@link Ace} comes from
 * the generator and never from a second parser. Every failure message prints the seed and the offending line.
 *
 * <p>Forms the generator writes (grammar read from {@code parseAce}, {@code parseAddress},
 * {@code parsePortOperatorOnly}, {@code consumeIdentityAndSecurityCriteria}; synthetic documentation addresses only):
 * <ul>
 *   <li>action {@code permit|deny}; protocol: the literals {@code ip tcp udp icmp icmp6 esp gre ospf igmp ah}, the
 *       numbers {@code 0 1 6 17 47 50 58 89 255}, {@code object-group PG-n|SVG-1}, {@code object PRO-n};</li>
 *   <li>identity criteria before the source address ({@code user}, {@code user-group}, {@code object-group-user},
 *       {@code security-group name|tag}, {@code object-group-security}) and security criteria before the destination;</li>
 *   <li>source and destination address: {@code any any4 any6 host <192.0.2.x> host <names alias>
 *       <198.51.100.x> <mask> <names alias> <mask> object N object-group N interface N <2001:db8:: prefix>};</li>
 *   <li>ports (tcp, udp, 6, 17, protocol object-group): {@code eq lt gt neq} with a number or a Table 7 literal,
 *       {@code range} with two of them, {@code object-group PSG-n} (source and destination);</li>
 *   <li>ICMP (icmp, icmp6, 1, 58): one type word ({@code echo 8 ...}) or {@code object-group ICG-1};</li>
 *   <li>tail options in the documented order: {@code log} ({@code disable|default|<0-7>|<level word>}, optional
 *       {@code interval N}), {@code time-range T}, {@code inactive}.</li>
 * </ul>
 *
 * <p>Free-word slots the reader accepts without validation, each pinned as an observation and returned as a question:
 * the ICMP type word, {@code user} / {@code user-group} names (a multi-word name runs to the next criterion keyword),
 * port values (the mapper resolves them), a numeric ICMP code after the type (read and not carried), the log level and
 * the log interval value (read and not carried; logging does not change what an ACE matches).
 */
class AsaAceParserFailClosedOracleTest {

    private static final long SEED_A = 20261129L;
    private static final long SEED_B = 1057047L;
    private static final int CORPUS_SIZE = 1500;
    private static final String NONCE = "zzq-unknown";
    private static final String SLASH = String.valueOf((char) 92);

    private static final String PREAMBLE = String.join("\n",
            "name 192.0.2.200 ALIAS-A",
            "name 198.51.100.200 ALIAS-B",
            "object-group protocol PG-1",
            " protocol-object tcp",
            "object-group protocol PG-2",
            " protocol-object udp",
            "object-group service SVG-1",
            " service-object tcp destination eq 80",
            "object-group service PSG-1 tcp",
            " port-object eq 80",
            "object-group service PSG-2 tcp",
            " port-object eq 443",
            "object-group service PSG-3 udp",
            " port-object eq 53",
            "object-group network NG-1",
            " network-object host 192.0.2.50",
            "object-group network NG-2",
            " network-object 198.51.100.0 255.255.255.0",
            "object-group network NG-3",
            " network-object host 192.0.2.51",
            "object-group icmp-type ICG-1",
            " icmp-object echo",
            "object-group user OGU-1",
            " user-group LAB" + SLASH + "grp01",
            "object-group security OGS-1",
            " security-group name SG-A",
            "") + "\n";

    private static final String[] ACLS = {
        "ACL-01", "ACL-02", "ACL-03", "ACL-04", "ACL-05", "ACL-06",
        "ACL-07", "ACL-08", "ACL-09", "ACL-10", "ACL-11", "ACL-12"};
    private static final String[] MASKS = {
        "255.255.255.0", "255.255.255.255", "255.255.0.0", "255.255.255.128", "255.255.255.252"};
    private static final String[] PORT_WORDS = {"www", "https", "ssh", "domain", "smtp", "ftp", "telnet"};
    private static final String[] ICMP_TYPES = {"echo", "echo-reply", "unreachable", "time-exceeded", "8", "0", "3"};
    private static final String[] LEVEL_WORDS = {"informational", "warnings", "debugging", "errors", "alerts"};
    private static final String[] OTHER_LITERALS = {"esp", "gre", "ospf", "igmp", "ah"};
    private static final String[] OTHER_NUMBERS = {"0", "47", "50", "89", "255"};
    private static final String[] OPS = {"eq", "lt", "gt", "neq"};

    private enum Role { KW, ACL, ACTION, PROTO, PROTO_ARG, IDENT_KW, IDENT_NAME, ADDR_KW, ADDR_ARG, MASK, PORT_OP,
        PORT_VAL, PORT_GROUP_KW, PORT_GROUP_ARG, ICMP_TYPE, LOG_KW, LOG_ARG, TIME_KW, TIME_ARG, INACTIVE }

    /** One generated ACE: the tokens, the role of every token and the expected parse, all known by construction. */
    private static final class Gen {
        final String acl;
        final List<String> t = new ArrayList<>();
        final List<Role> role = new ArrayList<>();
        /** Token indexes after which a cut must leave an unparsed line (the keyword still waits for an argument). */
        final Set<Integer> needsArg = new HashSet<>();
        /** Prefix length -> the valid shorter ACE the generator expects for a cut there (observation points). */
        final Map<Integer, Ace> complete = new LinkedHashMap<>();
        final List<Integer> identNameTok = new ArrayList<>();
        final List<Integer> identNameUser = new ArrayList<>();
        final List<Integer> ipPos = new ArrayList<>();
        final List<Integer> maskPos = new ArrayList<>();
        final List<Integer> aliasPos = new ArrayList<>();
        final List<Integer> v6Pos = new ArrayList<>();
        final Set<String> features = new TreeSet<>();
        boolean lastIdentIsUserName;
        String action;
        ProtocolSpec proto;
        AddressSpec src;
        AddressSpec dst;
        PortOp sourcePort;
        PortOp destinationPort;
        String icmpType;
        final List<String> users = new ArrayList<>();
        final List<String> securityGroups = new ArrayList<>();
        boolean log;
        String timeRange;
        boolean inactive;
        int dstEnd = -1;
        int logStart = -1;
        int logEnd = -1;
        int icmpSlot = -1;
        int sourcePortGroupEnd = -1;

        Gen(String acl) {
            this.acl = acl;
        }

        void add(String token, Role r) {
            t.add(token);
            role.add(r);
        }

        void needArg() {
            needsArg.add(t.size() - 1);
        }

        void snapshot() {
            complete.put(t.size(), ace(acl, List.of()));
        }

        Ace ace(String aclName, List<String> remarks) {
            return new Ace(aclName, "extended", action, proto, src, sourcePort, dst, destinationPort, icmpType,
                    List.copyOf(users), List.copyOf(securityGroups), log, timeRange, inactive, remarks, false);
        }

        String line() {
            return String.join(" ", t);
        }
    }

    // ------------------------------------------------------------------------------------------------ generator

    private static Gen generate(Random r, String acl) {
        Gen g = new Gen(acl);
        g.add("access-list", Role.KW);
        g.add(acl, Role.ACL);
        g.add("extended", Role.KW);
        g.action = r.nextBoolean() ? "permit" : "deny";
        g.add(g.action, Role.ACTION);

        boolean ports = false;
        boolean icmp = false;
        int pc = r.nextInt(100);
        if (pc < 12) {
            protoLiteral(g, "ip", "ip");
        } else if (pc < 30) {
            protoLiteral(g, "tcp", "tcp");
            ports = true;
        } else if (pc < 45) {
            protoLiteral(g, "udp", "udp");
            ports = true;
        } else if (pc < 55) {
            protoLiteral(g, "icmp", "icmp");
            icmp = true;
        } else if (pc < 60) {
            protoLiteral(g, "icmp6", "icmp6");
            icmp = true;
        } else if (pc < 66) {
            protoLiteral(g, OTHER_LITERALS[r.nextInt(OTHER_LITERALS.length)], "literal-other");
        } else if (pc < 78) {
            String[] numbers = {"6", "17", "1", "58", OTHER_NUMBERS[r.nextInt(OTHER_NUMBERS.length)]};
            String n = numbers[r.nextInt(numbers.length)];
            g.proto = new ProtocolSpec("number", n);
            g.add(n, Role.PROTO);
            g.features.add("proto:number");
            ports = "6".equals(n) || "17".equals(n);
            icmp = "1".equals(n) || "58".equals(n);
        } else if (pc < 88) {
            String[] groups = {"PG-1", "PG-2", "SVG-1"};
            g.proto = new ProtocolSpec("object-group", groups[r.nextInt(groups.length)]);
            g.add("object-group", Role.PROTO);
            g.needArg();
            g.add(g.proto.value(), Role.PROTO_ARG);
            g.features.add("proto:object-group");
            ports = true;
        } else {
            g.proto = new ProtocolSpec("object", "PRO-" + (1 + r.nextInt(3)));
            g.add("object", Role.PROTO);
            g.needArg();
            g.add(g.proto.value(), Role.PROTO_ARG);
            g.features.add("proto:object");
        }

        if (r.nextInt(100) < 25) {
            int n = 1 + r.nextInt(2);
            for (int i = 0; i < n; i++) identity(g, r, true);
        }

        // A bare-address source (no 'host') right after a user name is the documented ambiguity (see
        // consumeIdentityName): that line is unparsed by design, so the round-trip generator does not write it.
        g.src = address(g, r, "src", g.lastIdentIsUserName);
        if (ports && r.nextInt(100) < 30) {
            portClause(g, r, true);
            g.sourcePortGroupEnd = "object-group".equals(g.sourcePort.operator()) ? g.t.size() : -1;
        }
        if (r.nextInt(100) < 10) identity(g, r, false);
        g.dst = address(g, r, "dst", false);
        g.dstEnd = g.t.size();
        g.snapshot();

        if (icmp) {
            int c = r.nextInt(100);
            if (c < 50) {
                g.icmpType = ICMP_TYPES[r.nextInt(ICMP_TYPES.length)];
                g.add(g.icmpType, Role.ICMP_TYPE);
                g.features.add("icmp:type");
                g.snapshot();
            } else if (c < 65) {
                g.destinationPort = PortOp.group("ICG-1");
                g.add("object-group", Role.PORT_GROUP_KW);
                g.needArg();
                g.add("ICG-1", Role.PORT_GROUP_ARG);
                g.features.add("icmp:group");
                g.snapshot();
            } else {
                g.icmpSlot = g.t.size();
            }
        } else if (ports && r.nextInt(100) < 60) {
            portClause(g, r, false);
        }

        if (r.nextInt(100) < 35) {
            g.logStart = g.t.size();
            g.add("log", Role.LOG_KW);
            g.log = true;
            g.features.add("tail:log");
            g.snapshot();
            int v = r.nextInt(7);
            if (v == 1) {
                g.add("disable", Role.LOG_ARG);
                g.features.add("tail:log-disable");
                g.snapshot();
            } else if (v == 2) {
                g.add("default", Role.LOG_ARG);
                g.features.add("tail:log-default");
                g.snapshot();
            } else if (v == 3) {
                g.add(String.valueOf(r.nextInt(8)), Role.LOG_ARG);
                g.features.add("tail:log-level");
                g.snapshot();
            } else if (v == 4) {
                g.add(LEVEL_WORDS[r.nextInt(LEVEL_WORDS.length)], Role.LOG_ARG);
                g.features.add("tail:log-level");
                g.snapshot();
            }
            if (v >= 3 && r.nextBoolean() || v == 5) {
                if (v == 5) g.features.add("tail:log-interval-only");
                g.add("interval", Role.LOG_ARG);
                g.needArg();
                g.add(String.valueOf(1 + r.nextInt(600)), Role.LOG_ARG);
                g.features.add("tail:log-interval");
                g.snapshot();
            }
            g.logEnd = g.t.size() - 1;
        }
        if (r.nextInt(100) < 25) {
            g.add("time-range", Role.TIME_KW);
            g.needArg();
            g.timeRange = "TR-" + (1 + r.nextInt(4));
            g.add(g.timeRange, Role.TIME_ARG);
            g.features.add("tail:time-range");
            g.snapshot();
        }
        if (r.nextInt(100) < 20) {
            g.add("inactive", Role.INACTIVE);
            g.inactive = true;
            g.features.add("tail:inactive");
            g.snapshot();
        }
        // every prefix after the destination address is either a snapshot or waits for an argument
        for (int k = g.dstEnd; k < g.t.size(); k++) {
            if (!g.complete.containsKey(k) && !g.needsArg.contains(k - 1)) {
                throw new IllegalStateException("generator bug: prefix " + k + " of " + g.line());
            }
        }
        return g;
    }

    private static void protoLiteral(Gen g, String literal, String cat) {
        g.proto = new ProtocolSpec("literal", literal);
        g.add(literal, Role.PROTO);
        g.features.add("proto:" + cat);
    }

    private static void identity(Gen g, Random r, boolean withUsers) {
        int form = withUsers ? r.nextInt(6) : 3 + r.nextInt(3);
        g.lastIdentIsUserName = form == 0 || form == 1;
        if (form == 0 || form == 1) {
            String kw = form == 0 ? "user" : "user-group";
            String name = "LAB" + SLASH + (form == 0 ? "usr" : "grp") + (10 + r.nextInt(80));
            g.add(kw, Role.IDENT_KW);
            g.needArg();
            g.identNameTok.add(g.t.size());
            g.identNameUser.add(g.users.size());
            g.add(name, Role.IDENT_NAME);
            g.users.add(name);
            g.features.add("ident:" + kw);
        } else if (form == 2) {
            g.add("object-group-user", Role.IDENT_KW);
            g.needArg();
            g.add("OGU-1", Role.IDENT_NAME);
            g.users.add("OGU-1");
            g.features.add("ident:object-group-user");
        } else if (form == 3) {
            String sg = "SG-" + (1 + r.nextInt(5));
            g.add("security-group", Role.IDENT_KW);
            g.needArg();
            g.add("name", Role.IDENT_KW);
            g.needArg();
            g.add(sg, Role.IDENT_NAME);
            g.securityGroups.add(sg);
            g.features.add("ident:security-group-name");
        } else if (form == 4) {
            String tag = String.valueOf(10 + r.nextInt(80));
            g.add("security-group", Role.IDENT_KW);
            g.needArg();
            g.add("tag", Role.IDENT_KW);
            g.needArg();
            g.add(tag, Role.IDENT_NAME);
            g.securityGroups.add(tag);
            g.features.add("ident:security-group-tag");
        } else {
            g.add("object-group-security", Role.IDENT_KW);
            g.needArg();
            g.add("OGS-1", Role.IDENT_NAME);
            g.securityGroups.add("OGS-1");
            g.features.add("ident:object-group-security");
        }
    }

    private static String ip(Random r) {
        return r.nextBoolean() ? "192.0.2." + r.nextInt(250) : "198.51.100." + r.nextInt(250);
    }

    private static AddressSpec address(Gen g, Random r, String side, boolean noBareAddress) {
        int c = r.nextInt(100);
        if (noBareAddress && ((c >= 52 && c < 71) || c >= 93)) c = 0;
        AddressSpec a;
        if (c < 20) {
            a = new AddressSpec("any", "any", null);
            g.add("any", Role.ADDR_KW);
            g.features.add(side + ":any");
        } else if (c < 28) {
            a = new AddressSpec("any4", "any4", null);
            g.add("any4", Role.ADDR_KW);
            g.features.add(side + ":any4");
        } else if (c < 32) {
            a = new AddressSpec("any6", "any6", null);
            g.add("any6", Role.ADDR_KW);
            g.features.add(side + ":any6");
        } else if (c < 46) {
            String ip = ip(r);
            a = new AddressSpec("host", ip, null);
            g.add("host", Role.ADDR_KW);
            g.needArg();
            g.ipPos.add(g.t.size());
            g.add(ip, Role.ADDR_ARG);
            g.features.add(side + ":host");
        } else if (c < 52) {
            String alias = r.nextBoolean() ? "ALIAS-A" : "ALIAS-B";
            a = new AddressSpec("host", alias, null);
            g.add("host", Role.ADDR_KW);
            g.needArg();
            g.aliasPos.add(g.t.size());
            g.add(alias, Role.ADDR_ARG);
            g.features.add(side + ":host-alias");
        } else if (c < 66) {
            String ip = ip(r);
            String mask = MASKS[r.nextInt(MASKS.length)];
            a = new AddressSpec("subnet", ip, mask);
            g.ipPos.add(g.t.size());
            g.add(ip, Role.ADDR_ARG);
            g.maskPos.add(g.t.size());
            g.add(mask, Role.MASK);
            g.features.add(side + ":subnet");
        } else if (c < 71) {
            String alias = r.nextBoolean() ? "ALIAS-A" : "ALIAS-B";
            String mask = MASKS[r.nextInt(MASKS.length)];
            a = new AddressSpec("subnet", alias, mask);
            g.aliasPos.add(g.t.size());
            g.add(alias, Role.ADDR_ARG);
            g.maskPos.add(g.t.size());
            g.add(mask, Role.MASK);
            g.features.add(side + ":subnet-alias");
        } else if (c < 78) {
            String name = "OBJ-" + (1 + r.nextInt(4));
            a = new AddressSpec("object", name, null);
            g.add("object", Role.ADDR_KW);
            g.needArg();
            g.add(name, Role.ADDR_ARG);
            g.features.add(side + ":object");
        } else if (c < 87) {
            String name = "NG-" + (1 + r.nextInt(3));
            a = new AddressSpec("object-group", name, null);
            g.add("object-group", Role.ADDR_KW);
            g.needArg();
            g.add(name, Role.ADDR_ARG);
            g.features.add(side + ":object-group");
        } else if (c < 93) {
            String name = r.nextBoolean() ? "inside" : "outside";
            a = new AddressSpec("interface", name, null);
            g.add("interface", Role.ADDR_KW);
            g.needArg();
            g.add(name, Role.ADDR_ARG);
            g.features.add(side + ":interface");
        } else {
            String prefix = "2001:db8:" + (1 + r.nextInt(9)) + "::/" + (32 + 16 * r.nextInt(3));
            a = new AddressSpec("ipv6", prefix, null);
            g.v6Pos.add(g.t.size());
            g.add(prefix, Role.ADDR_ARG);
            g.features.add(side + ":ipv6");
        }
        return a;
    }

    private static String portValue(Random r) {
        return r.nextInt(100) < 55 ? String.valueOf(1 + r.nextInt(65000)) : PORT_WORDS[r.nextInt(PORT_WORDS.length)];
    }

    private static PortOp portClause(Gen g, Random r, boolean source) {
        String side = source ? "sport" : "dport";
        int c = r.nextInt(100);
        PortOp op;
        if (c < 60) {
            String o = OPS[r.nextInt(OPS.length)];
            String v = portValue(r);
            op = PortOp.single(o, v);
            g.add(o, Role.PORT_OP);
            g.needArg();
            g.add(v, Role.PORT_VAL);
            g.features.add(side + ":" + o);
        } else if (c < 80) {
            String lo = portValue(r);
            String hi = portValue(r);
            op = PortOp.range(lo, hi);
            g.add("range", Role.PORT_OP);
            g.needArg();
            g.add(lo, Role.PORT_VAL);
            g.needArg();
            g.add(hi, Role.PORT_VAL);
            g.features.add(side + ":range");
        } else {
            String name = source ? "PSG-" + (1 + r.nextInt(3)) : "PSG-" + (1 + r.nextInt(3));
            op = PortOp.group(name);
            g.add("object-group", Role.PORT_GROUP_KW);
            g.needArg();
            g.add(name, Role.PORT_GROUP_ARG);
            g.features.add(side + ":object-group");
        }
        if (source) {
            g.sourcePort = op;
        } else {
            g.destinationPort = op;
            g.snapshot();
        }
        return op;
    }

    private static List<Gen> corpus(long seed, int size) {
        Random r = new Random(seed);
        List<Gen> out = new ArrayList<>(size);
        for (int i = 0; i < size; i++) {
            out.add(generate(r, ACLS[r.nextInt(ACLS.length)]));
        }
        return out;
    }

    private static final List<Gen> CORPUS_A = corpus(SEED_A, CORPUS_SIZE);
    private static final List<Gen> CORPUS_B = corpus(SEED_B, CORPUS_SIZE);

    // ------------------------------------------------------------------------------------------------ helpers

    private static String join(List<String> tokens) {
        return String.join(" ", tokens);
    }

    private static List<Ace> allAces(AsaPolicyConfig c) {
        List<Ace> all = new ArrayList<>();
        for (List<Ace> l : c.acls().values()) all.addAll(l);
        return all;
    }

    /** Parses one ACE line behind the fixed preamble and returns its only ACE; the counters must add up to one. */
    private static Ace parseOne(String line, List<String> violations, String ctx) {
        AsaPolicyConfig c = AsaConfigPolicyParser.parse(PREAMBLE + line + "\n");
        List<Ace> all = allAces(c);
        int counted = c.counters().parsedAces() + c.counters().unparsedAces();
        if (all.size() != 1 || counted != 1) {
            violations.add(ctx + " line-accounting: aces=" + all.size() + " counted=" + counted + " :: " + line);
            return null;
        }
        Ace a = all.get(0);
        if (a.unparsed() != (c.counters().unparsedAces() == 1)) {
            violations.add(ctx + " counter-disagrees-with-ace :: " + line);
        }
        return a;
    }

    private static String expectedUnparsedAction(List<String> tokens) {
        return tokens.size() >= 4 && ("permit".equals(tokens.get(3)) || "deny".equals(tokens.get(3)))
                ? tokens.get(3) : "UNKNOWN";
    }

    /** The shape of an unparsed ACE as unparsedExtendedAce defines it, for the line that was parsed. */
    private static void checkUnparsedShape(Ace a, List<String> tokens, List<String> violations, String ctx) {
        if (!a.unparsed()) return;
        if (!expectedUnparsedAction(tokens).equals(a.action())) {
            violations.add(ctx + " unparsed-action=" + a.action() + " :: " + join(tokens));
        }
        boolean carriesNothing = a.protocol() == null && a.source() == null && a.destination() == null
                && a.sourcePort() == null && a.destinationPort() == null && a.icmpType() == null
                && a.users().isEmpty() && a.securityGroups().isEmpty() && !a.log() && a.timeRange() == null;
        if (!carriesNothing) violations.add(ctx + " unparsed-ace-carries-a-match :: " + join(tokens));
        if (!tokens.get(2).equals(a.type())) violations.add(ctx + " unparsed-type=" + a.type() + " :: " + join(tokens));
    }

    private static void assertClean(List<String> violations, String what) {
        assertTrue(violations.isEmpty(), () -> what + ": " + violations.size() + " violation(s), first 8:\n"
                + String.join("\n", violations.subList(0, Math.min(8, violations.size()))));
    }

    private static List<String> insert(List<String> tokens, int p, String... extra) {
        List<String> out = new ArrayList<>(tokens);
        for (int i = 0; i < extra.length; i++) out.add(p + i, extra[i]);
        return out;
    }

    // ------------------------------------------------------------------------------------------------ 2. round trip

    @Test
    void everyGeneratedValidAceRoundTripsToTheFieldsTheGeneratorWrote() {
        for (long seed : new long[] {SEED_A, SEED_B}) {
            List<Gen> corpus = seed == SEED_A ? CORPUS_A : CORPUS_B;
            List<String> violations = new ArrayList<>();
            for (Gen g : corpus) {
                Ace a = parseOne(g.line(), violations, "seed=" + seed + " round-trip");
                if (a == null) continue;
                Ace expected = g.ace(g.acl, List.of());
                if (!expected.equals(a)) {
                    violations.add("seed=" + seed + " round-trip expected=" + expected + " actual=" + a + " :: " + g.line());
                }
            }
            assertClean(violations, "round trip seed " + seed);
        }
    }

    @Test
    void wholeConfigurationCountsParsedAcesAndKeepsLineOrderPerAcl() {
        List<Gen> corpus = CORPUS_A;
        StringBuilder cfg = new StringBuilder(PREAMBLE);
        Map<String, List<Ace>> expected = new LinkedHashMap<>();
        for (Gen g : corpus) {
            cfg.append(g.line()).append('\n');
            expected.computeIfAbsent(g.acl, k -> new ArrayList<>()).add(g.ace(g.acl, List.of()));
        }
        AsaPolicyConfig c = AsaConfigPolicyParser.parse(cfg.toString());
        assertEquals(CORPUS_SIZE, c.counters().parsedAces(), "seed=" + SEED_A);
        assertEquals(0, c.counters().unparsedAces(), "seed=" + SEED_A);
        assertEquals(expected, c.acls(), "seed=" + SEED_A + " ACE order inside an ACL is the line order");
        assertTrue(c.acls().size() >= 11 && c.acls().size() <= 12, "about 12 ACL names, got " + c.acls().size());
    }

    // ------------------------------------------------------------------------------------------------ 3a. unknown tokens

    private enum Slot { NONE, ICMP, IDENT_BEFORE, IDENT_AFTER }

    private static Slot slotAt(Gen g, int p) {
        if (g.icmpSlot == p) return Slot.ICMP;
        for (int tok : g.identNameTok) {
            if (p == tok) return Slot.IDENT_BEFORE;
            if (p == tok + 1) return Slot.IDENT_AFTER;
        }
        return Slot.NONE;
    }

    private static boolean isIcmp(Gen g) {
        return ("literal".equals(g.proto.kind()) && ("icmp".equals(g.proto.value()) || "icmp6".equals(g.proto.value())))
                || ("number".equals(g.proto.kind()) && ("1".equals(g.proto.value()) || "58".equals(g.proto.value())));
    }

    private static Ace expectedForSlot(Gen g, int p, Slot slot) {
        Ace base = g.ace(g.acl, List.of());
        if (slot == Slot.ICMP) {
            return new Ace(base.aclName(), "extended", base.action(), base.protocol(), base.source(), base.sourcePort(),
                    base.destination(), base.destinationPort(), NONCE, base.users(), base.securityGroups(), base.log(),
                    base.timeRange(), base.inactive(), base.remarks(), false);
        }
        int which = g.identNameTok.indexOf(slot == Slot.IDENT_BEFORE ? p : p - 1);
        int userIdx = g.identNameUser.get(which);
        List<String> users = new ArrayList<>(base.users());
        String name = users.get(userIdx);
        users.set(userIdx, slot == Slot.IDENT_BEFORE ? NONCE + " " + name : name + " " + NONCE);
        return new Ace(base.aclName(), "extended", base.action(), base.protocol(), base.source(), base.sourcePort(),
                base.destination(), base.destinationPort(), base.icmpType(), users, base.securityGroups(), base.log(),
                base.timeRange(), base.inactive(), base.remarks(), false);
    }

    @Test
    void unknownTokenInsertedAtEveryPositionIsUnparsedOrCarriedInAKnownFreeWordSlot() {
        Map<String, Integer> outcomes = new TreeMap<>();
        for (long seed : new long[] {SEED_A, SEED_B}) {
            List<Gen> corpus = seed == SEED_A ? CORPUS_A : CORPUS_B;
            List<String> violations = new ArrayList<>();
            for (Gen g : corpus) {
                for (int p = 1; p <= g.t.size(); p++) {
                    String ctx = "seed=" + seed + " insert@" + p;
                    List<String> mutated = insert(g.t, p, NONCE);
                    Ace a = parseOne(join(mutated), violations, ctx);
                    if (a == null) continue;
                    Slot slot = slotAt(g, p);
                    if (a.unparsed()) {
                        if (slot == Slot.NONE) {
                            outcomes.merge("unparsed", 1, Integer::sum);
                        } else {
                            // a free-word slot that the parser fills: unparsed here would only mean "stricter", but is unexpected
                            outcomes.merge("unparsed-at-slot", 1, Integer::sum);
                            violations.add(ctx + " slot " + slot + " expected carried, got unparsed :: " + join(mutated));
                        }
                        checkUnparsedShape(a, mutated, violations, ctx);
                        continue;
                    }
                    if (!a.toString().contains(NONCE)) {
                        violations.add(ctx + " DEFECT parsed ACE dropped the inserted token :: " + join(mutated));
                        continue;
                    }
                    if (slot == Slot.NONE && isIcmp(g) && g.destinationPort == null) {
                        // The free ICMP type word absorbs the token the insertion displaced (and a numeric type that is
                        // displaced behind a word reads as an ICMP code and is not carried). Only the destination and
                        // the ICMP type may differ from the original; everything else must be unchanged.
                        Ace orig = g.ace(g.acl, List.of());
                        boolean rest = orig.protocol().equals(a.protocol()) && orig.source().equals(a.source())
                                && java.util.Objects.equals(orig.sourcePort(), a.sourcePort())
                                && java.util.Objects.equals(orig.destinationPort(), a.destinationPort())
                                && orig.users().equals(a.users()) && orig.securityGroups().equals(a.securityGroups())
                                && orig.log() == a.log() && java.util.Objects.equals(orig.timeRange(), a.timeRange())
                                && orig.inactive() == a.inactive();
                        if (!rest) {
                            violations.add(ctx + " ICMP free-word slot changed more than destination and type: " + a
                                    + " :: " + join(mutated));
                        }
                        outcomes.merge("carried-ICMP-displacement", 1, Integer::sum);
                        continue;
                    }
                    if (slot == Slot.NONE) {
                        violations.add(ctx + " parsed with the token carried outside every known free-word slot (role "
                                + (p < g.role.size() ? g.role.get(p) : "end") + ") :: " + join(mutated));
                        continue;
                    }
                    Ace want = expectedForSlot(g, p, slot);
                    if (!want.equals(a)) {
                        violations.add(ctx + " slot " + slot + " expected=" + want + " actual=" + a + " :: " + join(mutated));
                    }
                    outcomes.merge("carried-" + slot, 1, Integer::sum);
                }
            }
            assertClean(violations, "unknown-token insertion seed " + seed);
        }
        assertTrue(outcomes.getOrDefault("unparsed", 0) > 20000, "unparsed outcomes " + outcomes);
        assertTrue(outcomes.getOrDefault("carried-ICMP", 0) > 50, "icmp slot " + outcomes);
        assertTrue(outcomes.getOrDefault("carried-IDENT_BEFORE", 0) > 20, "ident-before slot " + outcomes);
        assertTrue(outcomes.getOrDefault("carried-IDENT_AFTER", 0) > 20, "ident-after slot " + outcomes);
    }

    /** Words that are grammar keywords, numbers or option words: a silent drop must not hide behind them. */
    private static final String[] STRAY_WORDS = {
        "inactive", "log", "99", "4", "interval", "disable", "default", "eq", "range", "any", "host", "object",
        "time-range", "permit", "extended", "informational"};

    @Test
    void strayGrammarWordInsertedAtEveryPositionNeverParsesToTheUnchangedAce() {
        List<String> violations = new ArrayList<>();
        int checked = 0;
        for (int i = 0; i < 500; i++) {
            Gen g = CORPUS_A.get(i);
            Ace original = g.ace(g.acl, List.of());
            for (int p = 4; p <= g.t.size(); p++) {
                // exempt, by design: the log level and the log interval value are read and not carried (logging
                // does not change what an ACE matches); a numeric ICMP code is a separate observation
                boolean inLog = g.logStart >= 0 && p > g.logStart && p <= g.logEnd + 1;
                boolean afterIcmpType = p > 0 && p - 1 < g.role.size() && g.role.get(p - 1) == Role.ICMP_TYPE;
                for (String word : STRAY_WORDS) {
                    if (inLog) continue;
                    if (afterIcmpType && AsaLiterals.isUnsignedDigits(word)) continue;
                    String ctx = "seed=" + SEED_A + " stray '" + word + "'@" + p;
                    List<String> mutated = insert(g.t, p, word);
                    Ace a = parseOne(join(mutated), violations, ctx);
                    checked++;
                    if (a == null) continue;
                    checkUnparsedShape(a, mutated, violations, ctx);
                    if (!a.unparsed() && original.equals(a)) {
                        violations.add(ctx + " DEFECT parsed to the unchanged ACE, the token vanished :: " + join(mutated));
                    }
                }
            }
        }
        assertTrue(checked > 40000, "checked " + checked);
        assertClean(violations, "stray grammar words");
    }

    @Test
    void appendedTailClauseIsCarriedOrTheDuplicateIsUnparsed() {
        List<String> violations = new ArrayList<>();
        int duplicates = 0;
        int accepted = 0;
        for (Gen g : CORPUS_A) {
            Ace original = g.ace(g.acl, List.of());
            String ctx = "seed=" + SEED_A + " append";
            // time-range
            List<String> m = insert(g.t, g.t.size(), "time-range", "TR-NEW");
            Ace a = parseOne(join(m), violations, ctx + " time-range");
            if (a != null) {
                if (g.timeRange != null) {
                    duplicates++;
                    if (!a.unparsed()) violations.add(ctx + " DEFECT second time-range parsed, first one dropped :: " + join(m));
                } else if (a.unparsed()) {
                    // appended after an ICMP slot or a tail it is still a valid longer ACE
                    violations.add(ctx + " valid longer ACE came out unparsed :: " + join(m));
                } else {
                    accepted++;
                    if (!"TR-NEW".equals(a.timeRange())) violations.add(ctx + " time-range not carried :: " + join(m));
                }
            }
            // inactive
            m = insert(g.t, g.t.size(), "inactive");
            a = parseOne(join(m), violations, ctx + " inactive");
            if (a != null && g.inactive) {
                duplicates++;
                if (!a.unparsed()) violations.add(ctx + " DEFECT second inactive parsed silently :: " + join(m));
            } else if (a != null) {
                accepted++;
                if (a.unparsed() || !a.inactive()) violations.add(ctx + " inactive not carried :: " + join(m));
            }
            // log
            m = insert(g.t, g.t.size(), "log");
            a = parseOne(join(m), violations, ctx + " log");
            if (a != null && g.log) {
                duplicates++;
                if (!a.unparsed()) violations.add(ctx + " DEFECT second log clause parsed silently :: " + join(m));
            } else if (a != null) {
                accepted++;
                if (a.unparsed() || !a.log()) violations.add(ctx + " log not carried :: " + join(m));
            }
        }
        assertTrue(duplicates > 300, "duplicates " + duplicates);
        assertTrue(accepted > 1000, "accepted " + accepted);
        assertClean(violations, "appended tail clauses");
    }

    // ------------------------------------------------------------------------------------------------ 3b. truncation

    @Test
    void cutInsideAClauseThatWaitsForAnArgumentIsUnparsed() {
        List<String> violations = new ArrayList<>();
        int cuts = 0;
        Map<String, Integer> byRole = new TreeMap<>();
        for (Gen g : CORPUS_A) {
            for (int idx : g.needsArg) {
                List<String> cut = new ArrayList<>(g.t.subList(0, idx + 1));
                String ctx = "seed=" + SEED_A + " cut-after-" + g.role.get(idx) + ":" + g.t.get(idx);
                Ace a = parseOne(join(cut), violations, ctx);
                cuts++;
                byRole.merge(g.t.get(idx), 1, Integer::sum);
                if (a == null) continue;
                if (!a.unparsed()) violations.add(ctx + " DEFECT half-written clause read as complete: " + a + " :: " + join(cut));
                checkUnparsedShape(a, cut, violations, ctx);
            }
        }
        assertTrue(cuts > 3000, "cuts " + cuts);
        for (String kw : new String[] {"host", "object", "object-group", "eq", "lt", "gt", "neq", "range", "time-range",
                "interval", "user", "user-group", "security-group", "name", "object-group-user", "object-group-security"}) {
            assertTrue(byRole.getOrDefault(kw, 0) >= 10, "cut after '" + kw + "' only " + byRole.getOrDefault(kw, 0) + " times");
        }
        assertClean(violations, "in-clause truncation");
    }

    @Test
    void cutBeforeTheDestinationAddressIsUnparsedExceptTheSourcePortGroupReadAsDestinationGroup_observation() {
        List<String> violations = new ArrayList<>();
        int cuts = 0;
        int ambiguous = 0;
        for (Gen g : CORPUS_A) {
            for (int k = 3; k < g.dstEnd; k++) {
                List<String> cut = new ArrayList<>(g.t.subList(0, k));
                String ctx = "seed=" + SEED_A + " cut@" + k;
                Ace a = parseOne(join(cut), violations, ctx);
                cuts++;
                if (a == null) continue;
                if (a.unparsed()) {
                    checkUnparsedShape(a, cut, violations, ctx);
                    continue;
                }
                // observation: 'tcp any object-group PSG' cut after a source port group: nothing follows, so the
                // reader takes the group as the destination address group (isSourcePortObjectGroup, no tokens left)
                if (k == g.sourcePortGroupEnd && a.destination() != null
                        && "object-group".equals(a.destination().kind())
                        && a.destination().value1().equals(cut.get(k - 1))) {
                    ambiguous++;
                    continue;
                }
                violations.add(ctx + " DEFECT parsed without a destination address: " + a + " :: " + join(cut));
            }
        }
        assertTrue(cuts > 8000, "cuts " + cuts);
        assertTrue(ambiguous > 5, "observation reached only " + ambiguous + " times");
        assertClean(violations, "cut before destination");
    }

    @Test
    void cutAtAClauseBoundaryYieldsTheValidShorterAceTheGeneratorExpects_observation() {
        List<String> violations = new ArrayList<>();
        int boundaries = 0;
        for (Gen g : CORPUS_A) {
            for (Map.Entry<Integer, Ace> e : g.complete.entrySet()) {
                int k = e.getKey();
                if (k >= g.t.size()) continue;
                List<String> cut = new ArrayList<>(g.t.subList(0, k));
                String ctx = "seed=" + SEED_A + " boundary-cut@" + k;
                Ace a = parseOne(join(cut), violations, ctx);
                boundaries++;
                if (a == null) continue;
                if (!e.getValue().equals(a)) {
                    violations.add(ctx + " expected=" + e.getValue() + " actual=" + a + " :: " + join(cut));
                }
            }
        }
        assertTrue(boundaries > 1500, "boundaries " + boundaries);
        assertClean(violations, "boundary cut");
    }

    // ------------------------------------------------------------------------------------------------ 3c. replacements

    private static final String[] BAD_ACTIONS = {"allow", "PERMIT", "Deny", "accept", NONCE, "remark", "permit-ip"};
    private static final String[] BAD_PROTOCOLS = {NONCE, "tcpx", "TCP", "ipv4", "256", "999", "1000", "0256", "-1",
        "1.5", "0x10", "65535", "ip-tcp"};
    private static final String[] BAD_IPS = {"192.0.2.256", "192.0.2", "192.0.2.1.5", "192.0.2.", "192.0.2.01",
        "1920.0.2.1", "192.0.2.a", "192.0.2.-1", "192.0.2.1/24", ".0.2.1", "300.0.2.1"};
    private static final String[] BAD_MASKS = {"255.255.256.0", "255.255.255", "255.255.255.0.0", "255.255.255.",
        "255.255.255.00", "/24", "24", "mask", "255.255.255.0/24"};
    private static final String[] BAD_ALIASES = {"UNDEF-ALIAS", "alias-a", "ALIAS_A"};
    private static final String[] BAD_V6 = {"2001:db8::/129", "2001:db8::/", "2001:zz8::/32", "/32", "2001:db8::/-1",
        "2001:db8::/1234"};

    private static void expectUnparsed(List<String> tokens, List<String> violations, String ctx, Map<String, Integer> counts,
            String key) {
        Ace a = parseOne(join(tokens), violations, ctx);
        if (a == null) return;
        counts.merge(key, 1, Integer::sum);
        if (!a.unparsed()) {
            violations.add(ctx + " DEFECT accepted: " + a + " :: " + join(tokens));
            return;
        }
        checkUnparsedShape(a, tokens, violations, ctx);
    }

    @Test
    void unknownActionUnknownProtocolMalformedAddressAndMaskAreUnparsedWithTheDocumentedAction() {
        List<String> violations = new ArrayList<>();
        Map<String, Integer> counts = new TreeMap<>();
        for (Gen g : CORPUS_A) {
            String ctx = "seed=" + SEED_A + " replace";
            for (String bad : BAD_ACTIONS) {
                List<String> m = new ArrayList<>(g.t);
                m.set(3, bad);
                expectUnparsed(m, violations, ctx + " action=" + bad, counts, "action");
            }
            for (String bad : BAD_PROTOCOLS) {
                List<String> m = new ArrayList<>(g.t);
                m.set(4, bad);
                expectUnparsed(m, violations, ctx + " protocol=" + bad, counts, "protocol");
            }
            for (int pos : g.ipPos) {
                for (String bad : BAD_IPS) {
                    List<String> m = new ArrayList<>(g.t);
                    m.set(pos, bad);
                    expectUnparsed(m, violations, ctx + " ip=" + bad, counts, "ip");
                }
            }
            for (int pos : g.maskPos) {
                for (String bad : BAD_MASKS) {
                    List<String> m = new ArrayList<>(g.t);
                    m.set(pos, bad);
                    expectUnparsed(m, violations, ctx + " mask=" + bad, counts, "mask");
                }
            }
            for (int pos : g.aliasPos) {
                for (String bad : BAD_ALIASES) {
                    List<String> m = new ArrayList<>(g.t);
                    m.set(pos, bad);
                    expectUnparsed(m, violations, ctx + " alias=" + bad, counts, "alias");
                }
            }
            for (int pos : g.v6Pos) {
                for (String bad : BAD_V6) {
                    List<String> m = new ArrayList<>(g.t);
                    m.set(pos, bad);
                    expectUnparsed(m, violations, ctx + " v6=" + bad, counts, "v6");
                }
            }
        }
        for (String key : new String[] {"action", "protocol", "ip", "mask", "alias", "v6"}) {
            assertTrue(counts.getOrDefault(key, 0) > 200, key + " replacements " + counts);
        }
        assertClean(violations, "replacements");
    }

    @Test
    void protocolNumberBoundsAreZeroToTwoFiftyFiveWithAtMostThreeDigits_observation() {
        for (String ok : new String[] {"0", "1", "255", "007"}) {
            Ace a = AsaConfigPolicyParser.parse("access-list A extended permit " + ok + " any any\n")
                    .acls().get("A").get(0);
            assertFalse(a.unparsed(), ok);
            assertEquals(new ProtocolSpec("number", ok), a.protocol(), ok);
        }
        for (String bad : new String[] {"256", "999", "1000", "0256", "-1", "1.5", "0x10", "+5", "٣"}) {
            Ace a = AsaConfigPolicyParser.parse("access-list A extended permit " + bad + " any any\n")
                    .acls().get("A").get(0);
            assertTrue(a.unparsed(), bad);
            assertEquals("permit", a.action(), bad);
        }
    }

    // ------------------------------------------------------------------------------------------------ 3d. ACL types

    @Test
    void aclTypesOtherThanExtendedAreAlwaysUnparsedAndKeepTheirType() {
        List<String> violations = new ArrayList<>();
        int checked = 0;
        for (Gen g : CORPUS_A) {
            for (String type : new String[] {"standard", "ethertype", "webtype", "advanced", "Extended", "extended-x", NONCE}) {
                List<String> m = new ArrayList<>(g.t);
                m.set(2, type);
                Ace a = parseOne(join(m), violations, "seed=" + SEED_A + " type=" + type);
                checked++;
                if (a == null) continue;
                if (!a.unparsed()) violations.add("type " + type + " parsed: " + a + " :: " + join(m));
                checkUnparsedShape(a, m, violations, "type=" + type);
            }
        }
        assertTrue(checked >= 10000, "checked " + checked);
        assertClean(violations, "non-extended types");
    }

    // ------------------------------------------------------------------------------------------------ 4. line accounting

    private static final String[] UNRELATED_CHUNKS = {
        "hostname FW-TANGO-04",
        "domain-name lab.example.test",
        "logging buffered 4",
        "ntp server 192.0.2.5",
        "mtu outside 1500",
        "route outside 0.0.0.0 0.0.0.0 192.0.2.1 1",
        "ssh 192.0.2.0 255.255.255.0 inside",
        "interface GigabitEthernet0/0\n nameif outside\n security-level 0",
        "interface GigabitEthernet0/1\n nameif inside\n security-level 100",
        "access-group ACL-01 in interface outside",
        "access-group ACL-02 in interface inside",
        "access-group ACL-03 global",
        "!",
        ": end-of-block marker"};

    private static final class Built {
        final String text;
        final Map<String, List<Ace>> expected;
        final int aceLines;
        final List<String> aceTexts;

        Built(String text, Map<String, List<Ace>> expected, int aceLines, List<String> aceTexts) {
            this.text = text;
            this.expected = expected;
            this.aceLines = aceLines;
            this.aceTexts = aceTexts;
        }
    }

    /** ACEs in a fixed order with seeded remarks and seeded unrelated chunks around them. */
    private static Built buildConfig(List<Gen> aces, long chunkSeed, long remarkSeed, Set<Integer> mutatedIdx) {
        Random rc = new Random(chunkSeed);
        Random rr = new Random(remarkSeed);
        StringBuilder sb = new StringBuilder(PREAMBLE);
        Map<String, List<String>> pending = new LinkedHashMap<>();
        Map<String, List<Ace>> expected = new LinkedHashMap<>();
        List<String> aceTexts = new ArrayList<>();
        int aceLines = 0;
        for (int i = 0; i < aces.size(); i++) {
            Gen g = aces.get(i);
            if (rr.nextInt(100) < 25) {
                int n = 1 + rr.nextInt(2);
                for (int j = 0; j < n; j++) {
                    String text = "remark text " + i + "." + j + " permit deny extended inactive";
                    sb.append("access-list ").append(g.acl).append(" remark ").append(text).append('\n');
                    pending.computeIfAbsent(g.acl, k -> new ArrayList<>()).add(text);
                    if (rc.nextInt(3) == 0) sb.append(UNRELATED_CHUNKS[rc.nextInt(UNRELATED_CHUNKS.length)]).append('\n');
                }
            }
            if (rr.nextInt(100) < 5) {
                String other = ACLS[rr.nextInt(ACLS.length)];
                String text = "remark for another acl " + i;
                sb.append("access-list ").append(other).append(" remark ").append(text).append('\n');
                pending.computeIfAbsent(other, k -> new ArrayList<>()).add(text);
            }
            while (rc.nextInt(100) < 30) {
                sb.append(UNRELATED_CHUNKS[rc.nextInt(UNRELATED_CHUNKS.length)]).append('\n');
            }
            String line;
            Ace want;
            List<String> remarks = pending.containsKey(g.acl) ? List.copyOf(pending.remove(g.acl)) : List.of();
            if (mutatedIdx.contains(i)) {
                List<String> m = insert(g.t, g.t.size(), NONCE, NONCE);
                line = join(m);
                want = new Ace(g.acl, "extended", expectedUnparsedAction(m), null, null, null, null, null, null,
                        List.of(), List.of(), false, null, m.contains("inactive"), remarks, true);
            } else {
                line = g.line();
                want = g.ace(g.acl, remarks);
            }
            sb.append(line).append('\n');
            aceTexts.add(line);
            aceLines++;
            expected.computeIfAbsent(g.acl, k -> new ArrayList<>()).add(want);
        }
        return new Built(sb.toString(), expected, aceLines, aceTexts);
    }

    @Test
    void mixedConfigurationCountsEveryNonRemarkAccessListLineExactlyOnceAndAttachesRemarksOnce() {
        List<Gen> aces = CORPUS_A.subList(0, 600);
        Set<Integer> mutated = new HashSet<>();
        Random pick = new Random(SEED_A + 4);
        for (int i = 0; i < 120; i++) mutated.add(pick.nextInt(aces.size()));
        Built b = buildConfig(aces, SEED_A + 1, SEED_A + 2, mutated);
        AsaPolicyConfig c = AsaConfigPolicyParser.parse(b.text);
        assertEquals(b.aceLines, c.counters().parsedAces() + c.counters().unparsedAces(), "seed=" + SEED_A);
        assertEquals(mutated.size(), c.counters().unparsedAces(), "seed=" + SEED_A);
        assertEquals(b.expected, c.acls(), "seed=" + SEED_A + " ACEs and remarks per ACL");
        long remarkCarrying = allAces(c).stream().filter(a -> !a.remarks().isEmpty()).count();
        assertTrue(remarkCarrying > 50, "remark-carrying ACEs " + remarkCarrying);
    }

    @Test
    void shufflingUnrelatedLinesDoesNotChangeAnyAceResult() {
        List<Gen> aces = CORPUS_A.subList(0, 400);
        Set<Integer> mutated = new HashSet<>(List.of(3, 17, 40, 41, 99, 150, 151, 300));
        Built first = buildConfig(aces, 11, 7, mutated);
        Built second = buildConfig(aces, 12, 7, mutated);
        assertFalse(first.text.equals(second.text), "the two configurations must differ in their unrelated lines");
        AsaPolicyConfig a = AsaConfigPolicyParser.parse(first.text);
        AsaPolicyConfig b = AsaConfigPolicyParser.parse(second.text);
        assertEquals(a.acls(), b.acls(), "seed=" + SEED_A);
        assertEquals(a.counters().parsedAces(), b.counters().parsedAces());
        assertEquals(a.counters().unparsedAces(), b.counters().unparsedAces());
        assertEquals(first.expected, a.acls());
    }

    @Test
    void oneMutatedAceNeverChangesTheResultIndexOrPositionOfItsNeighbours() {
        List<Gen> aces = CORPUS_A.subList(0, 300);
        Built base = buildConfig(aces, 21, 22, Set.of());
        AsaPolicyConfig baseParsed = AsaConfigPolicyParser.parse(base.text);
        assertEquals(0, baseParsed.counters().unparsedAces());
        List<String> violations = new ArrayList<>();
        for (int k = 0; k < aces.size(); k += 7) {
            Built mutated = buildConfig(aces, 21, 22, Set.of(k));
            AsaPolicyConfig m = AsaConfigPolicyParser.parse(mutated.text);
            if (m.counters().parsedAces() != baseParsed.counters().parsedAces() - 1
                    || m.counters().unparsedAces() != 1) {
                violations.add("mutate " + k + " counters " + m.counters());
            }
            for (Map.Entry<String, List<Ace>> e : baseParsed.acls().entrySet()) {
                List<Ace> before = e.getValue();
                List<Ace> after = m.acls().get(e.getKey());
                if (after == null || after.size() != before.size()) {
                    violations.add("mutate " + k + " acl " + e.getKey() + " changed length");
                    continue;
                }
                for (int i = 0; i < before.size(); i++) {
                    boolean isMutated = after.get(i).unparsed();
                    if (isMutated) {
                        // same position, same remarks as before: the unparsed ACE consumed exactly its own remarks
                        if (!after.get(i).remarks().equals(before.get(i).remarks())
                                || !after.get(i).aclName().equals(before.get(i).aclName())) {
                            violations.add("mutate " + k + " unparsed ACE changed its remarks or ACL name");
                        }
                    } else if (!before.get(i).equals(after.get(i))) {
                        violations.add("mutate " + k + " neighbour " + e.getKey() + "#" + i + " changed");
                    }
                }
            }
        }
        assertClean(violations, "neighbour isolation, seed " + SEED_A);
    }

    @Test
    void crlfLineEndsAndTrailingSpacesParseLikeTheBaseConfiguration() {
        List<Gen> aces = CORPUS_A.subList(0, 300);
        Built b = buildConfig(aces, 31, 32, new HashSet<>(List.of(5, 6, 77)));
        AsaPolicyConfig base = AsaConfigPolicyParser.parse(b.text);
        AsaPolicyConfig crlf = AsaConfigPolicyParser.parse(b.text.replace("\n", "\r\n"));
        AsaPolicyConfig trailing = AsaConfigPolicyParser.parse(b.text.replace("\n", "   \n"));
        AsaPolicyConfig both = AsaConfigPolicyParser.parse(b.text.replace("\n", " \t \r\n"));
        for (AsaPolicyConfig other : List.of(crlf, trailing, both)) {
            assertEquals(base.acls(), other.acls());
            assertEquals(base.counters(), other.counters());
        }
    }

    @Test
    void aTabBetweenTokensReadsLikeASpace_observation() {
        List<String> violations = new ArrayList<>();
        for (int i = 0; i < 300; i++) {
            Gen g = CORPUS_A.get(i);
            Ace spaced = parseOne(g.line(), violations, "tab-baseline");
            Ace tabbed = parseOne(String.join("\t", g.t), violations, "tab");
            if (spaced == null || tabbed == null) continue;
            if (!spaced.equals(tabbed)) violations.add("tab changed the result :: " + g.line());
        }
        assertClean(violations, "tab between tokens");
    }

    @Test
    void anIndentedAccessListLineOutsideABlockIsNotAnAceAtAll_observation() {
        // Observation: a leading space makes the line a block child. With no open block it is skipped without a
        // counter and without an unparsed ACE (the same class of silent gap G1046 closed for ACL uses).
        AsaPolicyConfig c = AsaConfigPolicyParser.parse(PREAMBLE + " access-list A extended deny ip any any\n");
        assertEquals(0, c.counters().parsedAces());
        assertEquals(0, c.counters().unparsedAces());
        assertTrue(allAces(c).isEmpty());
    }

    @Test
    void aUserNameFollowedByABareAddressIsAmbiguousAndUnparsed_observation() {
        // consumeIdentityName: an unquoted name runs until the next criterion keyword; a bare IPv4 or alias after it
        // could be a name word or the source address, so the ACE stays unparsed (A0-ASA-16, fail closed).
        String user = "LAB" + SLASH + "usr11";
        Ace bare = AsaConfigPolicyParser.parse("access-list A extended permit ip user " + user
                + " 192.0.2.0 255.255.255.0 any\n").acls().get("A").get(0);
        assertTrue(bare.unparsed());
        Ace host = AsaConfigPolicyParser.parse("access-list A extended permit ip user " + user
                + " host 192.0.2.1 any\n").acls().get("A").get(0);
        assertFalse(host.unparsed());
        assertEquals(List.of(user), host.users());
    }

    @Test
    void aUserNameFollowedByAnIpv6PrefixIsAmbiguousAndUnparsed_regression() {
        // Found by this oracle: the IPv6 prefix was swallowed into the user name ('<name> 2001:db8::/32'), the next
        // token became the source and the ACE parsed with a wider source than the line wrote.
        String user = "LAB" + SLASH + "usr12";
        for (String id : new String[] {"user", "user-group"}) {
            Ace a = AsaConfigPolicyParser.parse("access-list A extended permit ip " + id + " " + user
                    + " 2001:db8::/32 any any\n").acls().get("A").get(0);
            assertTrue(a.unparsed(), id);
            Ace b = AsaConfigPolicyParser.parse("access-list A extended permit tcp " + id + " " + user
                    + " 2001:db8::/32 eq 80 any eq 443\n").acls().get("A").get(0);
            assertTrue(b.unparsed(), id);
        }
    }

    @Test
    void aSecondTimeRangeInactiveOrLogClauseIsUnparsed_regression() {
        // Found by this oracle: the second clause overwrote or repeated the first and the first vanished.
        for (String tail : new String[] {"time-range T1 time-range T2", "inactive inactive", "log log",
                "log 4 interval 30 log", "inactive time-range T1 inactive", "time-range T1 inactive time-range T1"}) {
            Ace a = AsaConfigPolicyParser.parse("access-list A extended permit tcp any any eq 80 " + tail + "\n")
                    .acls().get("A").get(0);
            assertTrue(a.unparsed(), tail);
            assertEquals("permit", a.action(), tail);
        }
    }

    @Test
    void aTwoTokenAccessListLineIsNotCountedAsAnAce_observation() {
        AsaPolicyConfig c = AsaConfigPolicyParser.parse("access-list ACL-01\naccess-list ACL-01 extended\n");
        assertEquals(0, c.counters().parsedAces());
        assertEquals(1, c.counters().unparsedAces());
        assertEquals(1, c.counters().unknownTopLevelPolicyLines());
    }

    // ------------------------------------------------------------------------------------------------ observations

    @Test
    void tailOptionOrderIsFreeAndAnIcmpTypeIsAFreeWord_observation() {
        Ace a = AsaConfigPolicyParser.parse("access-list A extended permit tcp any any eq 80 inactive time-range T log\n")
                .acls().get("A").get(0);
        assertFalse(a.unparsed());
        assertTrue(a.inactive() && a.log());
        assertEquals("T", a.timeRange());
        Ace icmp = AsaConfigPolicyParser.parse("access-list A extended permit icmp any any " + NONCE + "\n")
                .acls().get("A").get(0);
        assertFalse(icmp.unparsed());
        assertEquals(NONCE, icmp.icmpType());
    }

    @Test
    void aNumericIcmpCodeAfterTheTypeIsReadAndNotCarried_observation() {
        Ace plain = AsaConfigPolicyParser.parse("access-list A extended permit icmp any any echo\n").acls().get("A").get(0);
        Ace coded = AsaConfigPolicyParser.parse("access-list A extended permit icmp any any echo 99\n").acls().get("A").get(0);
        assertFalse(coded.unparsed());
        assertEquals(plain.icmpType(), coded.icmpType());
        assertEquals(plain, coded, "the code 99 is not in the Ace: a narrower line reads as the whole type");
    }

    @Test
    void aMaskThatIsNotContiguousParsesAndTheMapperMakesItUnsupported_observation() {
        String cfg = "access-list A extended permit ip 192.0.2.0 255.0.255.0 any\n"
                + "access-list A extended permit ip 192.0.2.1 198.51.100.7 any\n"
                + "interface GigabitEthernet0/0\n nameif outside\n security-level 0\n"
                + "access-group A in interface outside\n";
        AsaPolicyConfig c = AsaConfigPolicyParser.parse(cfg);
        assertEquals(2, c.counters().parsedAces());
        assertEquals(new AddressSpec("subnet", "192.0.2.0", "255.0.255.0"), c.acls().get("A").get(0).source());
        PolicySnapshot s = AsaPolicyMapper.map("dev-asa-01", "FW-TANGO-04", "2026-11-29T00:00:00Z", "artefact-01", c);
        Section sec = s.sections().get(0);
        for (Rule rule : sec.rules()) {
            assertEquals(1, rule.source().refs().size());
            PolicyObject src = s.objects().get(rule.source().refs().get(0));
            assertNotNull(src);
            assertEquals("UNSUPPORTED", src.status(), "a non-contiguous mask must never resolve to a range");
        }
    }

    @Test
    void anUnparsedAceTakesItsInactiveFlagFromATokenSearch_observation() {
        // Question for the PO: 'inactive' as an object or time-range NAME on an otherwise unparsed ACE disables the
        // rule in the snapshot (enabled=false), and the lookup skips disabled rules instead of answering UNKNOWN.
        String cfg = "access-list A extended deny tcp any object inactive eq 80 " + NONCE + "\n";
        Ace a = AsaConfigPolicyParser.parse(cfg).acls().get("A").get(0);
        assertTrue(a.unparsed());
        assertTrue(a.inactive());
        String real = "access-list A extended deny ip any any " + NONCE + " inactive\n";
        assertTrue(AsaConfigPolicyParser.parse(real).acls().get("A").get(0).inactive());
    }

    // ------------------------------------------------------------------------------------------------ 5. mapper

    private static String mapperConfig(List<String> aceLines) {
        StringBuilder sb = new StringBuilder(PREAMBLE);
        sb.append("interface GigabitEthernet0/0\n nameif outside\n security-level 0\n");
        sb.append("interface GigabitEthernet0/1\n nameif inside\n security-level 100\n");
        for (String l : aceLines) sb.append(l).append('\n');
        sb.append("access-group ACL-M in interface outside\n");
        return sb.toString();
    }

    /** A line that the generator knows is not a valid ACE, for the mapper test. */
    private static List<String> breakLine(Gen g, Random r) {
        List<String> m = new ArrayList<>(g.t);
        switch (r.nextInt(7)) {
            case 0 -> m.set(3, BAD_ACTIONS[r.nextInt(BAD_ACTIONS.length)]);
            case 1 -> m.set(4, BAD_PROTOCOLS[r.nextInt(BAD_PROTOCOLS.length)]);
            case 2 -> {
                List<Integer> cuts = new ArrayList<>(g.needsArg);
                if (cuts.isEmpty()) {
                    m.add(NONCE);
                    m.add(NONCE);
                } else {
                    int idx = cuts.get(r.nextInt(cuts.size()));
                    return new ArrayList<>(g.t.subList(0, idx + 1));
                }
            }
            case 3 -> m.set(2, new String[] {"standard", "ethertype", "webtype", "advanced"}[r.nextInt(4)]);
            case 4 -> {
                if (!g.ipPos.isEmpty()) {
                    m.set(g.ipPos.get(r.nextInt(g.ipPos.size())), BAD_IPS[r.nextInt(BAD_IPS.length)]);
                } else {
                    m.add(NONCE);
                    m.add(NONCE);
                }
            }
            case 5 -> {
                m.add(NONCE);
                m.add(NONCE);
            }
            default -> {
                // unknown token before a random token past the protocol (never at an ICMP or user-name slot)
                int p = 5 + r.nextInt(Math.max(1, m.size() - 4));
                p = Math.min(p, m.size());
                if (slotAt(g, p) == Slot.NONE) m.add(p, NONCE);
                else m.add(NONCE);
                m.add(NONCE);
            }
        }
        return m;
    }

    @Test
    void anUnparsedAceReachesTheSnapshotAsAnUnresolvedRuleNeverAsADecidedMatch() {
        int unparsedRules = 0;
        int parsedRules = 0;
        List<String> violations = new ArrayList<>();
        for (int n = 0; n < 200; n++) {
            Random r = new Random(SEED_A * 31 + n);
            int count = 5 + r.nextInt(4);
            List<String> lines = new ArrayList<>();
            for (int i = 0; i < count; i++) {
                Gen g = generate(r, "ACL-M");
                lines.add(r.nextInt(100) < 45 ? join(breakLine(g, r)) : g.line());
            }
            String ctx = "seed=" + (SEED_A * 31 + n);
            AsaPolicyConfig c = AsaConfigPolicyParser.parse(mapperConfig(lines));
            List<Ace> aces = c.acls().get("ACL-M");
            PolicySnapshot s = AsaPolicyMapper.map("dev-asa-01", "FW-TANGO-04", "2026-11-29T00:00:00Z", "artefact-01", c);
            Section section = s.sections().stream().filter(x -> "outside in".equals(x.name())).findFirst().orElse(null);
            if (section == null || section.rules().size() != aces.size()) {
                violations.add(ctx + " rules do not follow the ACEs one to one");
                continue;
            }
            for (int i = 0; i < aces.size(); i++) {
                Ace a = aces.get(i);
                Rule rule = section.rules().get(i);
                if (rule.number() != i + 1) violations.add(ctx + " rule number " + rule.number() + " at " + i);
                if (!a.action().equals(rule.action())) violations.add(ctx + " action " + a.action() + " vs " + rule.action());
                boolean flagged = rule.extras().containsKey("asa-unparsed");
                if (flagged != a.unparsed()) violations.add(ctx + " asa-unparsed flag disagrees :: " + lines.get(i));
                if (a.unparsed()) {
                    unparsedRules++;
                    for (var cell : List.of(rule.source(), rule.destination(), rule.service())) {
                        if (cell.refs().size() != 1 || cell.negated()) {
                            violations.add(ctx + " unparsed rule cell is not one unresolved reference :: " + lines.get(i));
                            continue;
                        }
                        PolicyObject o = s.objects().get(cell.refs().get(0));
                        if (o == null || !"unresolved".equals(o.type()) || !"UNRESOLVED".equals(o.status())
                                || !o.members().isEmpty() || !o.values().isEmpty()) {
                            violations.add(ctx + " DEFECT unparsed rule cell resolves to " + o + " :: " + lines.get(i));
                        }
                    }
                    if (!"permit".equals(rule.action()) && !"deny".equals(rule.action()) && !"UNKNOWN".equals(rule.action())) {
                        violations.add(ctx + " unparsed rule action " + rule.action());
                    }
                } else {
                    parsedRules++;
                }
            }
            long flagged = section.rules().stream().filter(x -> x.extras().containsKey("asa-unparsed")).count();
            if (flagged != c.counters().unparsedAces()) violations.add(ctx + " flagged rules " + flagged + " vs counter");
        }
        assertTrue(unparsedRules > 300, "unparsed rules " + unparsedRules);
        assertTrue(parsedRules > 300, "parsed rules " + parsedRules);
        assertClean(violations, "mapper");
    }

    // ------------------------------------------------------------------------------------------------ 6. non-vacuity

    @Test
    void theGeneratorReachesEveryProtocolAddressPortOperatorIdentityAndTailFormOften() {
        Map<String, Integer> counts = new TreeMap<>();
        for (Gen g : CORPUS_A) for (String f : g.features) counts.merge(f, 1, Integer::sum);
        String[] required = {
            "proto:ip", "proto:tcp", "proto:udp", "proto:icmp", "proto:icmp6", "proto:literal-other", "proto:number",
            "proto:object-group", "proto:object",
            "src:any", "src:any4", "src:any6", "src:host", "src:host-alias", "src:subnet", "src:subnet-alias", "src:object",
            "src:object-group", "src:interface", "src:ipv6",
            "dst:any", "dst:any4", "dst:any6", "dst:host", "dst:host-alias", "dst:subnet", "dst:subnet-alias", "dst:object",
            "dst:object-group", "dst:interface", "dst:ipv6",
            "sport:eq", "sport:lt", "sport:gt", "sport:neq", "sport:range", "sport:object-group",
            "dport:eq", "dport:lt", "dport:gt", "dport:neq", "dport:range", "dport:object-group",
            "icmp:type", "icmp:group",
            "ident:user", "ident:user-group", "ident:object-group-user", "ident:security-group-name",
            "ident:security-group-tag", "ident:object-group-security",
            "tail:log", "tail:log-disable", "tail:log-default", "tail:log-level", "tail:log-interval",
            "tail:log-interval-only", "tail:time-range", "tail:inactive"};
        for (String f : required) {
            assertTrue(counts.getOrDefault(f, 0) >= 25, f + " only " + counts.getOrDefault(f, 0) + " of " + CORPUS_SIZE + " :: " + counts);
        }
        long permits = CORPUS_A.stream().filter(g -> "permit".equals(g.action)).count();
        assertTrue(permits > 600 && permits < 900, "permit/deny balance " + permits);
        Set<String> acls = new TreeSet<>();
        for (Gen g : CORPUS_A) acls.add(g.acl);
        assertEquals(12, acls.size());
    }

    @Test
    void theTwoSeedsProduceDifferentCorporaAndTheSameSeedTheSameCorpus() {
        assertFalse(CORPUS_A.get(0).line().equals(CORPUS_B.get(0).line()) && CORPUS_A.get(1).line().equals(CORPUS_B.get(1).line()));
        List<Gen> again = corpus(SEED_A, 50);
        for (int i = 0; i < 50; i++) assertEquals(CORPUS_A.get(i).line(), again.get(i).line());
        assertNull(null);
    }
}
