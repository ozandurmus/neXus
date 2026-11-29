package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.CollectionFailure;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Cell;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Metadata;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.PolicyObject;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Section;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Target;
import com.securityexpert.nexus.ui2.service.policy.PolicyNormalization.Budget;
import com.securityexpert.nexus.ui2.service.policy.ZoneMatrixPolicyBridge.IpRange;
import com.securityexpert.nexus.ui2.service.policy.ZoneMatrixPolicyBridge.NatRuleBound;
import com.securityexpert.nexus.ui2.service.policy.ZoneMatrixPolicyBridge.OtherLayersVerdict;
import com.securityexpert.nexus.ui2.service.policy.ZoneMatrixPolicyBridge.UlaRange;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * Direct tests of the three helpers split out of {@link ZoneMatrixPolicyBridge}: {@link ZoneMatrixUlaRanges} (zone
 * definition gap, {@code docs/design/ZONE_MATRIX_CONTRACT.md} section 3), {@link ZoneMatrixNatBounds} (NAT dual view,
 * section 5.6, {@code ZM-14}: a translation that does not resolve can never be COMPLIANT) and
 * {@link ZoneMatrixOrderedLayerLookup} (second ordered layer, section 5.5, {@code ZM-16}).
 *
 * <p>Until now they were reached only end to end through the evaluator tests. Synthetic data only: RFC 3849
 * {@code 2001:db8::/32}, unique-local test blocks from {@code fd00::/8}, RFC 5737 {@code 192.0.2.0/24},
 * {@code 198.51.100.0/24} and {@code 203.0.113.0/24}.</p>
 */
class ZoneMatrixBridgeHelpersTest {
    private static final Cell ANY_CELL = new Cell(List.of("obj-any"), false);
    private static final PolicyObject OBJ_ANY =
            new PolicyObject("obj-any", "ANY", "any", List.of(), List.of("any"), "RESOLVED");
    private static final BigInteger ULA_LO = new BigInteger("fc000000000000000000000000000000", 16);
    private static final BigInteger ULA_HI = new BigInteger("fdffffffffffffffffffffffffffffff", 16);
    private static final long IPV4_MAX = 0xFFFF_FFFFL;

    // ------------------------------------------------------------------ shared builders

    private static PolicyObject obj(String id, String type, String... values) {
        return new PolicyObject(id, id.toUpperCase(), type, List.of(), List.of(values), "RESOLVED");
    }

    private static PolicyObject grp(String id, String... members) {
        return new PolicyObject(id, id.toUpperCase(), "group", List.of(members), List.of(), "RESOLVED");
    }

    private static Metadata meta(String vendor, String... deviceIds) {
        List<Target> targets = new ArrayList<>();
        for (String d : deviceIds) targets.add(new Target(d, "FW-JULIET-06", "vsys1", "IN_SYNC"));
        return new Metadata("pol-1", "src-1", "FW-TANGO-04", vendor, "dom-1", "DOM-BRAVO-02", "POL-1",
                "2026-11-26T11:00:00Z", "art-1", targets);
    }

    private static Rule rule(String id, int num, Boolean enabled, String src, String dst, String svc, String action,
            Map<String, List<String>> extras) {
        return new Rule(id, "uid-" + id, num, "Rule-" + id, enabled,
                new Cell(List.of(src), false), new Cell(List.of(dst), false),
                new Cell(List.of(svc), false), new Cell(List.of(), false), action, "Log", "", extras);
    }

    private static long ip(int a, int b, int c, int d) {
        return ((long) a << 24) | ((long) b << 16) | ((long) c << 8) | d;
    }

    private static IpRange host(int a, int b, int c, int d) {
        return new IpRange(ip(a, b, c, d), ip(a, b, c, d));
    }

    // ------------------------------------------------------------------ 1. ZoneMatrixUlaRanges

    /** Independent oracle: intersection of an IPv6 block with fc00::/7 computed with BigInteger only. */
    private static List<UlaRange> oracle(String addrHex, int prefix) {
        if (prefix < 0 || prefix > 128) return List.of();
        BigInteger ip = new BigInteger(addrHex, 16);
        BigInteger hostMask = BigInteger.ONE.shiftLeft(128 - prefix).subtract(BigInteger.ONE);
        BigInteger start = ip.and(hostMask.not());
        BigInteger end = start.add(hostMask);
        BigInteger lo = start.max(ULA_LO);
        BigInteger hi = end.min(ULA_HI);
        return lo.compareTo(hi) <= 0 ? List.of(new UlaRange(lo, hi)) : List.of();
    }

    private static List<UlaRange> collect(Map<String, PolicyObject> objects, List<String> refs) {
        List<UlaRange> out = new ArrayList<>();
        ZoneMatrixUlaRanges.collectUlaRanges(objects, refs, new HashSet<>(), out, new Budget(1_000_000));
        return out;
    }

    private static List<UlaRange> collectOne(String value) {
        return collect(Map.of("o", obj("o", "host", value)), List.of("o"));
    }

    /** {value spelling, address as 32 hex digits, prefix}. */
    static Stream<Arguments> ulaCidrCases() {
        String zero = "00000000000000000000000000000000";
        return Stream.of(
                Arguments.of("fc00::/7", "fc000000000000000000000000000000", 7),
                Arguments.of("fd00::/8", "fd000000000000000000000000000000", 8),
                Arguments.of("fd12:3456:789a::/48", "fd123456789a00000000000000000000", 48),
                // host bits set in the stored address: the range is the whole network, not the address
                Arguments.of("fd12:3456:789a:1::7/64", "fd123456789a00010000000000000007", 64),
                Arguments.of("fe00::/9", "fe000000000000000000000000000000", 9),
                Arguments.of("2001:db8::/32", "20010db8000000000000000000000000", 32),
                // below the block edge by one network: no overlap, nothing to list
                Arguments.of("fa00::/6", "fa000000000000000000000000000000", 6),
                Arguments.of("fb00::/8", "fb000000000000000000000000000000", 8),
                // above the block edge by one network
                Arguments.of("fe00::/8", "fe000000000000000000000000000000", 8),
                Arguments.of("fe00::/7", "fe000000000000000000000000000000", 7),
                // straddling the edge: clipped to the block, never widened
                Arguments.of("fc00::/6", "fc000000000000000000000000000000", 6),
                Arguments.of("fc00::/5", "fc000000000000000000000000000000", 5),
                Arguments.of("f000::/4", "f0000000000000000000000000000000", 4),
                Arguments.of("::/0", zero, 0),
                Arguments.of("fd00::/128", "fd000000000000000000000000000000", 128),
                // single-address edges of the block
                Arguments.of("fc00::/128", "fc000000000000000000000000000000", 128),
                Arguments.of("fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128", "fdffffffffffffffffffffffffffffff", 128),
                Arguments.of("fbff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128", "fbffffffffffffffffffffffffffffff", 128),
                Arguments.of("fe00::/128", "fe000000000000000000000000000000", 128),
                Arguments.of("2001:db8::1/128", "20010db8000000000000000000000001", 128));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("ulaCidrCases")
    void cidrIsIntersectedWithTheUlaBlockLikeTheBigIntegerOracle(String cidr, String hex, int prefix) {
        List<UlaRange> expected = oracle(hex, prefix);
        assertEquals(expected, collectOne("ipv6-address: " + cidr), cidr);
        for (UlaRange r : collectOne("ipv6-address: " + cidr)) {
            assertTrue(r.start().compareTo(ULA_LO) >= 0 && r.end().compareTo(ULA_HI) <= 0, "never wider than fc00::/7");
        }
    }

    @Test
    void blockEdgeCasesHaveTheExpectedShape() {
        assertEquals(List.of(new UlaRange(ULA_LO, ULA_HI)), collectOne("ipv6-address: fc00::/7"));
        assertEquals(List.of(new UlaRange(new BigInteger("fd000000000000000000000000000000", 16), ULA_HI)),
                collectOne("ipv6-address: fd00::/8"));
        assertEquals(List.of(), collectOne("ipv6-address: fe00::/9"));
        assertEquals(List.of(), collectOne("ipv6-address: 2001:db8::/32"));
        assertEquals(List.of(), collectOne("ipv6-address: fa00::/6"));
        assertEquals(List.of(new UlaRange(ULA_LO, ULA_HI)), collectOne("ipv6-address: fc00::/6"));
        assertEquals(List.of(new UlaRange(ULA_LO, ULA_HI)), collectOne("ipv6-address: ::/0"));
    }

    @Test
    void hostAddressWithoutPrefixIsASingleAddressRange() {
        BigInteger a = new BigInteger("fd123456789a00010000000000000007", 16);
        assertEquals(List.of(new UlaRange(a, a)), collectOne("ipv6-address: fd12:3456:789a:1::7"));
        assertEquals(List.of(new UlaRange(a, a)), collectOne("ipv6-address: fd12:3456:789a:1::7/128"));
        assertEquals(List.of(), collectOne("ipv6-address: 2001:db8::7"));
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "ipv6-address: fd00::/129", "ipv6-address: fd00::/-1", "ipv6-address: fd00::/abc", "ipv6-address: fd00::/",
            "ipv6-address: fd00::/ 8", "ipv6-address: fd00::/8/8", "ipv6-address: fd00::/1000000000000"})
    void invalidPrefixIsIgnoredNeverClampedOrWidened(String value) {
        assertEquals(List.of(), collectOne(value), value);
    }

    @Test
    void allFourValueSpellingsAreRecognisedAndAgree() {
        BigInteger lo = new BigInteger("fd120000000000000000000000000000", 16);
        BigInteger hi = new BigInteger("fd12ffffffffffffffffffffffffffff", 16);
        List<UlaRange> expected = List.of(new UlaRange(lo, hi));
        assertEquals(expected, collectOne("ipv6-address: fd12::/16"));
        assertEquals(expected, collectOne("ip-netmask: fd12::/16"));
        assertEquals(expected, collectOne("fd12::/16"));
        // subnet6 and mask-length6 are joined, in either stored order
        assertEquals(expected, collect(Map.of("o", obj("o", "network", "subnet6: fd12::", "mask-length6: 16")), List.of("o")));
        assertEquals(expected, collect(Map.of("o", obj("o", "network", "mask-length6: 16", "subnet6: fd12::")), List.of("o")));
        // half of a pair is nothing, not a guess
        assertEquals(List.of(), collect(Map.of("o", obj("o", "network", "subnet6: fd12::")), List.of("o")));
        assertEquals(List.of(), collect(Map.of("o", obj("o", "network", "mask-length6: 16")), List.of("o")));
        // an ip-netmask without a colon is IPv4 and is not read here
        assertEquals(List.of(), collectOne("ip-netmask: 192.0.2.0/24"));
    }

    @Test
    void ipv4AndIpv4MappedValuesProduceNothing() {
        for (String v : List.of(
                "ipv4-address: 192.0.2.10", "ip-netmask: 192.0.2.0/24", "192.0.2.10", "ipv6-address: 192.0.2.10",
                "ipv6-address: ::ffff:192.0.2.10", "ipv6-address: ::ffff:c000:20a", "ipv6-address: ::ffff:192.0.2.0/120",
                "ip-netmask: ::ffff:192.0.2.0/120", "::ffff:192.0.2.10")) {
            assertEquals(List.of(), collectOne(v), v);
        }
    }

    @Test
    void garbageTextNeverThrowsAndNeverProducesARange() {
        for (String v : List.of(
                "", "ipv6-address: ", "ipv6-address: not-an-address", "ipv6-address: fd00::zz", "ipv6-address: /8",
                "ipv6-address: fd00.example.invalid", "ipv6-address: example.invalid", "ipv6-address: localhost",
                "ip-netmask: :::", "ip-netmask: :", "::::", ":", "protocol:tcp", "name: fd00::1", "subnet6: x", "mask-length6: y",
                "ipv6-address: fd00::1::2", "ipv6-address: 1:2:3:4:5:6:7:8:9", "ipv6-address: \u0000", "ipv6-address: fd00::/8 extra")) {
            assertDoesNotThrow(() -> collectOne(v), v);
            assertEquals(List.of(), collectOne(v), v);
        }
        assertDoesNotThrow(() -> collect(Map.of("o", obj("o", "network", "subnet6: x", "mask-length6: y")), List.of("o")));
    }

    @Test
    void groupMembersAreFollowedAndCyclesTerminate() {
        Map<String, PolicyObject> objects = new LinkedHashMap<>();
        objects.put("u1", obj("u1", "host", "ipv6-address: fd00::1"));
        objects.put("u2", obj("u2", "network", "ipv6-address: fd01::/16"));
        objects.put("v4", obj("v4", "host", "ipv4-address: 192.0.2.1"));
        objects.put("inner", grp("inner", "u2", "missing-member"));
        objects.put("outer", grp("outer", "u1", "inner", "v4"));
        BigInteger a1 = new BigInteger("fd000000000000000000000000000001", 16);
        List<UlaRange> out = collect(objects, List.of("outer"));
        assertEquals(List.of(new UlaRange(a1, a1)).get(0), out.get(0));
        assertEquals(2, out.size());
        assertEquals(oracle("fd010000000000000000000000000000", 16).get(0), out.get(1));

        // a cycle and a self-reference end; an object listed twice is read once
        objects.put("g1", grp("g1", "g2", "u1"));
        objects.put("g2", grp("g2", "g1", "g2", "u2"));
        assertEquals(2, collect(objects, List.of("g1")).size());
        assertEquals(1, collect(objects, List.of("u1", "u1")).size());
        assertEquals(List.of(), collect(objects, List.of("no-such-object")));
        assertEquals(List.of(), collect(objects, List.of()));
    }

    @Test
    void walkStopsAfter512VisitedObjects() {
        Map<String, PolicyObject> objects = new LinkedHashMap<>();
        List<String> refs = new ArrayList<>();
        for (int i = 1; i <= 600; i++) {
            objects.put("o" + i, obj("o" + i, "host", "ipv6-address: fd00::" + Integer.toHexString(i)));
            refs.add("o" + i);
        }
        List<UlaRange> flat = collect(objects, refs);
        assertEquals(512, flat.size(), "the 513th visited object is not read");
        BigInteger last = new BigInteger("fd000000000000000000000000000000", 16).add(BigInteger.valueOf(512));
        assertEquals(new UlaRange(last, last), flat.get(511));

        // a group counts as a visited object itself: 1 group + 511 members
        objects.put("big", grp("big", refs.toArray(new String[0])));
        assertEquals(511, collect(objects, List.of("big")).size());
    }

    @Test
    void anExhaustedBudgetThrowsInsteadOfReturningAPartialList() {
        Map<String, PolicyObject> objects = Map.of("u1", obj("u1", "host", "ipv6-address: fd00::1"));
        List<UlaRange> out = new ArrayList<>();
        Budget empty = new Budget(0);
        assertThrows(PolicyNormalization.Unknown.class,
                () -> ZoneMatrixUlaRanges.collectUlaRanges(objects, List.of("u1"), new HashSet<>(), out, empty));
        assertTrue(out.isEmpty());
    }

    // ------------------------------------------------------------------ 2. ZoneMatrixNatBounds

    private static Map<String, PolicyObject> natObjects() {
        Map<String, PolicyObject> o = new LinkedHashMap<>();
        o.put("obj-any", OBJ_ANY);
        o.put("vip", obj("vip", "host", "ipv4-address: 192.0.2.200"));
        o.put("real", obj("real", "host", "ipv4-address: 198.51.100.50"));
        o.put("real6", obj("real6", "host", "ipv6-address: 2001:db8::50"));
        o.put("orig", new PolicyObject("orig", "Original", "Global", List.of(), List.of("native-type: Global"), "RESOLVED"));
        o.put("https", obj("https", "service-tcp", "protocol: tcp", "port: 443"));
        return o;
    }

    private static Rule cpNat(String id, Boolean enabled, String dst, String action, Map<String, List<String>> extras) {
        return rule(id, 1, enabled, "obj-any", dst, "obj-any", action, extras);
    }

    private static List<NatRuleBound> cpNatBounds(Rule... rules) {
        PolicySnapshot snap = new PolicySnapshot(meta("CP", "gw-1"),
                List.of(new Section("s-nat", "NAT", "CP NAT rulebase", null, List.of(rules))), natObjects());
        return ZoneMatrixNatBounds.extractNatRules(snap, "CP");
    }

    private static void assertUnresolvedNeverLooksResolved(NatRuleBound b) {
        assertTrue(b.unresolved());
        assertEquals(List.of(), b.explicitTranslatedDest(), "no translation is claimed");
        assertEquals(List.of(), b.translatedDest(), "no translation is claimed");
    }

    @Test
    void checkPointNatSkipsRulesThatTranslateNothing() {
        Map<String, List<String>> toReal = Map.of("translated-destination", List.of("real"));
        assertEquals(List.of(), cpNatBounds(cpNat("n1", false, "vip", "static", toReal)), "disabled rule");
        assertEquals(List.of(), cpNatBounds(cpNat("n2", true, "vip", "static", Map.of())), "missing translated-destination");
        assertEquals(List.of(), cpNatBounds(cpNat("n3", true, "vip", "static", Map.of("translated-destination", List.of()))),
                "empty translated-destination");
        assertEquals(List.of(), cpNatBounds(cpNat("n4", true, "vip", "static", Map.of("translated-destination", List.of("orig")))),
                "a single Original translated-destination keeps the packet unchanged");
        // two entries are never read as "Original"
        assertEquals(1, cpNatBounds(cpNat("n5", true, "vip", "static",
                Map.of("translated-destination", List.of("orig", "real")))).size());
        // a non-Original object named differently is a real translation
        assertEquals(1, cpNatBounds(cpNat("n6", true, "vip", "static", toReal)).size());
    }

    @Test
    void checkPointResolvedStaticAndHideRulesGiveResolvedBounds() {
        for (String action : List.of("static", "hide")) {
            List<NatRuleBound> b = cpNatBounds(cpNat("n1", true, "vip", action, Map.of("translated-destination", List.of("real"))));
            assertEquals(1, b.size(), action);
            NatRuleBound n = b.get(0);
            assertFalse(n.unresolved(), action);
            assertEquals(List.of(host(192, 0, 2, 200)), n.originalDest());
            assertEquals(List.of(host(198, 51, 100, 50)), n.translatedDest());
            assertEquals(List.of(host(198, 51, 100, 50)), n.explicitTranslatedDest());
            assertEquals("n1", n.ruleId());
            assertEquals(1, n.ruleNumber());
        }
    }

    @Test
    void checkPointUnresolvedOriginalOrTranslationIsNeverResolved() {
        Map<String, List<String>> toReal = Map.of("translated-destination", List.of("real"));
        for (String action : List.of("static", "hide")) {
            // original destination: missing object, and an any object that is not an address
            for (String dst : List.of("no-such-object", "https")) {
                NatRuleBound n = cpNatBounds(cpNat("n1", true, dst, action, toReal)).get(0);
                assertUnresolvedNeverLooksResolved(n);
            }
        }
        // the unresolved original falls back to the whole IPv4 space: it can only widen, never narrow
        NatRuleBound missing = cpNatBounds(cpNat("n1", true, "no-such-object", "static", toReal)).get(0);
        assertEquals(List.of(new IpRange(0, IPV4_MAX)), missing.originalDest());
        assertTrue(missing.serviceAny() || !missing.originalService().isEmpty());

        // translation does not resolve: missing object, IPv6 object, a group of nothing
        for (String t : List.of("no-such-object", "real6")) {
            NatRuleBound n = cpNatBounds(cpNat("n2", true, "vip", "static", Map.of("translated-destination", List.of(t)))).get(0);
            assertUnresolvedNeverLooksResolved(n);
            assertEquals(List.of(host(192, 0, 2, 200)), n.originalDest(), "the original side keeps its own bound");
        }
        // an action that is neither static nor hide never resolves a translation
        assertUnresolvedNeverLooksResolved(cpNatBounds(cpNat("n3", true, "vip", "dynamic", toReal)).get(0));
        // unknown enabled state is kept (not skipped) and unresolved
        assertUnresolvedNeverLooksResolved(cpNatBounds(cpNat("n4", null, "vip", "static", toReal)).get(0));
    }

    @Test
    void checkPointBoundsKeepTheStoredRuleOrder() {
        Map<String, List<String>> toReal = Map.of("translated-destination", List.of("real"));
        List<NatRuleBound> b = cpNatBounds(
                cpNat("n-b", true, "vip", "static", toReal), cpNat("n-skip", false, "vip", "static", toReal),
                cpNat("n-a", true, "vip", "hide", toReal));
        assertEquals(List.of("n-b", "n-a"), b.stream().map(NatRuleBound::ruleId).toList());
    }

    private static Section pan(String name, Rule... rules) {
        return new Section("sec-" + name, name, "Shared", null, List.of(rules));
    }

    private static Rule panNat(String id, int num, Boolean enabled, String action, Map<String, List<String>> extras) {
        return rule(id, num, enabled, "int-host", "vip", "obj-any", action, extras);
    }

    private static List<NatRuleBound> panBounds(Section... sections) {
        Map<String, PolicyObject> o = natObjects();
        o.put("int-host", obj("int-host", "address", "ip-netmask: 192.0.2.10/32"));
        o.put("ext-host", obj("ext-host", "address", "ip-netmask: 198.51.100.10/32"));
        o.put("vip", obj("vip", "address", "ip-netmask: 192.0.2.200/32"));
        o.put("real", obj("real", "address", "ip-netmask: 198.51.100.50/32"));
        return ZoneMatrixNatBounds.extractNatRules(new PolicySnapshot(meta("PAN", "gw-1"), List.of(sections), o), "PAN");
    }

    private static final Map<String, List<String>> TO_REAL = Map.of("translated-destination", List.of("real"));

    @Test
    void paloAltoSectionsAreReadPreThenLocalThenPostWhateverTheStoredOrder() {
        List<NatRuleBound> b = panBounds(
                pan(PolicySnapshot.PAN_POST_NAT, panNat("post", 1, true, "destination-nat", TO_REAL)),
                pan(PolicySnapshot.PAN_PRE_NAT, panNat("pre", 1, true, "destination-nat", TO_REAL)),
                pan(PolicySnapshot.PAN_LOCAL_NAT, panNat("local", 1, true, "destination-nat", TO_REAL)),
                pan(PolicySnapshot.PAN_PRE_DEFAULT, panNat("dflt", 1, true, "destination-nat", TO_REAL)),
                pan("Pre rules", panNat("sec", 1, true, "destination-nat", TO_REAL)));
        assertEquals(List.of("pre", "local", "post"), b.stream().map(NatRuleBound::ruleId).toList());
        b.forEach(n -> assertFalse(n.unresolved()));
    }

    @Test
    void paloAltoNoNatAndDisabledRulesAreSkipped() {
        assertEquals(List.of(), panBounds(pan(PolicySnapshot.PAN_PRE_NAT,
                panNat("a", 1, true, "no-nat", TO_REAL),
                panNat("b", 2, false, "destination-nat", TO_REAL))));
        // unknown enabled state is not "disabled": it stays in as an unresolved bound
        List<NatRuleBound> unknown = panBounds(pan(PolicySnapshot.PAN_PRE_NAT, panNat("c", 1, null, "destination-nat", TO_REAL)));
        assertEquals(1, unknown.size());
        assertUnresolvedNeverLooksResolved(unknown.get(0));
    }

    @Test
    void paloAltoForwardDestinationNatIsRecognisedByActionSuffixAndByEachExtrasKey() {
        // action suffix, with and without a translated destination
        List<NatRuleBound> suffix = panBounds(pan(PolicySnapshot.PAN_PRE_NAT,
                panNat("s1", 1, true, "destination-nat", TO_REAL),
                panNat("s2", 2, true, "source-and-destination-nat", TO_REAL),
                panNat("s3", 3, true, "destination-nat", Map.of())));
        assertEquals(List.of("s1", "s2", "s3"), suffix.stream().map(NatRuleBound::ruleId).toList());
        assertFalse(suffix.get(0).unresolved());
        assertEquals(List.of(host(192, 0, 2, 200)), suffix.get(0).originalDest());
        assertEquals(List.of(host(198, 51, 100, 50)), suffix.get(0).translatedDest());
        assertFalse(suffix.get(1).unresolved());
        assertUnresolvedNeverLooksResolved(suffix.get(2));

        // each of the four extras keys makes a source-nat action a forward DNAT candidate
        assertFalse(panBounds(pan(PolicySnapshot.PAN_PRE_NAT, panNat("k0", 1, true, "source-nat", TO_REAL))).get(0).unresolved());
        for (String key : List.of("translated-destination-dynamic", "destination-dynamic-distribution",
                "translated-destination-dynamic-port")) {
            List<NatRuleBound> b = panBounds(pan(PolicySnapshot.PAN_PRE_NAT,
                    panNat("k", 1, true, "source-nat", Map.of(key, List.of("x"), "translated-destination", List.of("real")))));
            assertEquals(1, b.size(), key);
            assertUnresolvedNeverLooksResolved(b.get(0));
        }
        assertEquals(1, panBounds(pan(PolicySnapshot.PAN_PRE_NAT,
                panNat("k", 1, true, "source-nat", Map.of("translated-destination-dynamic", List.of("x"))))).size());
        // no key and no suffix: a plain source NAT is not a destination bound
        assertEquals(List.of(), panBounds(pan(PolicySnapshot.PAN_PRE_NAT, panNat("p", 1, true, "source-nat", Map.of()))));
    }

    @Test
    void paloAltoUnsupportedNatTypeNeverResolves() {
        for (Map<String, List<String>> extras : List.of(
                Map.of("translated-destination", List.of("real"), "nat-type", List.of("nat64")),
                Map.of("translated-destination", List.of("real"), "active-active-device-binding", List.of("primary")),
                Map.of("translated-destination", List.of("real6")),
                Map.of("translated-destination", List.of("no-such-object")))) {
            List<NatRuleBound> b = panBounds(pan(PolicySnapshot.PAN_PRE_NAT, panNat("t", 1, true, "destination-nat", extras)));
            assertEquals(1, b.size(), extras.toString());
            assertUnresolvedNeverLooksResolved(b.get(0));
        }
        // nat-type ipv4 stays supported
        assertFalse(panBounds(pan(PolicySnapshot.PAN_PRE_NAT, panNat("t", 1, true, "destination-nat",
                Map.of("translated-destination", List.of("real"), "nat-type", List.of("ipv4"))))).get(0).unresolved());
    }

    private static Rule biStatic(String id, Map<String, List<String>> extra) {
        Map<String, List<String>> ex = new LinkedHashMap<>(Map.of(
                "source-translation-type", List.of("static-ip"),
                "source-translation-bi-directional", List.of("yes"),
                "translated-source", List.of("ext-host")));
        ex.putAll(extra);
        return rule(id, 1, true, "int-host", "obj-any", "obj-any", "source-nat", ex);
    }

    @Test
    void paloAltoBiDirectionalStaticSourceNatAddsOneReverseBound() {
        List<NatRuleBound> b = panBounds(pan(PolicySnapshot.PAN_PRE_NAT, biStatic("bi", Map.of())));
        assertEquals(1, b.size());
        NatRuleBound reverse = b.get(0);
        assertFalse(reverse.unresolved());
        assertEquals(List.of(host(198, 51, 100, 10)), reverse.originalDest(), "reverse: the translated source is the destination");
        assertEquals(List.of(host(192, 0, 2, 10)), reverse.translatedDest(), "reverse: the real source is the translation");
        assertTrue(reverse.serviceAny());

        // not bi-directional, or not static-ip: no reverse bound
        assertEquals(List.of(), panBounds(pan(PolicySnapshot.PAN_PRE_NAT,
                biStatic("a", Map.of("source-translation-bi-directional", List.of("no"))))));
        assertEquals(List.of(), panBounds(pan(PolicySnapshot.PAN_PRE_NAT,
                biStatic("b", Map.of("source-translation-type", List.of("dynamic-ip-and-port"))))));
        // an unresolved translated source never gives a resolved reverse bound
        List<NatRuleBound> bad = panBounds(pan(PolicySnapshot.PAN_PRE_NAT,
                biStatic("c", Map.of("translated-source", List.of("no-such-object")))));
        assertEquals(1, bad.size());
        assertUnresolvedNeverLooksResolved(bad.get(0));
        assertEquals(List.of(new IpRange(0, IPV4_MAX)), bad.get(0).originalDest());
    }

    @Test
    void paloAltoForwardDnatThatIsAlsoBiDirectionalStaticGivesTwoBounds() {
        Map<String, List<String>> both = new LinkedHashMap<>(Map.of(
                "source-translation-type", List.of("static-ip"),
                "source-translation-bi-directional", List.of("yes"),
                "translated-source", List.of("ext-host"),
                "translated-destination", List.of("real")));
        List<NatRuleBound> b = panBounds(pan(PolicySnapshot.PAN_PRE_NAT,
                rule("both", 1, true, "int-host", "vip", "obj-any", "source-and-destination-nat", both)));
        assertEquals(2, b.size());
        assertEquals(List.of(host(192, 0, 2, 200)), b.get(0).originalDest(), "forward bound first");
        assertEquals(List.of(host(198, 51, 100, 50)), b.get(0).translatedDest());
        assertEquals(List.of(host(198, 51, 100, 10)), b.get(1).originalDest(), "then the reverse bound");
        assertEquals(List.of(host(192, 0, 2, 10)), b.get(1).translatedDest());
        assertEquals("both", b.get(0).ruleId());
        assertEquals("both", b.get(1).ruleId());
    }

    @Test
    void otherVendorStringsAndWrongSectionSourcesGiveNoBounds() {
        Rule cpRule = cpNat("n1", true, "vip", "static", Map.of("translated-destination", List.of("real")));
        Section cpNatSection = new Section("s-nat", "NAT", "CP NAT rulebase", null, List.of(cpRule));
        Section panNatSection = pan(PolicySnapshot.PAN_PRE_NAT, panNat("p1", 1, true, "destination-nat", TO_REAL));
        Map<String, PolicyObject> objects = natObjects();
        objects.put("int-host", obj("int-host", "address", "ip-netmask: 192.0.2.10/32"));
        PolicySnapshot both = new PolicySnapshot(meta("CP", "gw-1"), List.of(cpNatSection, panNatSection), objects);
        for (String vendor : new String[] {"ASA", "FGT", "cp", "pan", "", "Palo Alto", "CHECKPOINT", null}) {
            assertEquals(List.of(), ZoneMatrixNatBounds.extractNatRules(both, vendor), String.valueOf(vendor));
        }
        // the vendor argument selects the reader: a CP read ignores PAN sections and the other way round
        assertEquals(List.of("n1"), ZoneMatrixNatBounds.extractNatRules(both, "CP").stream().map(NatRuleBound::ruleId).toList());
        assertEquals(List.of("p1"), ZoneMatrixNatBounds.extractNatRules(both, "PAN").stream().map(NatRuleBound::ruleId).toList());
        // a Check Point section is chosen by its source, never by its name
        Section renamed = new Section("s-x", PolicySnapshot.PAN_PRE_NAT, "CP access layer", null, List.of(cpRule));
        assertEquals(List.of(), ZoneMatrixNatBounds.extractNatRules(
                new PolicySnapshot(meta("CP", "gw-1"), List.of(renamed), objects), "CP"));
        // an empty snapshot is not an error
        assertEquals(List.of(), ZoneMatrixNatBounds.extractNatRules(
                new PolicySnapshot(meta("CP", "gw-1"), List.of(), Map.of()), "CP"));
    }

    // ------------------------------------------------------------------ 3. ZoneMatrixOrderedLayerLookup

    private static final long SRC = ip(192, 0, 2, 10);
    private static final long DST = ip(203, 0, 113, 10);
    private static final long OTHER_DST = ip(203, 0, 113, 99);
    private static final String TCP443 = "tcp/443";

    private static Map<String, PolicyObject> layerObjects() {
        Map<String, PolicyObject> o = new LinkedHashMap<>();
        o.put("obj-any", OBJ_ANY);
        o.put("policy-targets", new PolicyObject("policy-targets", "Policy Targets", "targets",
                List.of(), List.of("native-type: Global"), "UNSUPPORTED"));
        o.put("u1", obj("u1", "host", "ipv4-address: 192.0.2.10"));
        o.put("d1", obj("d1", "host", "ipv4-address: 203.0.113.10"));
        o.put("d2", obj("d2", "host", "ipv4-address: 203.0.113.20"));
        o.put("https", obj("https", "service-tcp", "protocol: tcp", "port: 443"));
        o.put("gw-1", obj("gw-1", "simple-gateway"));
        o.put("gw-2", obj("gw-2", "simple-gateway"));
        return o;
    }

    private static Map<String, List<String>> ex(String layer, String... installOn) {
        return Map.of("layer-name", List.of(layer), "install-on", List.of(installOn), "time", List.of("obj-any"));
    }

    private static Rule lr(String id, int num, Boolean enabled, String dst, String action, Map<String, List<String>> extras) {
        return rule(id, num, enabled, "u1", dst, "https", action, extras);
    }

    private static Section layer(String id, String name, Rule... rules) {
        return new Section(id, name, "CP access layer", null, List.of(rules));
    }

    private static ZoneMatrixOrderedLayerLookup lookup(Metadata meta, Set<Integer> layers, Section... sections) {
        return ZoneMatrixOrderedLayerLookup.build(new PolicySnapshot(meta, List.of(sections), layerObjects()), layers);
    }

    private static OtherLayersVerdict check(ZoneMatrixOrderedLayerLookup l, int violating, long dst) {
        return l.check(violating, List.of("gw-1"), Set.of("obj-any"), false, SRC, dst, TCP443);
    }

    @Test
    void twoOrderedLayersLayerOneDeniesLayerTwoAllows() {
        Section l0 = layer("s0", "Network", lr("a1", 1, true, "d1", "Drop", ex("Network", "obj-any")));
        Section l1 = layer("s1", "Application", lr("b1", 1, true, "d1", "Accept", ex("Application", "obj-any")));
        ZoneMatrixOrderedLayerLookup l = lookup(meta("CP", "gw-1"), new TreeSet<>(Set.of(0, 1)), l0, l1);
        assertEquals(OtherLayersVerdict.DENIED, check(l, 1, DST), "the violation sits in layer 2; layer 1 denies the packet");
        assertEquals(OtherLayersVerdict.ALL_ALLOWED, check(l, 0, DST), "the violation sits in layer 1; layer 2 allows the packet");
    }

    @Test
    void bothLayersAllowingIsTheOnlyWayToAllAllowed() {
        Section l0 = layer("s0", "Network", lr("a1", 1, true, "d1", "Accept", ex("Network", "obj-any")));
        Section l1 = layer("s1", "Application", lr("b1", 1, true, "d1", "Accept", ex("Application", "obj-any")));
        ZoneMatrixOrderedLayerLookup l = lookup(meta("CP", "gw-1"), new TreeSet<>(Set.of(0, 1)), l0, l1);
        assertEquals(OtherLayersVerdict.ALL_ALLOWED, check(l, 0, DST));
        assertEquals(OtherLayersVerdict.ALL_ALLOWED, check(l, 1, DST));
        // an unknown violating layer index checks both layers; both allow
        assertEquals(OtherLayersVerdict.ALL_ALLOWED, check(l, 7, DST));
    }

    @Test
    void aLayerWithNoMatchFallsThroughToUnknownNeverAllowed() {
        Section l0 = layer("s0", "Network", lr("a1", 1, true, "d1", "Accept", ex("Network", "obj-any")));
        Section l1 = layer("s1", "Application", lr("b1", 1, true, "d2", "Accept", ex("Application", "obj-any")));
        ZoneMatrixOrderedLayerLookup l = lookup(meta("CP", "gw-1"), new TreeSet<>(Set.of(0, 1)), l0, l1);
        assertEquals(OtherLayersVerdict.UNKNOWN, check(l, 0, DST), "layer 2 has no rule for this destination");
        assertEquals(OtherLayersVerdict.ALL_ALLOWED, check(l, 0, ip(203, 0, 113, 20)), "same layer, matching destination");
        assertEquals(OtherLayersVerdict.UNKNOWN, check(l, 1, OTHER_DST), "no layer matches OTHER_DST");
        // a denying layer still wins over an undecided one
        Section deny = layer("s2", "Third", lr("c1", 1, true, "d1", "Drop", ex("Third", "obj-any")));
        ZoneMatrixOrderedLayerLookup three = lookup(meta("CP", "gw-1"), new TreeSet<>(Set.of(0, 1, 2)), l0, l1, deny);
        assertEquals(OtherLayersVerdict.DENIED, check(three, 0, DST));
    }

    @Test
    void aFirstSectionThatIsNotACheckPointAccessLayerFailsClosed() {
        Section l0 = layer("s0", "Network", lr("a1", 1, true, "d1", "Accept", ex("Network", "obj-any")));
        Section l1 = layer("s1", "Application", lr("b1", 1, true, "d1", "Accept", ex("Application", "obj-any")));
        Section foreign = new Section("s-x", "Foreign", "FGT policy", null,
                List.of(lr("x1", 1, true, "d1", "Accept", ex("Foreign", "obj-any"))));
        Set<Integer> layers = new TreeSet<>(Set.of(0, 1));
        assertEquals(OtherLayersVerdict.ALL_ALLOWED, check(lookup(meta("CP", "gw-1"), layers, l0, l1), 0, DST), "control");
        assertEquals(OtherLayersVerdict.UNKNOWN, check(lookup(meta("CP", "gw-1"), layers, foreign, l0, l1), 0, DST));
        assertEquals(OtherLayersVerdict.UNKNOWN, check(lookup(meta("CP", "gw-1"), layers, foreign, l0, l1), 1, DST));
        // the failure holds wherever the foreign section sits, and for a section with a null-like source name
        assertEquals(OtherLayersVerdict.UNKNOWN, check(lookup(meta("CP", "gw-1"), layers, l0, foreign, l1), 0, DST));
        Section lowercase = new Section("s-y", "Network", "cp access layer", null, l0.rules());
        assertEquals(OtherLayersVerdict.UNKNOWN, check(lookup(meta("CP", "gw-1"), layers, lowercase, l1), 1, DST));
        // a NAT rulebase is outside security evaluation and is skipped, not a failure
        Section nat = new Section("s-n", "NAT", "CP NAT rulebase", null,
                List.of(lr("n1", 1, true, "d1", "Drop", ex("NAT", "obj-any"))));
        assertEquals(OtherLayersVerdict.ALL_ALLOWED, check(lookup(meta("CP", "gw-1"), layers, nat, l0, l1), 0, DST));
    }

    private static Rule applyLayer(String id, int num, String inline, String layerName) {
        return rule(id, num, true, "u1", "d1", "https", "Apply Layer",
                Map.of("layer-name", List.of(layerName), "install-on", List.of("obj-any"), "time", List.of("obj-any"),
                        "inline-layer", List.of(inline)));
    }

    @Test
    void anInlineLayerWhoseParentWasNotSeenFailsClosed() {
        Set<Integer> layers = new TreeSet<>(Set.of(0, 3));
        Section main = layer("s0", "Network", applyLayer("p1", 1, "Inline-1", "Network"));
        Section inline = new Section("s-in", "Inline-1", "CP access layer", "p1",
                List.of(lr("c1", 1, true, "d1", "Drop", ex("Inline-1", "obj-any"))));
        Section orphan = new Section("s-orphan", "Inline-1", "CP access layer", "no-such-rule",
                List.of(lr("c1", 1, true, "d1", "Drop", ex("Inline-1", "obj-any"))));
        // control: the parent is seen, the inline layer decides the Apply Layer rule
        assertEquals(OtherLayersVerdict.DENIED, check(lookup(meta("CP", "gw-1"), layers, main, inline), 3, DST));
        // the parent comes after the child, or is absent: unproven, never evaluated
        assertEquals(OtherLayersVerdict.UNKNOWN, check(lookup(meta("CP", "gw-1"), layers, main, orphan), 3, DST));
        assertEquals(OtherLayersVerdict.UNKNOWN, check(lookup(meta("CP", "gw-1"), layers, inline, main), 3, DST));
        // an Apply Layer rule without any child section decides nothing
        assertEquals(OtherLayersVerdict.UNKNOWN, check(lookup(meta("CP", "gw-1"), layers, main), 3, DST));
    }

    @Test
    void aDisabledRuleNeverDecides() {
        Section disabledDeny = layer("s0", "Network",
                lr("a1", 1, false, "d1", "Drop", ex("Network", "obj-any")),
                lr("a2", 2, true, "d1", "Accept", ex("Network", "obj-any")));
        ZoneMatrixOrderedLayerLookup l = lookup(meta("CP", "gw-1"), new TreeSet<>(Set.of(0, 1)), disabledDeny,
                layer("s1", "Application", lr("b1", 1, true, "d1", "Accept", ex("Application", "obj-any"))));
        assertEquals(OtherLayersVerdict.ALL_ALLOWED, check(l, 1, DST), "the disabled Drop is skipped, the enabled Accept decides");

        Section onlyDisabled = layer("s0", "Network", lr("a1", 1, false, "d1", "Drop", ex("Network", "obj-any")));
        ZoneMatrixOrderedLayerLookup none = lookup(meta("CP", "gw-1"), new TreeSet<>(Set.of(0, 1)), onlyDisabled,
                layer("s1", "Application", lr("b1", 1, true, "d1", "Accept", ex("Application", "obj-any"))));
        assertEquals(OtherLayersVerdict.UNKNOWN, check(none, 1, DST), "only a disabled rule: no decision, and not a denial");

        // an unknown enabled state is not "disabled": the rule stays in and the verdict is undecided
        Section unknownEnabled = layer("s0", "Network",
                lr("a1", 1, null, "d1", "Drop", ex("Network", "obj-any")),
                lr("a2", 2, true, "d1", "Accept", ex("Network", "obj-any")));
        ZoneMatrixOrderedLayerLookup u = lookup(meta("CP", "gw-1"), new TreeSet<>(Set.of(0, 1)), unknownEnabled,
                layer("s1", "Application", lr("b1", 1, true, "d1", "Accept", ex("Application", "obj-any"))));
        assertEquals(OtherLayersVerdict.UNKNOWN, check(u, 1, DST));
    }

    @Test
    void installOnThatDoesNotCoverTheGatewayIsNotADecision() {
        Metadata two = meta("CP", "gw-1", "gw-2");
        Set<Integer> layers = new TreeSet<>(Set.of(0, 1));
        Section appAllow = layer("s1", "Application", lr("b1", 1, true, "d1", "Accept", ex("Application", "obj-any")));

        // Drop installed on the other enrolled gateway only: skipped for gw-1, the later Accept decides
        Section otherGw = layer("s0", "Network",
                lr("a1", 1, true, "d1", "Drop", ex("Network", "gw-2")),
                lr("a2", 2, true, "d1", "Accept", ex("Network", "obj-any")));
        ZoneMatrixOrderedLayerLookup skip = lookup(two, layers, otherGw, appAllow);
        assertEquals(OtherLayersVerdict.ALL_ALLOWED,
                skip.check(1, List.of("gw-1"), Set.of(), false, SRC, DST, TCP443));

        // the same Drop installed on the gateway under test does decide
        Section ownGw = layer("s0", "Network", lr("a1", 1, true, "d1", "Drop", ex("Network", "gw-1")));
        assertEquals(OtherLayersVerdict.DENIED, lookup(two, layers, ownGw, appAllow)
                .check(1, List.of("gw-1"), Set.of(), false, SRC, DST, TCP443));

        // install-on that names a target the snapshot does not enrol cannot be placed: undecided, never allowed or denied
        Section unknownGw = layer("s0", "Network",
                lr("a1", 1, true, "d1", "Drop", ex("Network", "gw-1", "gw-2")),
                lr("a2", 2, true, "d1", "Accept", ex("Network", "obj-any")));
        assertEquals(OtherLayersVerdict.UNKNOWN, lookup(meta("CP", "gw-9"), layers, unknownGw, appAllow)
                .check(1, List.of("gw-9"), Set.of(), false, SRC, DST, TCP443));

        // when the rule's own install-on could not be resolved, placement is unproven even for a disjoint rule
        assertEquals(OtherLayersVerdict.UNKNOWN, skip.check(1, List.of("gw-1"), Set.of(), true, SRC, DST, TCP443));
        // Policy Targets installs everywhere
        Section policyTargets = layer("s0", "Network", lr("a1", 1, true, "d1", "Drop", ex("Network", "policy-targets")));
        assertEquals(OtherLayersVerdict.DENIED, lookup(two, layers, policyTargets, appAllow)
                .check(1, List.of("gw-2"), Set.of(), false, SRC, DST, TCP443));
    }

    @Test
    void unusableQueryOrSnapshotFailsClosed() {
        Section l0 = layer("s0", "Network", lr("a1", 1, true, "d1", "Accept", ex("Network", "obj-any")));
        Section l1 = layer("s1", "Application", lr("b1", 1, true, "d1", "Accept", ex("Application", "obj-any")));
        Set<Integer> layers = new TreeSet<>(Set.of(0, 1));
        ZoneMatrixOrderedLayerLookup l = lookup(meta("CP", "gw-1"), layers, l0, l1);
        assertEquals(OtherLayersVerdict.ALL_ALLOWED, check(l, 0, DST), "control");
        for (String service : new String[] {null, "", "icmp/8", "tcp", "tcp/", "tcp/01", "tcp/65536", "tcp/99999", "tcp/123456",
                "tcp/-1", "TCP/443", "tcp/443 ", " tcp/443", "sctp/443", "tcp/4 43"}) {
            assertEquals(OtherLayersVerdict.UNKNOWN,
                    l.check(0, List.of("gw-1"), Set.of("obj-any"), false, SRC, DST, service), String.valueOf(service));
        }
        assertEquals(OtherLayersVerdict.ALL_ALLOWED, l.check(0, List.of("gw-1"), Set.of("obj-any"), false, SRC, DST, "tcp/443"));

        // a collection failure on the snapshot fails the lookup closed
        PolicySnapshot failed = new PolicySnapshot(meta("CP", "gw-1"), List.of(l0, l1), layerObjects(),
                List.of(new CollectionFailure("layer-ref", "page failed", "Network", 0, null)));
        assertEquals(OtherLayersVerdict.UNKNOWN,
                check(ZoneMatrixOrderedLayerLookup.build(failed, layers), 0, DST));

        // a layer that cannot be told apart (two layer names in one section) is not evaluated
        Section mixed = layer("s0", "Network", lr("a1", 1, true, "d1", "Accept", ex("Network", "obj-any")),
                lr("a2", 2, true, "d1", "Accept", ex("Other", "obj-any")));
        assertEquals(OtherLayersVerdict.UNKNOWN, check(lookup(meta("CP", "gw-1"), layers, mixed, l1), 1, DST));
    }

    @Test
    void undecidedEarlierRuleBlocksALaterAllow() {
        // an earlier rule that cannot be evaluated (service object unresolved) may match: a later Accept cannot decide
        Rule opaque = rule("a1", 1, true, "u1", "d1", "no-such-service", "Drop", ex("Network", "obj-any"));
        Section l0 = layer("s0", "Network", opaque, lr("a2", 2, true, "d1", "Accept", ex("Network", "obj-any")));
        Section l1 = layer("s1", "Application", lr("b1", 1, true, "d1", "Accept", ex("Application", "obj-any")));
        ZoneMatrixOrderedLayerLookup l = lookup(meta("CP", "gw-1"), new TreeSet<>(Set.of(0, 1)), l0, l1);
        assertEquals(OtherLayersVerdict.UNKNOWN, check(l, 1, DST));
        assertNotEquals(OtherLayersVerdict.ALL_ALLOWED, check(l, 1, DST));
    }
}
