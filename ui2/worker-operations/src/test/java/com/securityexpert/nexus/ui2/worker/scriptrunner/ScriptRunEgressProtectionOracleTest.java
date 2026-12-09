package com.securityexpert.nexus.ui2.worker.scriptrunner;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.math.BigInteger;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import org.junit.jupiter.api.Test;

/**
 * Seeded oracle for the per-run egress protection of {@code docs/design/SCRIPT_EXECUTION_CONTRACT.md} (FROZEN) section 5
 * item 3: for each run the declared {@code host:port} entries become {@code ipBlock /32} (or {@code /128}) of the
 * addresses each host resolves to at run start, while "cluster pod/service CIDRs, node IPs from {@code UI2_NODE_IPS} /
 * {@code status.hostIP}, and resolved {@code UI2_DB_HOST} addresses are blocked".
 *
 * <p>The model below is written again from that sentence and from the javadoc of
 * {@link ScriptRunPodSpec#isProtectedEgressAddress(InetAddress)} (loopback, link-local, multicast, unspecified, cluster
 * pod/service CIDRs, node, Kubernetes API and database addresses) and
 * {@link ScriptRunPodSpec#isProtectedEgressHost(String)} (in-cluster service, registry, database, node or loopback
 * names). It is plain integer arithmetic over (address, prefix) pairs and its own text parser and formatter; it does
 * not call the production helpers. Every random case prints its input and seed on failure. Synthetic data only:
 * documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32) and the synthetic cluster
 * ranges themselves.
 */
class ScriptRunEgressProtectionOracleTest {

    private static final int[] SEEDS = {0x5eed0001, 0x0c0ffee5, 20261129};

    // ------------------------------------------------------------------------------------------------------------
    // Seeded generator (mulberry32).
    // ------------------------------------------------------------------------------------------------------------

    private static final class Mulberry32 {
        private int state;

        Mulberry32(int seed) {
            this.state = seed;
        }

        int next() {
            state += 0x6D2B79F5;
            int t = state;
            t = (t ^ (t >>> 15)) * (t | 1);
            t ^= t + (t ^ (t >>> 7)) * (t | 61);
            return t ^ (t >>> 14);
        }

        long nextU32() {
            return next() & 0xffffffffL;
        }

        int below(int bound) {
            return (int) ((nextU32() * bound) >>> 32);
        }

        boolean percent(int p) {
            return below(100) < p;
        }

        <T> T pick(List<T> values) {
            return values.get(below(values.size()));
        }

        BigInteger bits(int count) {
            BigInteger v = BigInteger.ZERO;
            for (int i = 0; i < count; i += 32) {
                v = v.shiftLeft(32).or(BigInteger.valueOf(nextU32()));
            }
            return v.shiftRight(((count + 31) / 32) * 32 - count);
        }
    }

    // ------------------------------------------------------------------------------------------------------------
    // Independent address model.
    // ------------------------------------------------------------------------------------------------------------

    private static final BigInteger V4_MAX = BigInteger.ONE.shiftLeft(32).subtract(BigInteger.ONE);
    private static final BigInteger V6_MAX = BigInteger.ONE.shiftLeft(128).subtract(BigInteger.ONE);
    private static final BigInteger MAPPED_PREFIX = BigInteger.valueOf(0xffffL);

    /** One address: family 4 or 6 and its unsigned value. */
    private record Addr(int family, BigInteger value) {

        static Addr v4(String dotted) {
            return new Addr(4, BigInteger.valueOf(parseV4(dotted)));
        }

        static Addr v6(String text) {
            return new Addr(6, parseV6(text));
        }

        static Addr mappedOf(Addr v4) {
            return new Addr(6, MAPPED_PREFIX.shiftLeft(32).or(v4.value));
        }

        static Addr ipv4CompatibleOf(Addr v4) {
            return new Addr(6, v4.value);
        }

        static Addr nat64WellKnownOf(Addr v4) {
            return new Addr(6, BigInteger.valueOf(0x0064ff9bL).shiftLeft(96).or(v4.value));
        }

        static Addr sixToFourOf(Addr v4, long hostId) {
            return new Addr(6, BigInteger.valueOf(0x2002L).shiftLeft(112)
                    .or(v4.value.shiftLeft(80))
                    .or(BigInteger.valueOf(hostId)));
        }

        boolean isMapped() {
            return family == 6 && value.shiftRight(32).equals(MAPPED_PREFIX);
        }

        /** The IPv4 address an IPv4-mapped IPv6 address names, else itself. */
        Addr canonical() {
            return isMapped() ? new Addr(4, value.and(V4_MAX)) : this;
        }

        Addr plus(long delta) {
            return new Addr(family, value.add(BigInteger.valueOf(delta)));
        }

        boolean inRange() {
            return value.signum() >= 0 && value.compareTo(family == 4 ? V4_MAX : V6_MAX) <= 0;
        }

        byte[] bytes() {
            int len = family == 4 ? 4 : 16;
            byte[] raw = value.toByteArray();
            byte[] out = new byte[len];
            int copy = Math.min(raw.length, len);
            System.arraycopy(raw, raw.length - copy, out, len - copy, copy);
            return out;
        }

        InetAddress inet() {
            try {
                return InetAddress.getByAddress(bytes());
            } catch (UnknownHostException e) {
                throw new IllegalStateException(e);
            }
        }

        /** An {@link Inet6Address} even for a mapped value (the JDK factory keeps the type). */
        InetAddress inet6Kept() {
            try {
                return Inet6Address.getByAddress(null, bytes(), -1);
            } catch (UnknownHostException e) {
                throw new IllegalStateException(e);
            }
        }

        /** Dotted quad, or eight lower-case hex groups without leading zeros and without compression. */
        String text() {
            if (family == 4) {
                long v = value.longValue();
                return ((v >>> 24) & 0xff) + "." + ((v >>> 16) & 0xff) + "." + ((v >>> 8) & 0xff) + "." + (v & 0xff);
            }
            StringBuilder sb = new StringBuilder();
            for (int i = 7; i >= 0; i--) {
                int group = value.shiftRight(i * 16).intValue() & 0xffff;
                sb.append(Integer.toHexString(group));
                if (i > 0) {
                    sb.append(':');
                }
            }
            return sb.toString();
        }

        @Override
        public String toString() {
            return (isMapped() ? "mapped " : "") + "IPv" + family + " " + text();
        }
    }

    private static long parseV4(String dotted) {
        String[] parts = dotted.split("\\.", -1);
        if (parts.length != 4) {
            throw new IllegalArgumentException("not a dotted quad: " + dotted);
        }
        long v = 0;
        for (String p : parts) {
            if (!p.matches("0|[1-9][0-9]{0,2}")) {
                throw new IllegalArgumentException("not a dotted quad: " + dotted);
            }
            int octet = Integer.parseInt(p);
            if (octet > 255) {
                throw new IllegalArgumentException("not a dotted quad: " + dotted);
            }
            v = (v << 8) | octet;
        }
        return v;
    }

    private static BigInteger parseV6(String text) {
        String lower = text.toLowerCase(Locale.ROOT);
        int dbl = lower.indexOf("::");
        if (dbl >= 0 && dbl != lower.lastIndexOf("::")) {
            throw new IllegalArgumentException("two compressions: " + text);
        }
        List<String> head;
        List<String> tail;
        if (dbl >= 0) {
            head = v6Groups(lower.substring(0, dbl), text);
            tail = v6Groups(lower.substring(dbl + 2), text);
            if (head.size() + tail.size() > 7) {
                throw new IllegalArgumentException("too many groups: " + text);
            }
        } else {
            head = v6Groups(lower, text);
            tail = List.of();
            if (head.size() != 8) {
                throw new IllegalArgumentException("not eight groups: " + text);
            }
        }
        int[] groups = new int[8];
        for (int i = 0; i < head.size(); i++) {
            groups[i] = Integer.parseInt(head.get(i), 16);
        }
        for (int i = 0; i < tail.size(); i++) {
            groups[8 - tail.size() + i] = Integer.parseInt(tail.get(i), 16);
        }
        BigInteger v = BigInteger.ZERO;
        for (int g : groups) {
            v = v.shiftLeft(16).or(BigInteger.valueOf(g));
        }
        return v;
    }

    private static List<String> v6Groups(String part, String original) {
        if (part.isEmpty()) {
            return List.of();
        }
        List<String> out = new ArrayList<>();
        for (String g : part.split(":", -1)) {
            if (!g.matches("[0-9a-f]{1,4}")) {
                throw new IllegalArgumentException("bad group in " + original);
            }
            out.add(g);
        }
        return out;
    }

    /** One CIDR as (first address, prefix length). */
    private record Cidr(String label, int family, BigInteger base, int prefix) {

        static Cidr v4(String label, String dotted, int prefix) {
            return checked(new Cidr(label, 4, BigInteger.valueOf(parseV4(dotted)), prefix));
        }

        static Cidr v6(String label, String text, int prefix) {
            return checked(new Cidr(label, 6, parseV6(text), prefix));
        }

        private static Cidr checked(Cidr c) {
            if (!c.base.mod(c.size()).equals(BigInteger.ZERO)) {
                throw new IllegalStateException("unaligned " + c.label);
            }
            return c;
        }

        BigInteger size() {
            return BigInteger.ONE.shiftLeft((family == 4 ? 32 : 128) - prefix);
        }

        Addr first() {
            return new Addr(family, base);
        }

        Addr last() {
            return new Addr(family, base.add(size()).subtract(BigInteger.ONE));
        }

        boolean contains(Addr a) {
            return a.family == family && a.value.compareTo(base) >= 0 && a.value.compareTo(base.add(size())) < 0;
        }
    }

    /** Protected IPv4 ranges named by the contract sentence and the method javadoc. */
    private static final List<Cidr> PROTECTED_V4 = List.of(
            Cidr.v4("unspecified / this network", "0.0.0.0", 8),
            Cidr.v4("loopback", "127.0.0.0", 8),
            Cidr.v4("link-local", "169.254.0.0", 16),
            Cidr.v4("multicast", "224.0.0.0", 4),
            Cidr.v4("reserved up to broadcast", "240.0.0.0", 4),
            Cidr.v4("k3s pod CIDR", "10.42.0.0", 16),
            Cidr.v4("k3s service CIDR", "10.43.0.0", 16),
            Cidr.v4("Kubernetes default service CIDR", "10.96.0.0", 12),
            Cidr.v4("flannel pod CIDR", "10.244.0.0", 16),
            Cidr.v4("CNI / CGNAT range", "100.64.0.0", 10));

    /** Protected IPv6 ranges (the IPv4-mapped block is handled through {@link Addr#canonical()}). */
    private static final List<Cidr> PROTECTED_V6 = List.of(
            Cidr.v6("unspecified", "::", 128),
            Cidr.v6("loopback", "::1", 128),
            Cidr.v6("link-local", "fe80::", 10),
            Cidr.v6("multicast", "ff00::", 8),
            Cidr.v6("k3s IPv6 pod ULA", "fd00:42::", 32),
            Cidr.v6("k3s IPv6 service ULA", "fd00:43::", 32));

    private static final List<Cidr> DOC_V4 = List.of(
            Cidr.v4("TEST-NET-1", "192.0.2.0", 24),
            Cidr.v4("TEST-NET-2", "198.51.100.0", 24),
            Cidr.v4("TEST-NET-3", "203.0.113.0", 24));

    private static final Cidr DOC_V6 = Cidr.v6("documentation", "2001:db8::", 32);

    private static boolean oracleProtected(Addr address, Set<Addr> explicit) {
        Addr a = address.canonical();
        if (explicit.contains(a)) {
            return true;
        }
        for (Cidr c : a.family == 4 ? PROTECTED_V4 : PROTECTED_V6) {
            if (c.contains(a)) {
                return true;
            }
        }
        return false;
    }

    private static final List<String> ADDRESS_ENV_KEYS =
            List.of("KUBERNETES_SERVICE_HOST", "UI2_DB_HOST", "UI2_NODE_IPS", "UI2_PROTECTED_EGRESS_IPS");

    /** One environment or node token as the oracle reads it: spaces, one bracket pair and a zone id are dropped. */
    private static Optional<Addr> oracleToken(String token) {
        if (token == null) {
            return Optional.empty();
        }
        String s = token.strip();
        if (s.length() >= 2 && s.startsWith("[") && s.endsWith("]")) {
            s = s.substring(1, s.length() - 1);
        }
        int pct = s.indexOf('%');
        if (pct >= 0) {
            s = s.substring(0, pct);
        }
        try {
            if (s.contains(":")) {
                return Optional.of(Addr.v6(s).canonical());
            }
            return Optional.of(Addr.v4(s));
        } catch (IllegalArgumentException notAnAddress) {
            return Optional.empty();
        }
    }

    /** The explicit protected set: node IPs, the four address variables, and (when given) the resolved DB host. */
    private static Set<Addr> oracleExplicit(Map<String, String> env, Set<String> nodeIps,
            Map<String, List<Addr>> dnsModel) {
        Set<Addr> out = new LinkedHashSet<>();
        for (String ip : nodeIps) {
            oracleToken(ip).ifPresent(out::add);
        }
        for (String key : ADDRESS_ENV_KEYS) {
            String raw = env.get(key);
            if (raw == null) {
                continue;
            }
            for (String token : raw.split(",")) {
                oracleToken(token).ifPresent(out::add);
                if ("UI2_DB_HOST".equals(key) && dnsModel != null) {
                    for (Addr a : dnsModel.getOrDefault(canonicalName(token.strip()), List.of())) {
                        out.add(a.canonical());
                    }
                }
            }
        }
        return out;
    }

    private static boolean code(Addr a, Map<String, String> env, Set<String> nodeIps) {
        return ScriptRunPodSpec.isProtectedEgressAddress(a.inet(), env, nodeIps);
    }

    // ------------------------------------------------------------------------------------------------------------
    // Independent host-name model.
    // ------------------------------------------------------------------------------------------------------------

    /** In-cluster service, registry, database, API and loopback names the broker must never resolve. */
    private static final List<String> PROTECTED_NAMES = List.of(
            "localhost", "kubernetes", "kubernetes.default", "kubernetes.default.svc", "registry", "kube-dns",
            "ui2-db", "ui2-db-0", "ui2-service", "ui2-service-internal", "ui2-worker", "ui2-policy", "ui2-backup",
            "ui2-configuration", "ui2-compliance", "ui2-packet-analysis", "ui2-script-runner");

    private static final List<String> PROTECTED_SUFFIXES = List.of(".cluster.local", ".svc", ".pod", ".localdomain");

    /** Names that only look like a protected one: a prefix, a suffix glued on, or a label in a foreign domain. */
    private static final List<String> NEAR_MISSES = List.of(
            "notlocalhost", "localhost.example.test", "svc", "pod", "localdomain", "my.svcx", "my.podx",
            "my.svc.example.test", "registry-mirror.example.test", "kubernetes.example.test", "xregistry",
            "kube-dnsx", "ui2-service.example.test", "ui2-db-1", "fw-tango-04.example.test",
            "cluster.local.example.test", "localdomain.example.test");

    private static boolean oracleProtectedHost(String host, Map<String, String> env) {
        if (host == null) {
            return true;
        }
        String s = host.strip().toLowerCase(Locale.ROOT);
        if (s.length() >= 2 && s.startsWith("[") && s.endsWith("]")) {
            s = s.substring(1, s.length() - 1);
        }
        while (s.endsWith(".")) {
            s = s.substring(0, s.length() - 1);
        }
        if (s.isBlank() || PROTECTED_NAMES.contains(s)) {
            return true;
        }
        for (String suffix : PROTECTED_SUFFIXES) {
            if (s.endsWith(suffix)) {
                return true;
            }
        }
        for (String key : List.of("UI2_DB_HOST", "KUBERNETES_SERVICE_HOST")) {
            String v = env.get(key);
            if (v != null && !v.isBlank() && v.strip().toLowerCase(Locale.ROOT).equals(s)) {
                return true;
            }
        }
        return false;
    }

    private static String mixedCase(String s) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            sb.append(i % 2 == 0 ? Character.toUpperCase(c) : Character.toLowerCase(c));
        }
        return sb.toString();
    }

    private static List<String> spellings(String name) {
        String upper = name.toUpperCase(Locale.ROOT);
        return List.of(name, upper, mixedCase(name), name + ".", mixedCase(name) + "...", "[" + name + "]",
                "[" + upper + ".]", "  " + mixedCase(name) + "\t");
    }

    private static String canonicalName(String host) {
        String s = host.toLowerCase(Locale.ROOT);
        while (s.endsWith(".")) {
            s = s.substring(0, s.length() - 1);
        }
        return s;
    }

    // ------------------------------------------------------------------------------------------------------------
    // Random addresses.
    // ------------------------------------------------------------------------------------------------------------

    private static Addr clamp(Addr a) {
        BigInteger max = a.family == 4 ? V4_MAX : V6_MAX;
        BigInteger v = a.value.max(BigInteger.ZERO).min(max);
        return new Addr(a.family, v);
    }

    /** Half near a range edge (within 256), a quarter within 2^24 of a range, a quarter in documentation space. */
    private static Addr randomV4(Mulberry32 r) {
        int mode = r.below(4);
        if (mode <= 1) {
            Cidr c = r.pick(PROTECTED_V4);
            Addr edge = r.percent(50) ? c.first() : c.last();
            return clamp(edge.plus(r.below(513) - 256));
        }
        if (mode == 2) {
            Cidr c = r.pick(PROTECTED_V4);
            BigInteger margin = BigInteger.ONE.shiftLeft(24);
            BigInteger lo = c.base.subtract(margin).max(BigInteger.ZERO);
            BigInteger hi = c.last().value.add(margin).min(V4_MAX);
            BigInteger span = hi.subtract(lo).add(BigInteger.ONE);
            return new Addr(4, lo.add(BigInteger.valueOf(r.nextU32()).mod(span)));
        }
        Cidr doc = r.pick(DOC_V4);
        return doc.first().plus(r.below(256));
    }

    /**
     * Random IPv6 drawn only where the contract decides the answer: documentation space, inside and below
     * {@code fe80::/10}, inside {@code ff00::/8}, around the two cluster /32s, IPv4-mapped forms and the two specials.
     * Site-local ({@code fec0::/10}) is never drawn (see {@link #OBSERVED_siteLocal_is_allowed}); IPv4-compatible,
     * NAT64 and 6to4 are covered explicitly by the DEFECT_S17 tests and table test below.
     */
    private static Addr randomV6(Mulberry32 r) {
        Cidr linkLocal = PROTECTED_V6.get(2);
        Cidr multicast = PROTECTED_V6.get(3);
        Cidr pod = PROTECTED_V6.get(4);
        Cidr service = PROTECTED_V6.get(5);
        switch (r.below(7)) {
            case 0:
                return new Addr(6, DOC_V6.base.or(r.bits(96)));
            case 1:
                if (r.percent(50)) {
                    return linkLocal.first().plus(r.below(1 << 20) - (1 << 19));
                }
                return new Addr(6, linkLocal.base.or(r.bits(118)));
            case 2:
                return new Addr(6, multicast.base.or(r.bits(120)));
            case 3: {
                Addr edge = r.percent(50) ? pod.first() : service.last();
                return edge.plus(r.below(1 << 24) - (1 << 23));
            }
            case 4:
                return new Addr(6, (r.percent(50) ? pod : service).base.or(r.bits(96)));
            case 5:
                return Addr.mappedOf(randomV4(r));
            default:
                return r.percent(50) ? Addr.v6("::") : Addr.v6("::1");
        }
    }

    private static String where(int seed, int index, Object input) {
        return "seed=0x" + Integer.toHexString(seed) + " case=" + index + " input=" + input;
    }

    // ------------------------------------------------------------------------------------------------------------
    // 1. IPv4 boundaries.
    // ------------------------------------------------------------------------------------------------------------

    @Test
    void ipv4RangeBoundariesClassifyAsTheContractSays() {
        int checked = 0;
        for (Cidr c : PROTECTED_V4) {
            for (Addr a : List.of(c.first(), c.last())) {
                assertTrue(oracleProtected(a, Set.of()), "oracle self-check " + c.label + " " + a);
                assertTrue(code(a, Map.of(), Set.of()), c.label + " boundary must be protected: " + a);
                checked++;
            }
            for (Addr a : List.of(c.first().plus(-1), c.last().plus(1))) {
                if (!a.inRange()) {
                    continue;
                }
                assertEquals(oracleProtected(a, Set.of()), code(a, Map.of(), Set.of()),
                        c.label + " neighbour: " + a);
                checked++;
            }
        }
        assertTrue(checked >= 36, "boundary cases checked: " + checked);

        // Anchors written straight from the range arithmetic, independent of the list above.
        for (String allowed : List.of("10.95.255.255", "10.112.0.0", "100.63.255.255", "100.128.0.0",
                "10.41.255.255", "10.41.0.1", "10.44.0.0", "10.44.7.9", "10.243.255.255", "10.245.0.0",
                "169.253.255.255", "169.255.0.0", "126.255.255.255", "128.0.0.0", "1.0.0.0", "223.255.255.255",
                "192.0.2.1", "198.51.100.200", "203.0.113.254")) {
            assertFalse(code(Addr.v4(allowed), Map.of(), Set.of()), "must be allowed: " + allowed);
            assertFalse(oracleProtected(Addr.v4(allowed), Set.of()), "oracle self-check: " + allowed);
        }
        for (String blocked : List.of("10.96.0.0", "10.111.255.255", "10.104.0.1", "100.64.0.0",
                "100.127.255.255", "100.100.100.100", "10.42.0.0", "10.42.255.255", "10.43.0.1", "10.43.255.255",
                "10.244.0.0", "10.244.255.255", "0.0.0.0", "0.255.255.255", "127.0.0.1", "127.255.255.255",
                "169.254.0.0", "169.254.255.255", "224.0.0.0", "239.255.255.255", "240.0.0.0",
                "255.255.255.255")) {
            assertTrue(code(Addr.v4(blocked), Map.of(), Set.of()), "must be protected: " + blocked);
            assertTrue(oracleProtected(Addr.v4(blocked), Set.of()), "oracle self-check: " + blocked);
        }
    }

    @Test
    void randomIpv4AndTheirMappedFormsMatchTheOracle() {
        int protectedCount = 0;
        int allowedCount = 0;
        int mappedCount = 0;
        int total = 0;
        for (int seed : SEEDS) {
            Mulberry32 r = new Mulberry32(seed);
            for (int i = 0; i < 5000; i++) {
                Addr a = randomV4(r);
                boolean expected = oracleProtected(a, Set.of());
                boolean actual = ScriptRunPodSpec.isProtectedEgressAddress(a.inet(), Map.of(), Set.of());
                assertEquals(expected, actual, where(seed, i, a));
                Addr mapped = Addr.mappedOf(a);
                assertEquals(expected, ScriptRunPodSpec.isProtectedEgressAddress(mapped.inet6Kept(), Map.of(),
                        Set.of()), where(seed, i, mapped));
                mappedCount++;
                total++;
                if (expected) {
                    protectedCount++;
                } else {
                    allowedCount++;
                }
            }
        }
        assertTrue(protectedCount * 5 >= total, "protected floor: " + protectedCount + "/" + total);
        assertTrue(allowedCount * 5 >= total, "allowed floor: " + allowedCount + "/" + total);
        assertEquals(total, mappedCount);
    }

    // ------------------------------------------------------------------------------------------------------------
    // 2. Environment and node address sets.
    // ------------------------------------------------------------------------------------------------------------

    private record EnvCase(String key, String value, List<String> named) {
    }

    private static final List<EnvCase> ENV_CASES = List.of(
            new EnvCase("KUBERNETES_SERVICE_HOST", "192.0.2.10", List.of("192.0.2.10")),
            new EnvCase("KUBERNETES_SERVICE_HOST", " [2001:DB8::A] ", List.of("2001:db8::a")),
            new EnvCase("UI2_DB_HOST", "198.51.100.20", List.of("198.51.100.20")),
            new EnvCase("UI2_NODE_IPS",
                    " 203.0.113.30 ,  [2001:DB8::31] ,2001:0DB8:0000:0000:0000:0000:0000:0032, ,fe80::1%eth0,"
                            + " 2001:db8::33%eth1",
                    List.of("203.0.113.30", "2001:db8::31", "2001:db8::32", "2001:db8::33", "fe80::1")),
            new EnvCase("UI2_PROTECTED_EGRESS_IPS",
                    "198.51.100.40,[2001:db8::41%eth0],not-an-address,::zz,1:2:3:4:5:6:7:8:9,[],%eth0,  ,[,]",
                    List.of("198.51.100.40", "2001:db8::41")));

    private static Addr parseAny(String text) {
        return text.contains(":") ? Addr.v6(text) : Addr.v4(text);
    }

    @Test
    void environmentAddressVariablesProtectExactlyTheNamedAddresses() throws Exception {
        for (EnvCase c : ENV_CASES) {
            Map<String, String> env = Map.of(c.key(), c.value());
            Set<Addr> explicit = oracleExplicit(env, Set.of(), null);
            for (String named : c.named()) {
                Addr a = parseAny(named);
                assertTrue(oracleProtected(a, explicit), "oracle self-check " + c + " " + a);
                assertTrue(code(a, env, Set.of()), c.key() + "=" + c.value() + " must protect " + a);
                for (long d : new long[] {-1, 1}) {
                    Addr n = a.plus(d);
                    assertEquals(oracleProtected(n, explicit), code(n, env, Set.of()),
                            c.key() + "=" + c.value() + " neighbour " + n);
                }
            }
            // The same environment through resolveEgress: only the neighbours survive.
            List<Addr> answers = new ArrayList<>();
            for (String named : c.named()) {
                Addr a = parseAny(named);
                answers.add(a);
                answers.add(a.plus(1));
                answers.add(a.plus(-1));
            }
            assertResolvedLikeOracle(env, Set.of(), answers, c.toString());
        }
    }

    @Test
    void ipv6TokenInCompressedAndExpandedFormProtectsTheSameAddress() {
        Addr target = Addr.v6("2001:db8::50");
        for (String token : List.of("2001:db8::50", "2001:0DB8:0:0:0:0:0:0050",
                "2001:0db8:0000:0000:0000:0000:0000:0050", "[2001:DB8::50]", "2001:db8::50%eth0",
                "[2001:db8:0:0::50%eth0]")) {
            for (String key : ADDRESS_ENV_KEYS) {
                Map<String, String> env = Map.of(key, token);
                assertTrue(code(target, env, Set.of()), key + "=" + token);
                assertFalse(code(target.plus(1), env, Set.of()), key + "=" + token + " +1");
                assertFalse(code(target.plus(-1), env, Set.of()), key + "=" + token + " -1");
            }
            Set<String> nodes = Set.of(token);
            assertTrue(code(target, Map.of(), nodes), "nodeIps=" + token);
            assertFalse(code(target.plus(1), Map.of(), nodes), "nodeIps=" + token + " +1");
        }
    }

    @Test
    void nodeIpSetProtectsExactlyTheNamedAddresses() throws Exception {
        Set<String> nodes = Set.of("192.0.2.70", "2001:db8:0:0:0:0:0:71", "2001:DB8::72", "[2001:db8::73]",
                "2001:db8::74%eth0");
        Set<Addr> explicit = oracleExplicit(Map.of(), nodes, null);
        List<Addr> answers = new ArrayList<>();
        for (String named : List.of("192.0.2.70", "2001:db8::71", "2001:db8::72", "2001:db8::73", "2001:db8::74")) {
            Addr a = parseAny(named);
            assertTrue(oracleProtected(a, explicit), "oracle self-check " + a);
            assertTrue(code(a, Map.of(), nodes), "nodeIps must protect " + a);
            for (long d : new long[] {-1, 1}) {
                Addr n = a.plus(d);
                assertEquals(oracleProtected(n, explicit), code(n, Map.of(), nodes), "nodeIps neighbour " + n);
            }
            answers.add(a);
            answers.add(a.plus(1));
            answers.add(a.plus(-1));
        }
        assertResolvedLikeOracle(Map.of(), nodes, answers, "nodeIps " + nodes);
    }

    @Test
    void blankAndGarbageTokensProtectNothingAndDoNotThrow() {
        Map<String, String> env = new HashMap<>();
        for (String key : ADDRESS_ENV_KEYS) {
            env.put(key, " , ,not-an-address,::zz,1:2:3:4:5:6:7:8:9,[],[,],%eth0,%,fw-tango-04.example.test");
        }
        Set<String> nodes = Set.of("", " ", "garbage", "::zz", "[]");
        Mulberry32 r = new Mulberry32(SEEDS[0]);
        for (int i = 0; i < 300; i++) {
            Addr a = r.percent(50) ? r.pick(DOC_V4).first().plus(r.below(256))
                    : new Addr(6, DOC_V6.base.or(r.bits(96)));
            assertFalse(code(a, env, nodes), where(SEEDS[0], i, a));
        }
        assertTrue(ScriptRunPodSpec.isProtectedEgressAddress(null, Map.of(), Set.of()), "null fails closed");
        assertTrue(ScriptRunPodSpec.isProtectedEgressAddress(null, null, null), "null fails closed");
        assertFalse(ScriptRunPodSpec.isProtectedEgressAddress(Addr.v4("192.0.2.9").inet(), null, null));
        assertTrue(ScriptRunPodSpec.isProtectedEgressAddress(Addr.v4("10.43.0.9").inet(), null, null));
    }

    @Test
    void resolvedDatabaseHostAddressesAreBlocked() throws Exception {
        Map<String, String> env = Map.of("UI2_DB_HOST", " db-primary.example.test ");
        FakeResolver resolver = new FakeResolver(Map.of(
                "db-primary.example.test", List.of(Addr.v4("198.51.100.60"), Addr.v6("2001:db8::60")),
                "fw-tango-04.example.test", List.of(Addr.v4("198.51.100.60"), Addr.v4("198.51.100.61"),
                        Addr.v6("2001:db8::60"), Addr.v6("2001:db8::61"))));
        List<ScriptRunPodSpec.ResolvedEgress> out = ScriptRunPodSpec.resolveEgress(
                List.of("fw-tango-04.example.test:443", "DB-Primary.Example.Test.:5432"), resolver, env, Set.of());
        assertEquals(List.of(
                new ScriptRunPodSpec.ResolvedEgress("fw-tango-04.example.test", 443,
                        List.of("198.51.100.61/32", "2001:db8:0:0:0:0:0:61/128"), true),
                new ScriptRunPodSpec.ResolvedEgress("db-primary.example.test.", 5432, List.of(), true)), out);
        assertEquals(List.of("db-primary.example.test", "fw-tango-04.example.test"), resolver.calls,
                "the DB host is resolved once for the protected set and never as a declared entry");
    }

    private static void assertResolvedLikeOracle(Map<String, String> env, Set<String> nodes, List<Addr> answers,
            String label) throws Exception {
        FakeResolver resolver = new FakeResolver(Map.of("target.example.test", answers));
        List<ScriptRunPodSpec.ResolvedEgress> out =
                ScriptRunPodSpec.resolveEgress(List.of("target.example.test:443"), resolver, env, nodes);
        Set<Addr> explicit = oracleExplicit(env, nodes, resolver.model);
        List<String> expected = new ArrayList<>();
        boolean blocked = false;
        for (Addr a : answers) {
            if (oracleProtected(a, explicit)) {
                blocked = true;
            } else if (!expected.contains(policyText(a))) {
                expected.add(policyText(a));
            }
        }
        assertEquals(List.of(new ScriptRunPodSpec.ResolvedEgress("target.example.test", 443, expected, blocked)),
                out, label);
    }

    private static String policyText(Addr a) {
        Addr c = a.canonical();
        return c.text() + (c.family == 4 ? "/32" : "/128");
    }

    /**
     * Regressions this oracle found on 2026-11-29 in the package-private overloads (the resolveEgress path already
     * normalised its inputs, so no declared entry could reach these addresses through it).
     */
    @Test
    void regression_20261129_inputsTheOracleFoundUnprotected() {
        // 1. A host that is empty after normalisation was not fail-closed.
        for (String h : List.of(".", "...", "[]", "[ ]", "[.]")) {
            assertTrue(ScriptRunPodSpec.isProtectedEgressHost(h, Map.of()), "[" + h + "]");
        }
        // 2. nodeIps entries were compared raw: a compressed, upper-case, bracketed or zoned IPv6 entry missed.
        Addr node = Addr.v6("2001:db8::72");
        for (String entry : List.of("2001:db8::72", "2001:DB8::72", "[2001:db8::72]", "2001:db8::72%eth0")) {
            assertTrue(code(node, Map.of(), Set.of(entry)), "nodeIps=" + entry);
            assertFalse(code(node.plus(1), Map.of(), Set.of(entry)), "nodeIps=" + entry + " +1");
        }
        // 3. A bracketed environment token with a zone id ("[v6%zone]") was not parsed.
        Addr zoned = Addr.v6("2001:db8::41");
        for (String key : ADDRESS_ENV_KEYS) {
            assertTrue(code(zoned, Map.of(key, "[2001:db8::41%eth0]"), Set.of()), key);
        }
    }

    // ------------------------------------------------------------------------------------------------------------
    // 3. IPv6 and IPv4-mapped forms.
    // ------------------------------------------------------------------------------------------------------------

    @Test
    void ipv6RangeBoundariesClassifyAsTheContractSays() {
        for (String blocked : List.of("::", "::1", "fe80::", "fe80::1", "febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
                "fe9a:1:2:3::4", "ff00::", "ff02::1", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "fd00:42::",
                "fd00:42:ffff:ffff:ffff:ffff:ffff:ffff", "fd00:43::", "fd00:43::15",
                "fd00:43:ffff:ffff:ffff:ffff:ffff:ffff")) {
            Addr a = Addr.v6(blocked);
            assertTrue(oracleProtected(a, Set.of()), "oracle self-check " + a);
            assertTrue(code(a, Map.of(), Set.of()), "must be protected: " + a);
        }
        // Neighbours the contract decides: below fe80::/10 (fe00::/9, not link-local) and either side of the two
        // cluster /32s. The neighbour above fe80::/10 is fec0:: and below ff00:: is feff:..., both site-local:
        // that form is not decided by the contract (OBSERVED_siteLocal_is_allowed).
        for (String allowed : List.of("fe7f:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "fd00:41::",
                "fd00:41:ffff:ffff:ffff:ffff:ffff:ffff", "fd00:44::", "fd00:44::1", "2001:db8::1",
                "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff")) {
            Addr a = Addr.v6(allowed);
            assertFalse(oracleProtected(a, Set.of()), "oracle self-check " + a);
            assertFalse(code(a, Map.of(), Set.of()), "must be allowed: " + a);
        }
    }

    @Test
    void mappedFormOfEveryIpv4BoundaryIsProtectedExactlyWhenTheIpv4AddressIs() throws Exception {
        int mapped = 0;
        for (Cidr c : PROTECTED_V4) {
            for (Addr v4 : List.of(c.first(), c.last(), c.first().plus(-1), c.last().plus(1))) {
                if (!v4.inRange()) {
                    continue;
                }
                boolean expected = oracleProtected(v4, Set.of());
                Addr m = Addr.mappedOf(v4);
                InetAddress parsed = InetAddress.getByName("::ffff:" + v4.text());
                assertInstanceOf(Inet4Address.class, parsed, "JDK turns the mapped text into IPv4: " + m);
                assertEquals(expected, ScriptRunPodSpec.isProtectedEgressAddress(parsed, Map.of(), Set.of()),
                        "text ::ffff:" + v4.text());
                assertEquals(expected, ScriptRunPodSpec.isProtectedEgressAddress(m.inet(), Map.of(), Set.of()),
                        "bytes " + m);
                InetAddress kept = m.inet6Kept();
                assertInstanceOf(Inet6Address.class, kept, "kept as IPv6: " + m);
                assertEquals(expected, ScriptRunPodSpec.isProtectedEgressAddress(kept, Map.of(), Set.of()),
                        "Inet6Address " + m);
                assertEquals(expected, ScriptRunPodSpec.isProtectedEgressAddress(
                        InetAddress.getByName("::ffff:" + Long.toHexString(v4.value.longValue() >>> 16)
                                + ":" + Long.toHexString(v4.value.longValue() & 0xffff)), Map.of(), Set.of()),
                        "hex text " + m);
                mapped++;
            }
        }
        assertTrue(mapped >= 36, "mapped boundary cases: " + mapped);
        // A node or environment address in IPv4 form also blocks its mapped spelling, and the other way round.
        Map<String, String> env = Map.of("UI2_NODE_IPS", "::ffff:192.0.2.80, 198.51.100.81");
        assertTrue(code(Addr.v4("192.0.2.80"), env, Set.of()));
        assertTrue(ScriptRunPodSpec.isProtectedEgressAddress(Addr.mappedOf(Addr.v4("198.51.100.81")).inet6Kept(),
                env, Set.of()));
        assertFalse(code(Addr.v4("192.0.2.81"), env, Set.of()));
    }

    @Test
    void randomIpv6MatchesTheOracle() {
        int protectedCount = 0;
        int allowedCount = 0;
        int mappedCount = 0;
        int total = 0;
        for (int seed : SEEDS) {
            Mulberry32 r = new Mulberry32(seed ^ 0x6a6a6a6a);
            for (int i = 0; i < 2000; i++) {
                Addr a = randomV6(r);
                boolean expected = oracleProtected(a, Set.of());
                InetAddress inet = a.isMapped() && r.percent(50) ? a.inet6Kept() : a.inet();
                assertEquals(expected, ScriptRunPodSpec.isProtectedEgressAddress(inet, Map.of(), Set.of()),
                        where(seed, i, a));
                total++;
                if (a.isMapped()) {
                    mappedCount++;
                }
                if (expected) {
                    protectedCount++;
                } else {
                    allowedCount++;
                }
            }
        }
        assertTrue(protectedCount * 5 >= total, "protected floor: " + protectedCount + "/" + total);
        assertTrue(allowedCount * 5 >= total, "allowed floor: " + allowedCount + "/" + total);
        assertTrue(mappedCount * 10 >= total, "mapped floor: " + mappedCount + "/" + total);
    }

    // S-17 / Q14 option A: IPv6 forms that embed an IPv4 address are unwrapped and judged by the IPv4 rules.

    /** IPv4-compatible {@code ::a.b.c.d} (RFC 4291) unwraps the embedded IPv4 and applies the IPv4 rules (Q14 A, S-17). */
    @Test
    void DEFECT_S17_ipv4Compatible_unwrapsEmbeddedIpv4() {
        Addr protectedAddr = Addr.ipv4CompatibleOf(Addr.v4("10.43.0.1"));
        assertInstanceOf(Inet6Address.class, protectedAddr.inet());
        assertTrue(code(protectedAddr, Map.of(), Set.of()),
                "embedded protected IPv4 must be refused: " + protectedAddr);

        Addr publicAddr = Addr.ipv4CompatibleOf(Addr.v4("192.0.2.1"));
        assertInstanceOf(Inet6Address.class, publicAddr.inet());
        assertFalse(code(publicAddr, Map.of(), Set.of()),
                "embedded public IPv4 must stay allowed: " + publicAddr);
    }

    /** NAT64 well-known prefix {@code 64:ff9b::/96} (RFC 6052) unwraps the embedded IPv4 (Q14 A, S-17); RFC 8215 local-use fails closed. */
    @Test
    void DEFECT_S17_nat64WellKnownPrefix_unwrapsEmbeddedIpv4() {
        assertTrue(code(Addr.v6("64:ff9b::a2b:1"), Map.of(), Set.of()),
                "NAT64 WKP embedding protected 10.43.0.1 must be refused");
        assertFalse(code(Addr.v6("64:ff9b::c000:201"), Map.of(), Set.of()),
                "NAT64 WKP embedding public 192.0.2.1 must stay allowed");
        assertTrue(code(Addr.v6("64:ff9b:1::c000:201"), Map.of(), Set.of()),
                "RFC 8215 local-use NAT64 has ambiguous IPv4 offset and must fail closed");
    }

    /** 6to4 {@code 2002::/16} (RFC 3056) unwraps the embedded IPv4 in bytes 2..5 (Q14 A, S-17). */
    @Test
    void DEFECT_S17_sixToFour_unwrapsEmbeddedIpv4() {
        assertTrue(code(Addr.v6("2002:a2b:1::"), Map.of(), Set.of()),
                "6to4 embedding protected 10.43.0.1 must be refused");
        assertTrue(code(Addr.v6("2002:a2b:1:1234::5678"), Map.of(), Set.of()),
                "6to4 with non-zero SLA/interface ID embedding protected 10.43.0.1 must be refused");
        assertFalse(code(Addr.v6("2002:c000:201::"), Map.of(), Set.of()),
                "6to4 embedding public 192.0.2.1 must stay allowed");
        assertFalse(code(Addr.v6("2002:c633:6401::1"), Map.of(), Set.of()),
                "6to4 embedding public 198.51.100.1 must stay allowed");
    }

    /** Table test over the three IPv4-embedding IPv6 forms x (protected ranges, explicit protected IPs, public IPs). */
    @Test
    void embeddedIpv4FormsTableMatchesPlainIpv4Decision() throws Exception {
        record EmbeddedForm(String name, java.util.function.Function<Addr, Addr> wrap) {
        }
        List<EmbeddedForm> forms = List.of(
                new EmbeddedForm("ipv4-compatible", Addr::ipv4CompatibleOf),
                new EmbeddedForm("nat64-wkp", Addr::nat64WellKnownOf),
                new EmbeddedForm("6to4", v4 -> Addr.sixToFourOf(v4, 1L)));
        List<String> protectedV4s = List.of(
                "0.0.0.1", "127.0.0.1", "169.254.169.254", "224.0.0.1", "240.0.0.1",
                "10.42.0.5", "10.43.0.1", "10.96.0.1", "10.244.0.1", "100.64.0.1");
        List<String> publicV4s = List.of("192.0.2.1", "198.51.100.10", "10.44.0.1");
        Map<String, String> explicitEnv = Map.of("UI2_NODE_IPS", "192.0.2.80");
        Set<String> explicitNodes = Set.of("198.51.100.81");

        for (EmbeddedForm form : forms) {
            for (String ip : protectedV4s) {
                Addr v4 = Addr.v4(ip);
                Addr wrapped = form.wrap().apply(v4);
                assertTrue(code(v4, Map.of(), Set.of()), "plain IPv4 self-check " + ip);
                assertTrue(code(wrapped, Map.of(), Set.of()),
                        form.name() + " embedding protected " + ip + " (" + wrapped + ") must be refused");
            }
            for (String ip : publicV4s) {
                Addr v4 = Addr.v4(ip);
                Addr wrapped = form.wrap().apply(v4);
                assertFalse(code(v4, Map.of(), Set.of()), "plain IPv4 self-check " + ip);
                assertFalse(code(wrapped, Map.of(), Set.of()),
                        form.name() + " embedding public " + ip + " (" + wrapped + ") must stay allowed");
            }
            // Explicit protected IPv4 from env and nodeIps is also refused when embedded in each IPv6 form.
            assertTrue(code(form.wrap().apply(Addr.v4("192.0.2.80")), explicitEnv, Set.of()),
                    form.name() + " embedding UI2_NODE_IPS 192.0.2.80 must be refused");
            assertTrue(code(form.wrap().apply(Addr.v4("198.51.100.81")), Map.of(), explicitNodes),
                    form.name() + " embedding nodeIps 198.51.100.81 must be refused");
            assertFalse(code(form.wrap().apply(Addr.v4("192.0.2.81")), explicitEnv, explicitNodes),
                    form.name() + " embedding unprotected neighbour 192.0.2.81 must stay allowed");

            // End-to-end through resolveEgress: embedded protected IPv4 is blocked identically to plain IPv4.
            Addr protWrapped = form.wrap().apply(Addr.v4("10.43.0.1"));
            Addr pubWrapped = form.wrap().apply(Addr.v4("192.0.2.1"));
            FakeResolver resolver = new FakeResolver(Map.of(
                    "prot.example.test", List.of(protWrapped),
                    "pub.example.test", List.of(pubWrapped)));
            List<ScriptRunPodSpec.ResolvedEgress> resolved = ScriptRunPodSpec.resolveEgress(
                    List.of("prot.example.test:443", "pub.example.test:443"), resolver, Map.of(), Set.of());
            assertEquals(List.of(
                    entry("prot.example.test", 443, true),
                    entry("pub.example.test", 443, false, pubWrapped.text() + "/128")),
                    resolved, form.name() + " resolveEgress");
        }
    }

    // Observations: forms the contract sentence does not decide. Each pins today's answer so that a later change is
    // visible; none is a verdict. They are listed as questions for the Product Owner.

    /** Site-local {@code fec0::/10} (deprecated by RFC 3879), including the neighbours of fe80::/10 and ff00::/8. */
    @Test
    void OBSERVED_siteLocal_is_allowed() {
        for (String s : List.of("fec0::", "fec0::1", "feff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")) {
            assertFalse(code(Addr.v6(s), Map.of(), Set.of()), "observed answer changed for " + s);
        }
    }

    /** Unique-local {@code fc00::/7} outside the two cluster /32s. */
    @Test
    void OBSERVED_uniqueLocalOutsideClusterRanges_is_allowed() {
        for (String s : List.of("fd12:3456::1", "fc00::1", "fd00::1", "fd42::1")) {
            assertFalse(code(Addr.v6(s), Map.of(), Set.of()), "observed answer changed for " + s);
        }
    }

    // ------------------------------------------------------------------------------------------------------------
    // 4. Host names.
    // ------------------------------------------------------------------------------------------------------------

    @Test
    void protectedNamesAndSuffixesAreProtectedInEverySpelling() {
        List<String> names = new ArrayList<>(PROTECTED_NAMES);
        for (String suffix : PROTECTED_SUFFIXES) {
            names.add("fw-tango-04" + suffix);
            names.add("a.b.c" + suffix);
            names.add("ui2-db.ui2" + suffix);
        }
        int checked = 0;
        for (String name : names) {
            for (String spelling : spellings(name)) {
                assertTrue(oracleProtectedHost(spelling, Map.of()), "oracle self-check " + spelling);
                assertTrue(ScriptRunPodSpec.isProtectedEgressHost(spelling, Map.of()),
                        "must be protected: [" + spelling + "]");
                checked++;
            }
        }
        assertTrue(checked >= 200, "spellings checked: " + checked);
    }

    @Test
    void nearMissNamesAreNotProtected() {
        for (String name : NEAR_MISSES) {
            for (String spelling : spellings(name)) {
                assertFalse(oracleProtectedHost(spelling, Map.of()), "oracle self-check " + spelling);
                assertFalse(ScriptRunPodSpec.isProtectedEgressHost(spelling, Map.of()),
                        "must not be protected: [" + spelling + "]");
            }
        }
    }

    @Test
    void nullEmptyAndBlankNamesFailClosed() {
        java.util.Arrays.asList(null, "", " ", "\t", " \n ", ".", "...", "[]", "[ ]", "[.]").forEach(h -> {
            assertTrue(oracleProtectedHost(h, Map.of()), "oracle self-check [" + h + "]");
            assertTrue(ScriptRunPodSpec.isProtectedEgressHost(h, Map.of()), "must fail closed: [" + h + "]");
            assertTrue(ScriptRunPodSpec.isProtectedEgressHost(h, null), "must fail closed (null env): [" + h + "]");
        });
    }

    @Test
    void environmentNamedHostsMatchCaseInsensitivelyAndAroundWhitespace() {
        Map<String, String> env = Map.of("UI2_DB_HOST", "  Db-Primary.Example.Test  ",
                "KUBERNETES_SERVICE_HOST", " 192.0.2.1 ");
        for (String host : List.of("db-primary.example.test", "DB-PRIMARY.EXAMPLE.TEST", "Db-Primary.Example.Test.",
                " db-primary.example.test ", "[db-primary.example.test]", "192.0.2.1", " 192.0.2.1", "[192.0.2.1]")) {
            assertTrue(oracleProtectedHost(host, env), "oracle self-check " + host);
            assertTrue(ScriptRunPodSpec.isProtectedEgressHost(host, env), "must be protected: [" + host + "]");
        }
        for (String host : List.of("db-primary.example.tes", "xdb-primary.example.test", "db-primary.example.test.x",
                "192.0.2.10", "192.0.2.1.example.test")) {
            assertFalse(oracleProtectedHost(host, env), "oracle self-check " + host);
            assertFalse(ScriptRunPodSpec.isProtectedEgressHost(host, env), "must not be protected: [" + host + "]");
        }
        assertFalse(ScriptRunPodSpec.isProtectedEgressHost("db-primary.example.test", Map.of()));
        assertFalse(ScriptRunPodSpec.isProtectedEgressHost("db-primary.example.test", null));
    }

    // ------------------------------------------------------------------------------------------------------------
    // 5. resolveEgress entry grammar.
    // ------------------------------------------------------------------------------------------------------------

    /** A table resolver: unknown host throws {@link UnknownHostException}, {@code boom.*} throws a runtime error. */
    private static final class FakeResolver implements ScriptRunPodSpec.HostResolver {
        final Map<String, List<Addr>> model;
        final List<String> calls = new ArrayList<>();

        FakeResolver(Map<String, List<Addr>> model) {
            this.model = model;
        }

        @Override
        public List<InetAddress> resolve(String host) throws IOException {
            calls.add(host);
            String key = canonicalName(host);
            if (key.startsWith("boom.")) {
                throw new IllegalStateException("resolver failure for " + host);
            }
            List<Addr> found = model.get(key);
            if (found == null) {
                throw new UnknownHostException(host);
            }
            List<InetAddress> out = new ArrayList<>();
            for (int i = 0; i < found.size(); i++) {
                Addr a = found.get(i);
                out.add(a.isMapped() && i % 2 == 0 ? a.inet6Kept() : a.inet());
            }
            return out;
        }
    }

    private static ScriptRunPodSpec.ResolvedEgress entry(String host, int port, boolean blocked, String... addresses) {
        return new ScriptRunPodSpec.ResolvedEgress(host, port, List.of(addresses), blocked);
    }

    @Test
    void declaredEntryGrammar() throws Exception {
        Map<String, List<Addr>> dns = new LinkedHashMap<>();
        dns.put("fw-tango-04.example.test", List.of(Addr.v4("192.0.2.44")));
        dns.put("2001:db8::44", List.of(Addr.v6("2001:db8::44")));
        dns.put("mixed.example.test", List.of(Addr.v4("192.0.2.60"), Addr.v4("10.43.0.10"), Addr.v6("2001:db8::60"),
                Addr.v6("fe80::1"), Addr.mappedOf(Addr.v4("10.42.0.5")), Addr.v4("192.0.2.60"),
                Addr.mappedOf(Addr.v4("192.0.2.61")), Addr.v6("2001:db8::60")));
        // Protected names are mapped to allowed addresses: only the name check can keep them out.
        for (String name : List.of("kubernetes.default.svc", "registry", "ui2-db", "localhost", "x.cluster.local")) {
            dns.put(name, List.of(Addr.v4("192.0.2.99")));
        }
        FakeResolver resolver = new FakeResolver(dns);
        List<String> declared = List.of(
                "fw-tango-04.example.test:443",
                "FW-Tango-04.Example.Test:1",
                "fw-tango-04.example.test:65535",
                "[2001:db8::44]:8443",
                // lastIndexOf(':') takes the text after the final colon as the port, so a bare IPv6 literal with a
                // port parses as host 2001:db8::44 and port 443 ...
                "2001:db8::44:443",
                // ... and a bare IPv6 literal without a port parses as host "2001:db8:" and port 44, which then
                // does not resolve. The bracket form is the unambiguous one; this pins today's reading.
                "2001:db8::44",
                // Integer.parseInt accepts a leading plus sign: pinned, not a verdict.
                "fw-tango-04.example.test:+443",
                "fw-tango-04.example.test:0",
                "fw-tango-04.example.test:65536",
                "fw-tango-04.example.test:-1",
                "fw-tango-04.example.test:-443",
                "fw-tango-04.example.test:https",
                "fw-tango-04.example.test: 443",
                "fw-tango-04.example.test:99999999999",
                "fw-tango-04.example.test",
                "fw-tango-04.example.test:",
                ":443",
                "",
                "[]:443",
                "mixed.example.test:443",
                "mixed.example.test:443",
                "kubernetes.default.svc:443",
                "REGISTRY.:5000",
                "ui2-db:5432",
                "[localhost]:22",
                "x.Cluster.Local:80",
                "boom.example.test:443",
                "unknown.example.test:443",
                "fw-tango-04.example.test:8443");
        List<ScriptRunPodSpec.ResolvedEgress> out =
                ScriptRunPodSpec.resolveEgress(declared, resolver, Map.of(), Set.of());
        assertEquals(List.of(
                entry("fw-tango-04.example.test", 443, false, "192.0.2.44/32"),
                entry("fw-tango-04.example.test", 1, false, "192.0.2.44/32"),
                entry("fw-tango-04.example.test", 65535, false, "192.0.2.44/32"),
                entry("2001:db8::44", 8443, false, "2001:db8:0:0:0:0:0:44/128"),
                entry("2001:db8::44", 443, false, "2001:db8:0:0:0:0:0:44/128"),
                entry("2001:db8:", 44, false),
                entry("fw-tango-04.example.test", 443, false, "192.0.2.44/32"),
                entry("", 443, true),
                entry("mixed.example.test", 443, true, "192.0.2.60/32", "2001:db8:0:0:0:0:0:60/128", "192.0.2.61/32"),
                entry("mixed.example.test", 443, true, "192.0.2.60/32", "2001:db8:0:0:0:0:0:60/128", "192.0.2.61/32"),
                entry("kubernetes.default.svc", 443, true),
                entry("registry.", 5000, true),
                entry("ui2-db", 5432, true),
                entry("localhost", 22, true),
                entry("x.cluster.local", 80, true),
                entry("boom.example.test", 443, false),
                entry("unknown.example.test", 443, false),
                entry("fw-tango-04.example.test", 8443, false, "192.0.2.44/32")), out);
        for (String call : resolver.calls) {
            assertFalse(oracleProtectedHost(call, Map.of()), "a protected name was resolved: " + call);
        }
        assertEquals(List.of("fw-tango-04.example.test", "FW-Tango-04.Example.Test", "fw-tango-04.example.test",
                "2001:db8::44", "2001:db8::44", "2001:db8:", "fw-tango-04.example.test", "mixed.example.test",
                "mixed.example.test", "boom.example.test", "unknown.example.test", "fw-tango-04.example.test"),
                resolver.calls);
        assertEquals(List.of(), ScriptRunPodSpec.resolveEgress(null, resolver, Map.of(), Set.of()));
        assertEquals(List.of(), ScriptRunPodSpec.resolveEgress(List.of(), resolver, Map.of(), Set.of()));
    }

    // ------------------------------------------------------------------------------------------------------------
    // 5b and 6. Seeded declared lists against the oracle, with non-vacuity floors.
    // ------------------------------------------------------------------------------------------------------------

    private static final List<String> ALLOWED_NAMES = List.of("fw-tango-04.example.test", "fw-juliet-06.example.test",
            "fw-bravo-02.example.test", "cls-romeo-01.example.test", "fw-sierra-11.example.test",
            "fw-echo-07.example.test");

    private static final Map<String, String> LIST_ENV = Map.of(
            "KUBERNETES_SERVICE_HOST", "192.0.2.1",
            "UI2_DB_HOST", "db-primary.example.test",
            "UI2_NODE_IPS", "203.0.113.7, [2001:DB8::7]",
            "UI2_PROTECTED_EGRESS_IPS", "198.51.100.9");

    private static final Set<String> LIST_NODES = Set.of("203.0.113.8", "2001:db8::8");

    private static final List<Addr> EXPLICIT_POOL = List.of(Addr.v4("192.0.2.1"), Addr.v4("198.51.100.5"),
            Addr.v6("2001:db8::5"), Addr.v4("203.0.113.7"), Addr.v6("2001:db8::7"), Addr.v4("198.51.100.9"),
            Addr.v4("203.0.113.8"), Addr.v6("2001:db8::8"));

    private static Addr randomAnswer(Mulberry32 r) {
        int mode = r.below(10);
        if (mode < 4) {
            return randomV4(r);
        }
        if (mode < 7) {
            return randomV6(r);
        }
        Addr a = r.pick(EXPLICIT_POOL);
        return mode == 7 ? a.plus(r.percent(50) ? 1 : -1) : (mode == 8 && a.family == 4 ? Addr.mappedOf(a) : a);
    }

    private static String spell(Mulberry32 r, String name) {
        switch (r.below(6)) {
            case 0:
                return name.toUpperCase(Locale.ROOT);
            case 1:
                return mixedCase(name);
            case 2:
                return name + ".";
            case 3:
                return "[" + name + "]";
            default:
                return name;
        }
    }

    private static String validPort(Mulberry32 r) {
        int port = 1 + r.below(65535);
        return r.percent(3) ? "+" + port : Integer.toString(port);
    }

    private static String malformed(Mulberry32 r, String name) {
        switch (r.below(9)) {
            case 0:
                return name + ":0";
            case 1:
                return name + ":" + (65536 + r.below(100000));
            case 2:
                return name + ":-" + (1 + r.below(65535));
            case 3:
                return name + ":port";
            case 4:
                return name;
            case 5:
                return ":" + (1 + r.below(65535));
            case 6:
                return name + ":";
            case 7:
                return name + ":99999999999";
            default:
                return name + ": " + (1 + r.below(65535));
        }
    }

    /** The oracle's reading of one entry: port is the text after the final colon, host is the rest. */
    private record Parsed(String host, int port) {
    }

    private static Optional<Parsed> oracleParse(String entry) {
        int colon = entry.lastIndexOf(':');
        if (colon < 1) {
            return Optional.empty();
        }
        String portText = entry.substring(colon + 1);
        if (!portText.matches("[+-]?[0-9]{1,18}")) {
            return Optional.empty();
        }
        long port = Long.parseLong(portText);
        if (port < 1 || port > 65535) {
            return Optional.empty();
        }
        String host = entry.substring(0, colon);
        if (host.length() >= 2 && host.startsWith("[") && host.endsWith("]")) {
            host = host.substring(1, host.length() - 1);
        }
        return Optional.of(new Parsed(host, (int) port));
    }

    @Test
    void seededDeclaredListsMatchTheOracle() throws Exception {
        int lists = 0;
        int emptyLists = 0;
        int entries = 0;
        int malformedCount = 0;
        int nameProtected = 0;
        int withAllowed = 0;
        int mixed = 0;
        int unresolved = 0;
        for (int seed : SEEDS) {
            Mulberry32 r = new Mulberry32(seed ^ 0x1e57);
            for (int i = 0; i < 2000; i++) {
                Map<String, List<Addr>> dns = new HashMap<>();
                dns.put("db-primary.example.test", List.of(Addr.v4("198.51.100.5"), Addr.v6("2001:db8::5")));
                for (String name : ALLOWED_NAMES) {
                    List<Addr> answers = new ArrayList<>();
                    int n = r.below(5);
                    for (int k = 0; k < n; k++) {
                        answers.add(randomAnswer(r));
                    }
                    dns.put(name, answers);
                }
                List<String> declared = new ArrayList<>();
                int size = r.below(7);
                for (int k = 0; k < size; k++) {
                    int kind = r.below(100);
                    if (kind < 30) {
                        declared.add(spell(r, r.pick(ALLOWED_NAMES)) + ":" + validPort(r));
                    } else if (kind < 50) {
                        String name = r.percent(70) ? r.pick(PROTECTED_NAMES)
                                : r.percent(50) ? r.pick(List.of("db-primary.example.test", "192.0.2.1"))
                                : "fw-tango-04" + r.pick(PROTECTED_SUFFIXES);
                        declared.add(spell(r, name) + ":" + validPort(r));
                    } else if (kind < 65) {
                        Addr literal = r.percent(50) ? randomV4(r) : randomV6(r).canonical();
                        dns.put(literal.text(), List.of(literal));
                        String host = literal.family == 6 && r.percent(70) ? "[" + literal.text() + "]"
                                : literal.text();
                        declared.add(host + ":" + validPort(r));
                    } else if (kind < 75) {
                        declared.add(r.pick(List.of("boom.example.test", "unknown.example.test")) + ":"
                                + validPort(r));
                    } else {
                        declared.add(malformed(r, r.pick(ALLOWED_NAMES)));
                    }
                }

                FakeResolver resolver = new FakeResolver(dns);
                List<ScriptRunPodSpec.ResolvedEgress> actual =
                        ScriptRunPodSpec.resolveEgress(declared, resolver, LIST_ENV, LIST_NODES);
                Set<Addr> explicit = oracleExplicit(LIST_ENV, LIST_NODES, dns);
                List<ScriptRunPodSpec.ResolvedEgress> expected = new ArrayList<>();
                int expectedCalls = 1; // UI2_DB_HOST is resolved once for the protected set
                for (String d : declared) {
                    entries++;
                    Optional<Parsed> parsed = oracleParse(d);
                    if (parsed.isEmpty()) {
                        malformedCount++;
                        continue;
                    }
                    String host = parsed.get().host();
                    int port = parsed.get().port();
                    if (oracleProtectedHost(host, LIST_ENV)) {
                        nameProtected++;
                        expected.add(new ScriptRunPodSpec.ResolvedEgress(host.toLowerCase(Locale.ROOT), port,
                                List.of(), true));
                        continue;
                    }
                    expectedCalls++;
                    List<Addr> answers = canonicalName(host).startsWith("boom.") ? List.of()
                            : dns.getOrDefault(canonicalName(host), List.of());
                    List<String> allowed = new ArrayList<>();
                    boolean blocked = false;
                    for (Addr a : answers) {
                        if (oracleProtected(a, explicit)) {
                            blocked = true;
                        } else if (!allowed.contains(policyText(a))) {
                            allowed.add(policyText(a));
                        }
                    }
                    if (answers.isEmpty()) {
                        unresolved++;
                    }
                    if (!allowed.isEmpty()) {
                        withAllowed++;
                        if (blocked) {
                            mixed++;
                        }
                    }
                    expected.add(new ScriptRunPodSpec.ResolvedEgress(host.toLowerCase(Locale.ROOT), port, allowed,
                            blocked));
                }
                String label = where(seed, i, declared);
                assertEquals(expected, actual, label);
                assertEquals(expectedCalls, resolver.calls.size(), label + " resolver calls " + resolver.calls);
                assertEquals("db-primary.example.test", resolver.calls.get(0), label);
                for (String call : resolver.calls.subList(1, resolver.calls.size())) {
                    assertFalse(oracleProtectedHost(call, LIST_ENV), label + " protected name resolved: " + call);
                }
                for (ScriptRunPodSpec.ResolvedEgress e : actual) {
                    if (oracleProtectedHost(e.host(), LIST_ENV)) {
                        assertEquals(List.of(), e.addresses(), label + " protected entry yielded an address");
                    }
                    assertEquals(new LinkedHashSet<>(e.addresses()).size(), e.addresses().size(), label);
                    for (String text : e.addresses()) {
                        int slash = text.indexOf('/');
                        Addr a = parseAny(text.substring(0, slash));
                        assertEquals(a.family == 4 ? "/32" : "/128", text.substring(slash), label);
                        assertFalse(oracleProtected(a, explicit), label + " protected address allowed: " + text);
                    }
                }
                lists++;
                if (declared.isEmpty()) {
                    emptyLists++;
                }
            }
        }
        String counts = "lists=" + lists + " empty=" + emptyLists + " entries=" + entries + " malformed="
                + malformedCount + " nameProtected=" + nameProtected + " withAllowed=" + withAllowed + " mixed="
                + mixed + " unresolved=" + unresolved;
        assertTrue(emptyLists >= lists / 20, counts);
        assertTrue(malformedCount * 10 >= entries, counts);
        assertTrue(nameProtected * 10 >= entries, counts);
        assertTrue(withAllowed * 10 >= entries, counts);
        assertTrue(mixed * 50 >= entries, counts);
        assertTrue(unresolved * 20 >= entries, counts);
    }
}
