package com.securityexpert.nexus.ui2.service.privacy;

import com.securityexpert.nexus.ui2.testsupport.TestTimeouts;
import static org.assertj.core.api.Assertions.assertThat;

import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import org.junit.jupiter.api.Test;

/**
 * A seeded leak oracle for {@link SubnetPreservingIpMasker}: the property the whole aiview masking law rests on is that
 * for any text built the way real projections are built, {@code maskText} carries NO raw address through and changes no
 * byte outside an address. The two scanner tests prove the hand-written scanners differentially against the old regular
 * expressions (what the scanner FINDS); this class proves the END RESULT against an independent model, so a case both
 * the old pattern and the new scanner get wrong cannot pass.
 *
 * <p>Every generated text is rebuilt from {@code (seed)} alone ({@link Prng}, mulberry32), every failure message prints
 * the seed and the input, and raw addresses come from documentation and benchmark space (192.0.2.0/24,
 * 198.51.100.0/24, 203.0.113.0/24, 198.18.0.0/15 and 2001:db8::/32) plus the special classes the code preserves on
 * purpose.
 *
 * <p>Classification used below. {@code SCANNER_SKIPS_BY_DESIGN}: the javadoc of {@code findEmbeddedIpv4} says a token
 * starts at an ASCII digit with a word boundary before it and ends at a word boundary, the boundaries being those of
 * {@code \b} on this JDK (word character: {@code [A-Za-z0-9_]}, or a non-spacing mark that extends one). So an
 * address glued to an ASCII letter, an underscore or a mark that extends a word, and a dotted digit run whose group
 * has four digits (a digit glued to an octet), is not an address token and is left as written. That is the only
 * class this oracle accepts as "survives"; each such case is counted by name. Everything else must be replaced.
 */
class SubnetPreservingIpMaskerLeakOracleTest {

    private static final String REDACTED = "[REDACTED_IP]";
    private static final long KEY_SEED = 0x4F7A11E5L;
    private static final long IPV4_SEED = 0x1F000000L;
    private static final long IPV6_SEED = 0x2F000000L;
    private static final long DETERMINISM_SEED = 0x3F000000L;
    private static final long STRUCTURE_SEED = 0x4F000000L;

    // ---------------------------------------------------------------------------------------------------------------
    // Seeded generator and key
    // ---------------------------------------------------------------------------------------------------------------

    /** mulberry32; the seed is mixed once so that consecutive per-text seeds give unrelated streams. */
    private static final class Prng {
        private int state;

        Prng(long seed) {
            long z = seed * 0x9E3779B97F4A7C15L;
            z ^= z >>> 29;
            z *= 0xBF58476D1CE4E5B9L;
            z ^= z >>> 32;
            this.state = (int) z;
        }

        int next() {
            state += 0x6D2B79F5;
            int t = state;
            t = (t ^ (t >>> 15)) * (t | 1);
            t ^= t + (t ^ (t >>> 7)) * (t | 61);
            return t ^ (t >>> 14);
        }

        long next32() {
            return next() & 0xFFFFFFFFL;
        }

        int below(int bound) {
            return (int) (next32() % bound);
        }

        boolean percent(int p) {
            return below(100) < p;
        }

        <T> T pick(List<T> list) {
            return list.get(below(list.size()));
        }
    }

    /** A 32-byte key built at run time from the generator (never a literal). */
    private static byte[] key(long seed) {
        Prng r = new Prng(seed);
        byte[] k = new byte[32];
        for (int i = 0; i < k.length; i++) {
            k[i] = (byte) r.next();
        }
        return k;
    }

    private static SubnetPreservingIpMasker masker(long keySeed) {
        return new SubnetPreservingIpMasker(key(keySeed));
    }

    private static final class Stats {
        final Map<String, Integer> counts = new TreeMap<>();

        void add(String key) {
            counts.merge(key, 1, Integer::sum);
        }

        int get(String key) {
            return counts.getOrDefault(key, 0);
        }

        @Override
        public String toString() {
            return counts.toString();
        }
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Addresses (independent model of the special classes and of the synthetic space)
    // ---------------------------------------------------------------------------------------------------------------

    private enum AddrClass {
        DOC_192_0_2, DOC_198_51_100, DOC_203_0_113, BENCHMARK_198_18, LOOPBACK, DEFAULT_ROUTE, BROADCAST, LINK_LOCAL, MULTICAST
    }

    private record Addr(long value, AddrClass cls) {
        String text() {
            return dotted(value);
        }
    }

    private static String dotted(long v) {
        return ((v >>> 24) & 0xFF) + "." + ((v >>> 16) & 0xFF) + "." + ((v >>> 8) & 0xFF) + "." + (v & 0xFF);
    }

    private static final List<AddrClass> SPECIAL_CLASSES = List.of(AddrClass.LOOPBACK, AddrClass.DEFAULT_ROUTE,
            AddrClass.BROADCAST, AddrClass.LINK_LOCAL, AddrClass.MULTICAST);

    private static Addr randomAddr(Prng r) {
        int roll = r.below(100);
        if (roll < 22) {
            return new Addr(0xC0000200L | r.below(256), AddrClass.DOC_192_0_2);
        }
        if (roll < 44) {
            return new Addr(0xC6336400L | r.below(256), AddrClass.DOC_198_51_100);
        }
        if (roll < 66) {
            return new Addr(0xCB007100L | r.below(256), AddrClass.DOC_203_0_113);
        }
        if (roll < 90) {
            return new Addr(0xC6120000L | r.below(131072), AddrClass.BENCHMARK_198_18);
        }
        switch ((roll - 90) / 2) {
            case 0:
                return new Addr(0x7F000000L | r.below(1 << 24), AddrClass.LOOPBACK);
            case 1:
                return new Addr(0L, AddrClass.DEFAULT_ROUTE);
            case 2:
                return new Addr(0xFFFFFFFFL, AddrClass.BROADCAST);
            case 3:
                return new Addr(0xA9FE0000L | r.below(65536), AddrClass.LINK_LOCAL);
            default:
                return new Addr(((long) (224 + r.below(16)) << 24) | r.below(1 << 24), AddrClass.MULTICAST);
        }
    }

    /** The classes the code keeps verbatim on purpose: 0.0.0.0, 127/8, 255.255.255.255, 169.254/16, 224/4 up to 239. */
    private static boolean isPreservedSpecial(long v) {
        return v == 0L || (v >>> 24) == 127 || v == 0xFFFFFFFFL || (v >>> 16) == 0xA9FE || (v >>> 28) == 0xE;
    }

    /** The synthetic space of the masker: 240.0.0.0/4 (the reserved block, 28 synthetic bits). */
    private static boolean isSyntheticSpace(long v) {
        return (v >>> 28) == 0xF;
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Independent in-test scanners and parsers
    // ---------------------------------------------------------------------------------------------------------------

    private static boolean isDigits(String s, int min, int max) {
        if (s.length() < min || s.length() > max) {
            return false;
        }
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c < '0' || c > '9') {
                return false;
            }
        }
        return true;
    }

    /** {octets..., prefix or -1}: {@code a.b.c.d[/len]} of one to three digit groups and a one or two digit length, else null. */
    private static long[] parseQuadToken(String raw) {
        String addr = raw;
        long prefix = -1;
        int slash = raw.indexOf('/');
        if (slash >= 0) {
            String len = raw.substring(slash + 1);
            if (!isDigits(len, 1, 2)) {
                return null;
            }
            prefix = Long.parseLong(len);
            addr = raw.substring(0, slash);
        }
        String[] groups = addr.split("\\.", -1);
        if (groups.length != 4) {
            return null;
        }
        long[] out = new long[5];
        for (int i = 0; i < 4; i++) {
            if (!isDigits(groups[i], 1, 3)) {
                return null;
            }
            out[i] = Long.parseLong(groups[i]);
        }
        out[4] = prefix;
        return out;
    }

    /** End offset of an {@code a.b.c.d} read at {@code pos} (greedy groups of one to three digits), or -1. */
    private static int readQuad(String s, int pos) {
        int i = pos;
        for (int g = 0; g < 4; g++) {
            if (g > 0) {
                if (i >= s.length() || s.charAt(i) != '.') {
                    return -1;
                }
                i++;
            }
            int start = i;
            while (i < s.length() && i - start < 3 && s.charAt(i) >= '0' && s.charAt(i) <= '9') {
                i++;
            }
            if (i == start) {
                return -1;
            }
        }
        return i;
    }

    private static long quadValue(String quad) {
        String[] g = quad.split("\\.");
        return (Long.parseLong(g[0]) << 24) | (Long.parseLong(g[1]) << 16) | (Long.parseLong(g[2]) << 8) | Long.parseLong(g[3]);
    }

    /**
     * Every maximal run of digits and dots (trailing and leading dots trimmed) that is a dotted quad, as
     * {start, end}. Independent of the word-boundary rule: this is what a reader of the output sees.
     */
    private static List<int[]> quadRuns(String s) {
        List<int[]> runs = new ArrayList<>();
        int i = 0;
        while (i < s.length()) {
            char c = s.charAt(i);
            if ((c >= '0' && c <= '9') || c == '.') {
                int start = i;
                while (i < s.length() && ((s.charAt(i) >= '0' && s.charAt(i) <= '9') || s.charAt(i) == '.')) {
                    i++;
                }
                int a = start;
                int b = i;
                while (a < b && s.charAt(a) == '.') {
                    a++;
                }
                while (b > a && s.charAt(b - 1) == '.') {
                    b--;
                }
                if (a < b && parseQuadToken(s.substring(a, b)) != null) {
                    runs.add(new int[]{a, b});
                }
            } else {
                i++;
            }
        }
        return runs;
    }

    private static String esc(String s) {
        StringBuilder sb = new StringBuilder();
        for (char c : s.toCharArray()) {
            if (c == '\n') {
                sb.append("\\n");
            } else if (c == '\t') {
                sb.append("\\t");
            } else if (c < 0x20 || c > 0x7e) {
                sb.append(String.format("\\u%04x", (int) c));
            } else {
                sb.append(c);
            }
        }
        return sb.toString();
    }

    // ---------------------------------------------------------------------------------------------------------------
    // IPv4 text model: parts, sides, templates
    // ---------------------------------------------------------------------------------------------------------------

    private enum Expect { PRESERVED, SYNTHETIC, REDACTED, SYNTHETIC_OR_REDACTED }

    private enum Glue { START, BOUNDARY, SKIP, DIGIT, END }

    private record Side(String name, String text, Glue glue) {}

    private interface Part {}

    /** Bytes outside an address: must come through unchanged. */
    private record Lit(String text) implements Part {}

    /** An address token as the scanner sees it: must be replaced. {@code cidr} is the length text or null. */
    private record Tok(String raw, String cidr, Expect expect) implements Part {}

    /** SCANNER_SKIPS_BY_DESIGN: the javadoc word-boundary rule leaves it alone. */
    private record Skip(String raw, String reason) implements Part {}

    private record Generated(String text, List<Part> parts, List<Addr> placed) {}

    private static Side b(String name, String text) {
        return new Side(name, text, Glue.BOUNDARY);
    }

    private static Side skip(String name, String text) {
        return new Side(name, text, Glue.SKIP);
    }

    private static final List<Side> LEFTS = List.of(
            new Side("START", "", Glue.START),
            b("SPACE", " "), b("TAB", "\t"), b("NEWLINE", "\n"), b("QUOTE", "\""), b("COMMA", ","), b("SEMICOLON", ";"),
            b("EQUALS", "="), b("COLON", ":"), b("SLASH", "/"), b("LPAREN", "("), b("RPAREN", ")"), b("LBRACKET", "["),
            b("RBRACKET", "]"), b("LT", "<"), b("GT", ">"),
            b("JSON_VALUE", "{\"ip\": \""), b("URL", "http://"), b("KEY_VALUE", "src="), b("CSV_CELL", ",\""),
            b("LOG_LINE", "2026-11-29T10:15:30Z INFO peer "),
            b("NON_ASCII_LETTER_LATIN", "é"), b("NON_ASCII_LETTER_CYRILLIC", "ж"),
            b("MARK_AFTER_SPACE", " ́"),
            skip("GLUED_LETTER", "x"), skip("GLUED_UPPERCASE", "Q"), skip("GLUED_UNDERSCORE", "_"),
            skip("MARK_AFTER_LETTER", "é"),
            new Side("GLUED_DIGIT", " ", Glue.DIGIT));

    private static final List<Side> LEFTS_NOT_START = LEFTS.stream().filter(s -> s.glue() != Glue.START).toList();

    private static final List<Side> RIGHTS = List.of(
            new Side("END", "", Glue.END),
            b("SPACE", " "), b("TAB", "\t"), b("NEWLINE", "\n"), b("QUOTE", "\""), b("COMMA", ","), b("SEMICOLON", ";"),
            b("EQUALS", "="), b("COLON", ":"), b("PORT", ":443"), b("SLASH_PATH", "/p"), b("LPAREN", "("),
            b("RPAREN", ")"), b("LBRACKET", "["), b("RBRACKET", "]"), b("LT", "<"), b("GT", ">"),
            b("TRAILING_DOT", "."), b("TRAILING_DOT_COMMA", ".,"), b("JSON_END", "\"}"), b("URL_TAIL", ":8080/p?q=1"),
            b("KEY_VALUE_NEXT", " dst="), b("CSV_NEXT", ",c\n"),
            b("NON_ASCII_LETTER_LATIN", "é"), b("NON_ASCII_LETTER_CYRILLIC", "ж"),
            skip("GLUED_LETTER", "x"), skip("GLUED_UNDERSCORE", "_"), skip("MARK_AFTER_ADDRESS", "́"),
            new Side("GLUED_DIGIT", "7", Glue.DIGIT));

    private static final List<Side> RIGHTS_NOT_END = RIGHTS.stream().filter(s -> s.glue() != Glue.END).toList();

    /** Rights that leave a bare or explicit-length token scanner-independent: used where registration order must not matter. */
    private static final List<Side> RIGHTS_BOUNDARY_ONLY = RIGHTS_NOT_END.stream().filter(s -> s.glue() == Glue.BOUNDARY).toList();

    private static final List<String> FILLERS = List.of("src", "dst", "peer", "via", "gw", "host", "node", "ip", "addr",
            "from", "to", "next-hop", "nat", "dns", "log");

    private static Expect verdict(long[] q) {
        for (int i = 0; i < 4; i++) {
            if (q[i] > 255) {
                return Expect.REDACTED;
            }
        }
        if (q[4] > 32) {
            return Expect.REDACTED;
        }
        long v = (q[0] << 24) | (q[1] << 16) | (q[2] << 8) | q[3];
        if (isPreservedSpecial(v)) {
            return Expect.PRESERVED;
        }
        if (q[4] >= 0) {
            return q[4] < 4 ? Expect.REDACTED : Expect.SYNTHETIC;
        }
        return Expect.SYNTHETIC_OR_REDACTED;
    }

    private static Part tokenPart(String raw, String reasonIfNotQuad) {
        long[] q = parseQuadToken(raw);
        if (q == null) {
            return new Skip(raw, reasonIfNotQuad);
        }
        int slash = raw.indexOf('/');
        return new Tok(raw, slash >= 0 ? raw.substring(slash + 1) : null, verdict(q));
    }

    /**
     * Builds one text from a seed. {@code boundaryOnly}: every token carries an explicit length and every right side
     * is a plain delimiter, so the answer cannot depend on which subnets were registered before (used by the
     * determinism test).
     */
    private static Generated generateIpv4(long seed, Stats stats, boolean boundaryOnly) {
        Prng r = new Prng(seed);
        List<Part> parts = new ArrayList<>();
        List<Addr> placed = new ArrayList<>();
        int n = 1 + r.below(6);
        for (int i = 0; i < n; i++) {
            if (i > 0) {
                parts.add(new Lit(" "));
            }
            Side left = i == 0 ? r.pick(LEFTS) : r.pick(LEFTS_NOT_START);
            List<Side> rights = i == n - 1 ? RIGHTS : RIGHTS_NOT_END;
            if (boundaryOnly) {
                rights = i == n - 1 ? RIGHTS.stream().filter(s -> s.glue() == Glue.BOUNDARY || s.glue() == Glue.END).toList()
                        : RIGHTS_BOUNDARY_ONLY;
            }
            Side right = r.pick(rights);
            Addr addr = !placed.isEmpty() && r.percent(25) ? r.pick(placed) : randomAddr(r);
            placed.add(addr);
            String cidr = null;
            if (boundaryOnly || r.percent(35)) {
                cidr = String.valueOf(r.percent(3) ? r.below(8) : 8 + r.below(25));
            }
            if (right.glue() == Glue.DIGIT && cidr != null) {
                cidr = null; // a digit glued to a length is a different length, not a modelled shape
            }
            String token = addr.text() + (cidr == null ? "" : "/" + cidr);

            if (left.glue() != Glue.START) {
                parts.add(new Lit(r.pick(FILLERS)));
            }
            stats.add("left:" + left.name());
            stats.add("right:" + right.name());
            stats.add("class:" + addr.cls());
            stats.add(cidr == null ? "form:bare" : "form:cidr");

            boolean leftDigit = left.glue() == Glue.DIGIT;
            boolean rightDigit = right.glue() == Glue.DIGIT;
            if (left.glue() == Glue.SKIP) {
                parts.add(new Lit(left.text()));
                String core = token + (rightDigit ? right.text() : "");
                parts.add(new Skip(core, "LEFT_" + left.name()));
                if (!rightDigit) {
                    parts.add(new Lit(right.text()));
                }
            } else if (leftDigit || rightDigit) {
                parts.add(new Lit(left.text()));
                String merged = (leftDigit ? "7" : "") + token + (rightDigit ? right.text() : "");
                parts.add(tokenPart(merged, "GLUED_DIGIT_NOT_A_QUAD"));
                if (!rightDigit) {
                    parts.add(new Lit(right.text()));
                }
            } else {
                parts.add(new Lit(left.text()));
                if (right.glue() == Glue.SKIP) {
                    if (cidr != null) {
                        // The length is not followed by a boundary, so the token ends before the slash.
                        parts.add(tokenPart(addr.text(), "unreachable"));
                        parts.add(new Lit("/" + cidr + right.text()));
                    } else {
                        parts.add(new Skip(token, "RIGHT_" + right.name()));
                        parts.add(new Lit(right.text()));
                    }
                } else {
                    parts.add(tokenPart(token, "unreachable"));
                    parts.add(new Lit(right.text()));
                }
            }
        }
        StringBuilder text = new StringBuilder();
        for (Part p : parts) {
            if (p instanceof Lit l) {
                text.append(l.text());
            } else if (p instanceof Tok t) {
                text.append(t.raw());
            } else if (p instanceof Skip s) {
                text.append(s.raw());
            }
        }
        // The merged-digit and glued shapes above put the digit inside the token; Tok.raw already carries it.
        for (Part p : parts) {
            if (p instanceof Tok t) {
                stats.add("part:token:" + t.expect());
            } else if (p instanceof Skip s) {
                stats.add("part:skipped:" + s.reason());
            }
        }
        return new Generated(text.toString(), parts, placed);
    }

    /** Walks the output against the parts; returns a failure detail or null. */
    private static String checkIpv4(String out, List<Part> parts) {
        int pos = 0;
        List<int[]> skipped = new ArrayList<>();
        for (Part p : parts) {
            if (p instanceof Lit l) {
                if (!out.startsWith(l.text(), pos)) {
                    return "BYTES_OUTSIDE_AN_ADDRESS_CHANGED: expected literal '" + esc(l.text()) + "' at output offset " + pos;
                }
                pos += l.text().length();
            } else if (p instanceof Skip s) {
                if (!out.startsWith(s.raw(), pos)) {
                    return "SCANNER_SKIPS_BY_DESIGN token (" + s.reason() + ") was changed: '" + esc(s.raw()) + "' at output offset " + pos;
                }
                skipped.add(new int[]{pos, pos + s.raw().length()});
                pos += s.raw().length();
            } else if (p instanceof Tok t) {
                if (out.startsWith(REDACTED, pos)) {
                    if (t.expect() == Expect.PRESERVED || t.expect() == Expect.SYNTHETIC) {
                        return "UNEXPECTED_REDACTION of '" + t.raw() + "' (" + t.expect() + ")";
                    }
                    pos += REDACTED.length();
                    continue;
                }
                int end = readQuad(out, pos);
                if (end < 0) {
                    return "NO_ADDRESS_AT_OUTPUT_OFFSET " + pos + " for token '" + t.raw() + "' (" + t.expect() + ")";
                }
                String quad = out.substring(pos, end);
                if (t.cidr() != null) {
                    String suffix = "/" + t.cidr();
                    if (!out.startsWith(suffix, end)) {
                        return "LENGTH_SUFFIX_LOST for '" + t.raw() + "', output '" + esc(out.substring(pos, Math.min(out.length(), end + 4))) + "'";
                    }
                    end += suffix.length();
                }
                String replacement = out.substring(pos, end);
                switch (t.expect()) {
                    case REDACTED:
                        return "RAW_OR_OTHER_ADDRESS_WHERE_REDACTED_REQUIRED: '" + t.raw() + "' became '" + replacement + "'";
                    case PRESERVED:
                        if (!replacement.equals(t.raw())) {
                            return "PRESERVED_CLASS_CHANGED: '" + t.raw() + "' became '" + replacement + "'";
                        }
                        break;
                    default:
                        if (!isSyntheticSpace(quadValue(quad))) {
                            return "MASKED_ADDRESS_OUTSIDE_SYNTHETIC_SPACE: '" + t.raw() + "' became '" + replacement + "'";
                        }
                        if (replacement.equals(t.raw())) {
                            return "RAW_ADDRESS_SURVIVED: '" + t.raw() + "'";
                        }
                        break;
                }
                pos = end;
            }
        }
        if (pos != out.length()) {
            return "TRAILING_BYTES_NOT_IN_INPUT: '" + esc(out.substring(pos)) + "'";
        }
        // Reader's view: every dotted quad of the output, wherever it sits, is synthetic or a preserved class,
        // unless it lies inside a token the scanner leaves alone by design.
        for (int[] run : quadRuns(out)) {
            boolean inside = false;
            for (int[] s : skipped) {
                if (run[0] >= s[0] && run[1] <= s[1]) {
                    inside = true;
                    break;
                }
            }
            if (inside) {
                continue;
            }
            long v = quadValue(out.substring(run[0], run[1]));
            if (!isSyntheticSpace(v) && !isPreservedSpecial(v)) {
                return "RAW_LOOKING_ADDRESS_IN_OUTPUT: '" + out.substring(run[0], run[1]) + "' at output offset " + run[0];
            }
        }
        return null;
    }

    // ---------------------------------------------------------------------------------------------------------------
    // 1. IPv4 leak invariant
    // ---------------------------------------------------------------------------------------------------------------

    @Test
    void ipv4_noRawAddressSurvivesMaskTextAndNothingOutsideAnAddressChanges() {
        Stats stats = new Stats();
        List<String> failures = new ArrayList<>();
        for (int i = 0; i < 3000; i++) {
            long seed = IPV4_SEED + i;
            Generated g = generateIpv4(seed, stats, false);
            String out;
            try {
                out = masker(KEY_SEED).maskText(g.text());
            } catch (RuntimeException e) {
                failures.add("seed=" + seed + " input='" + esc(g.text()) + "' threw " + e);
                continue;
            }
            String detail = checkIpv4(out, g.parts());
            if (detail != null) {
                failures.add("seed=" + seed + " (mulberry32, per-text) input='" + esc(g.text()) + "' output='" + esc(out) + "' :: " + detail);
            }
        }
        assertThat(failures).as("leak oracle findings (first 8 of %s)", failures.size())
                .isEmpty();

        // Non-vacuity: every side, every special class, both token forms and the by-design skips were exercised.
        for (Side s : LEFTS) {
            assertThat(stats.get("left:" + s.name())).as("left %s in %s", s.name(), stats).isGreaterThanOrEqualTo(40);
        }
        for (Side s : RIGHTS) {
            assertThat(stats.get("right:" + s.name())).as("right %s in %s", s.name(), stats).isGreaterThanOrEqualTo(40);
        }
        for (AddrClass c : AddrClass.values()) {
            assertThat(stats.get("class:" + c)).as("class %s in %s", c, stats).isGreaterThanOrEqualTo(60);
        }
        assertThat(stats.get("form:cidr")).as(stats.toString()).isGreaterThanOrEqualTo(1500);
        assertThat(stats.get("form:bare")).as(stats.toString()).isGreaterThanOrEqualTo(3000);
        assertThat(stats.get("part:token:SYNTHETIC_OR_REDACTED")).as(stats.toString()).isGreaterThanOrEqualTo(2000);
        assertThat(stats.get("part:token:SYNTHETIC")).as(stats.toString()).isGreaterThanOrEqualTo(1000);
        assertThat(stats.get("part:token:PRESERVED")).as(stats.toString()).isGreaterThanOrEqualTo(500);
        assertThat(stats.get("part:token:REDACTED")).as(stats.toString()).isGreaterThanOrEqualTo(5);
        assertThat(stats.get("part:skipped:LEFT_GLUED_LETTER")).as(stats.toString()).isGreaterThanOrEqualTo(40);
        assertThat(stats.get("part:skipped:RIGHT_GLUED_LETTER")).as(stats.toString()).isGreaterThanOrEqualTo(20);
        assertThat(stats.get("part:skipped:GLUED_DIGIT_NOT_A_QUAD")).as(stats.toString()).isGreaterThanOrEqualTo(20);
    }

    // ---------------------------------------------------------------------------------------------------------------
    // 2. IPv6 leak invariant
    // ---------------------------------------------------------------------------------------------------------------

    private static final List<String> V6_FORMS = List.of("FULL", "COMPRESSED", "MIDDLE", "LEADING", "TRAILING", "UPPERCASE",
            "MAPPED_V4", "V4_TAIL", "LINK_LOCAL");

    private static final List<Side> V6_LEFTS = List.of(
            new Side("START", "", Glue.START), b("SPACE", " "), b("TAB", "\t"), b("NEWLINE", "\n"), b("QUOTE", "\""),
            b("COMMA", ","), b("SEMICOLON", ";"), b("EQUALS", "="), b("LPAREN", "("), b("LT", "<"), b("GT", ">"),
            b("JSON_VALUE", "{\"peer\": \""), b("KEY_VALUE", "src="),
            b("LABEL_PEER", "peer:"), b("LABEL_SRC", "src:"), b("LABEL_NEXTHOP", "nexthop:"), b("LABEL_GW", "gw:"),
            b("LABEL_REMOTE_IP", "remote_ip:"),
            b("BRACKET", "["), b("URL_BRACKET", "http://["));

    private static final List<Side> V6_RIGHTS = List.of(
            new Side("END", "", Glue.END), b("SPACE", " "), b("TAB", "\t"), b("NEWLINE", "\n"), b("QUOTE", "\""),
            b("COMMA", ","), b("SEMICOLON", ";"), b("RPAREN", ")"), b("GT", ">"), b("TRAILING_DOT", "."),
            b("TRAILING_DOT_COMMA", ".,"), b("PAREN_DOT", ")."), b("LEN64", "/64"), b("LEN128", "/128"),
            b("LEN32_COMMA", "/32,"), b("JSON_END", "\"}"), b("GLUED_LETTER", "z"), b("ZONE", "%eth0"),
            b("TRAILING_COLON", ": unreachable"));

    private static final List<Side> V6_BRACKET_RIGHTS = List.of(b("RBRACKET", "]"), b("BRACKET_PORT", "]:443"),
            b("BRACKET_PORT_PATH", "]:8443/x"));

    private static final List<String> V6_LOOKALIKES = List.of("mac aa:bb:cc:dd:ee:ff", "at 12:30:45", "call std::vector",
            "use boost::asio::ip", "version v1.2.3", "ratio 10:15", "type net::Socket", "Mon 10:15:30.123",
            "oui 00:1A:2B:3C:4D:5E", "ns::Foo::bar", "lo ::1", "any ::");

    private static String hexGroup(Prng r) {
        int len = 1 + r.below(4);
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < len; i++) {
            sb.append("0123456789abcdef".charAt(r.below(16)));
        }
        return sb.toString();
    }

    private static String groups(Prng r, int count) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < count; i++) {
            if (i > 0) {
                sb.append(':');
            }
            sb.append(hexGroup(r));
        }
        return sb.toString();
    }

    private static String docV4(Prng r) {
        return switch (r.below(3)) {
            case 0 -> dotted(0xC0000200L | r.below(256));
            case 1 -> dotted(0xC6336400L | r.below(256));
            default -> dotted(0xCB007100L | r.below(256));
        };
    }

    private static String v6Literal(Prng r, String form) {
        String lit;
        switch (form) {
            case "FULL" -> lit = "2001:db8:" + groups(r, 6);
            case "COMPRESSED" -> lit = "2001:db8::" + groups(r, 1 + r.below(4));
            case "MIDDLE" -> lit = "2001:db8:" + hexGroup(r) + "::" + groups(r, 1 + r.below(3));
            case "LEADING" -> lit = "::" + groups(r, 1 + r.below(5));
            case "TRAILING" -> lit = r.percent(50) ? "2001:db8::" : "2001:db8:" + groups(r, 2) + "::";
            case "UPPERCASE" -> lit = ("2001:db8::" + groups(r, 1 + r.below(3))).toUpperCase(Locale.ROOT);
            case "MAPPED_V4" -> lit = "::ffff:" + docV4(r);
            case "V4_TAIL" -> lit = r.pick(List.of("2001:db8::", "64:ff9b::", "2001:db8:0:0:0:0:")) + docV4(r);
            default -> lit = "fe80::" + groups(r, 1 + r.below(4));
        }
        if (lit.equals("::1")) {
            lit = "::1:2";
        }
        return lit;
    }

    @Test
    void ipv6_noPlacedLiteralSurvivesAndLookAlikesStay() {
        Stats stats = new Stats();
        List<String> failures = new ArrayList<>();
        for (int i = 0; i < 1500; i++) {
            long seed = IPV6_SEED + i;
            Prng r = new Prng(seed);
            StringBuilder in = new StringBuilder();
            StringBuilder ex = new StringBuilder();
            int n = 1 + r.below(5);
            for (int s = 0; s < n; s++) {
                if (s > 0) {
                    in.append(' ');
                    ex.append(' ');
                }
                if (r.percent(40)) {
                    String look = r.pick(V6_LOOKALIKES);
                    stats.add("lookalike:" + look);
                    in.append(look).append(' ');
                    ex.append(look).append(' ');
                }
                Side left = s == 0 && r.percent(10) ? V6_LEFTS.get(0) : r.pick(V6_LEFTS.subList(1, V6_LEFTS.size()));
                boolean bracketed = left.name().equals("BRACKET") || left.name().equals("URL_BRACKET");
                List<Side> rights = bracketed ? V6_BRACKET_RIGHTS : V6_RIGHTS;
                Side right = r.pick(rights);
                if (right.glue() == Glue.END && s != n - 1) {
                    right = b("SPACE", " ");
                }
                String form = r.pick(V6_FORMS);
                String lit = v6Literal(r, form);
                // A literal that starts with "::" glued to a label reads as label + scope operator ("label::"); the
                // scanner leaves that alone on purpose (see the observation test below), so it is not generated here.
                while (left.name().startsWith("LABEL_") && lit.startsWith("::")) {
                    form = r.pick(V6_FORMS);
                    lit = v6Literal(r, form);
                }
                // "::" followed by a colon-first right side would read as ":::"; not a shape any projection writes.
                if (lit.endsWith(":") && right.text().startsWith(":")) {
                    right = b("SPACE", " ");
                }
                stats.add("form:" + form);
                stats.add("left:" + left.name());
                stats.add("right:" + right.name());
                in.append(left.text()).append(lit).append(right.text());
                ex.append(left.text()).append(REDACTED).append(right.text());
            }
            String text = in.toString();
            String out;
            try {
                out = masker(KEY_SEED).maskText(text);
            } catch (RuntimeException e) {
                failures.add("seed=" + seed + " input='" + esc(text) + "' threw " + e);
                continue;
            }
            if (!out.equals(ex.toString())) {
                failures.add("seed=" + seed + " (mulberry32, per-text) input='" + esc(text) + "' output='" + esc(out)
                        + "' expected='" + esc(ex.toString()) + "'");
                continue;
            }
        }
        assertThat(failures).as("IPv6 leak oracle findings (%s)", failures.size()).isEmpty();
        for (String f : V6_FORMS) {
            assertThat(stats.get("form:" + f)).as("form %s in %s", f, stats).isGreaterThanOrEqualTo(150);
        }
        for (Side s : V6_LEFTS) {
            assertThat(stats.get("left:" + s.name())).as("left %s in %s", s.name(), stats).isGreaterThanOrEqualTo(20);
        }
        for (Side s : V6_RIGHTS) {
            assertThat(stats.get("right:" + s.name())).as("right %s in %s", s.name(), stats).isGreaterThanOrEqualTo(20);
        }
        for (Side s : V6_BRACKET_RIGHTS) {
            assertThat(stats.get("right:" + s.name())).as("right %s in %s", s.name(), stats).isGreaterThanOrEqualTo(20);
        }
        for (String look : V6_LOOKALIKES) {
            assertThat(stats.get("lookalike:" + look)).as("lookalike %s in %s", look, stats).isGreaterThanOrEqualTo(20);
        }
    }

    /**
     * PROVEN (M-09, Q9 option A, reading sheet 2026-11-29): a literal that starts with "::" glued to a label by exactly
     * three colons is masked; the label and its one colon stay, like the spaced form. Two colons after a label stay a
     * scope operator (see the look-alike regressions below).
     */
    @Test
    void ipv6_labelGluedToLeadingDoubleColonLiteralByThreeColonsIsMasked() {
        SubnetPreservingIpMasker m = masker(KEY_SEED);
        assertThat(m.maskText("peer: ::2001:db8:7")).isEqualTo("peer: " + REDACTED);
        assertThat(m.maskText("peer:::2001:db8:7")).isEqualTo("peer:" + REDACTED);
        assertThat(m.maskText("peer:::ffff:192.0.2.33")).doesNotContain("192.0.2.33");
        assertThat(m.maskText("peer:::ffff:192.0.2.33")).startsWith("peer:");
        assertThat(m.maskText("src:::5")).isEqualTo("src:" + REDACTED);
        assertThat(m.maskText("a:::abcd%eth0")).isEqualTo("a:" + REDACTED + "%eth0");
        assertThat(m.maskText("route a:::abcd%eth0 up")).isEqualTo("route a:" + REDACTED + "%eth0 up");
        // a ":::" run that holds no valid literal, or four colons, is left as it was
        assertThat(m.maskText("x:::zzz")).isEqualTo("x:::zzz");
        assertThat(m.maskText("peer::::2001:db8:7")).isEqualTo("peer::::2001:db8:7");
        // same text twice, and in reverse order, gives the same answer
        String first = m.maskText("peer:::2001:db8:7");
        String other = m.maskText("src:::5");
        assertThat(masker(KEY_SEED).maskText("src:::5")).isEqualTo(other);
        assertThat(masker(KEY_SEED).maskText("peer:::2001:db8:7")).isEqualTo(first);
        assertThat(m.maskText("peer:::2001:db8:7")).isEqualTo(first);
    }

    /**
     * Permanent regressions of the three leaks this oracle found in {@code maskText} (fixed in the masker): an IPv6
     * literal with a dotted IPv4 tail followed by a sentence-final dot left the last three octets behind; a literal
     * followed by a single colon ("2001:db8::1: unreachable") was not read as a literal at all; a leading "::" with one
     * group ("::5") has no hex digit before a colon and was never a candidate.
     */
    @Test
    void ipv6_regressions_tailThenDot_trailingColon_leadingDoubleColonWithOneGroup() {
        SubnetPreservingIpMasker m = masker(KEY_SEED);
        assertThat(m.maskText("peer ::ffff:198.51.100.198.")).isEqualTo("peer " + REDACTED + ".");
        assertThat(m.maskText("a 2001:db8::203.0.113.9., b")).isEqualTo("a " + REDACTED + "., b");
        assertThat(m.maskText("2001:db8::192.0.2.33.")).isEqualTo(REDACTED + ".");
        assertThat(m.maskText("addr 2001:db8::1: unreachable")).isEqualTo("addr " + REDACTED + ": unreachable");
        assertThat(m.maskText("addr 2001:DB8::BA:F: unreachable")).isEqualTo("addr " + REDACTED + ": unreachable");
        assertThat(m.maskText("addr :2001:db8::1 up")).isEqualTo("addr :" + REDACTED + " up");
        assertThat(m.maskText("route ::5 and ::abcd%eth0")).isEqualTo("route " + REDACTED + " and " + REDACTED + "%eth0");
        // what must stay: loopback, unspecified, times, MAC addresses, C++ scopes, trailing-colon look-alikes
        assertThat(m.maskText("lo ::1 any :: at 12:30: ok mac aa:bb:cc:dd:ee:ff: std::vector: ns::Foo"))
                .isEqualTo("lo ::1 any :: at 12:30: ok mac aa:bb:cc:dd:ee:ff: std::vector: ns::Foo");
        // the same look-alikes, one by one, plus the two-colon label forms next to the three-colon rule
        for (String same : List.of("ns::Foo", "std::vector:", "label::name", "lo ::1", "any ::", "12:30:",
                "aa:bb:cc:dd:ee:ff:", "x:::zzz")) {
            assertThat(m.maskText(same)).as(same).isEqualTo(same);
        }
        // "a::b" is a valid literal by its shape and was masked before the three-colon rule; it still is
        assertThat(m.maskText("a::b")).isEqualTo(REDACTED);
    }

    // ---------------------------------------------------------------------------------------------------------------
    // 3. Determinism and order independence
    // ---------------------------------------------------------------------------------------------------------------

    @Test
    void determinism_sameKeySameAnswerInReverseOrderForExplicitLengthsAndDifferentKeyDiffers() {
        int count = 800;
        List<Generated> corpus = new ArrayList<>();
        Stats stats = new Stats();
        for (int i = 0; i < count; i++) {
            corpus.add(generateIpv4(DETERMINISM_SEED + i, stats, true));
        }
        SubnetPreservingIpMasker forward = masker(KEY_SEED);
        SubnetPreservingIpMasker reverse = masker(KEY_SEED);
        SubnetPreservingIpMasker other = masker(KEY_SEED + 1);
        String[] fwdOut = new String[count];
        String[] revOut = new String[count];
        String[] otherOut = new String[count];
        for (int i = 0; i < count; i++) {
            fwdOut[i] = forward.maskText(corpus.get(i).text());
            otherOut[i] = other.maskText(corpus.get(i).text());
        }
        for (int i = count - 1; i >= 0; i--) {
            revOut[i] = reverse.maskText(corpus.get(i).text());
        }
        int withSynthetic = 0;
        int differsWithOtherKey = 0;
        for (int i = 0; i < count; i++) {
            assertThat(revOut[i]).as("seed=%s reverse order must answer the same", DETERMINISM_SEED + i).isEqualTo(fwdOut[i]);
            boolean hasSynthetic = false;
            for (Part p : corpus.get(i).parts()) {
                if (p instanceof Tok t && t.expect() == Expect.SYNTHETIC) {
                    String raw = t.raw();
                    String viaMask = forward.mask(raw);
                    assertThat(reverse.mask(raw)).as("mask(%s) in reverse masker", raw).isEqualTo(viaMask);
                    assertThat(forward.maskNetworkWithoutSideEffects(raw)).as("maskNetworkWithoutSideEffects(%s)", raw)
                            .isEqualTo(viaMask);
                    assertThat(reverse.maskNetworkWithoutSideEffects(raw)).isEqualTo(viaMask);
                    assertThat(forward.peek(raw)).isEqualTo(viaMask);
                    // A prefix of 16 bits or more leaves enough keyed network bits; a short prefix keeps almost all
                    // of the address as host offset by design, so two keys may agree there.
                    if (Integer.parseInt(t.cidr()) >= 16) {
                        hasSynthetic = true;
                        assertThat(other.mask(raw)).as("a different key must not give the same pseudonym for %s", raw)
                                .isNotEqualTo(viaMask);
                    }
                }
            }
            if (hasSynthetic) {
                withSynthetic++;
                if (!otherOut[i].equals(fwdOut[i])) {
                    differsWithOtherKey++;
                }
            }
        }
        assertThat(withSynthetic).as("texts with a masked explicit-length address of 16 bits or more: %s", stats).isGreaterThanOrEqualTo(300);
        assertThat(differsWithOtherKey).as("a different key gives a different text").isGreaterThanOrEqualTo(withSynthetic * 95 / 100);

        // Bare addresses: the answer depends on the registered subnets (longest prefix match) and on nothing else.
        // Both maskers masked the same explicit lengths in opposite orders, so they registered the same set.
        List<String> regForward = new ArrayList<>(forward.registeredSubnets());
        List<String> regReverse = new ArrayList<>(reverse.registeredSubnets());
        Collections.sort(regForward);
        Collections.sort(regReverse);
        assertThat(regReverse).isEqualTo(regForward);
        Prng r = new Prng(DETERMINISM_SEED + 999_999);
        int bareSynthetic = 0;
        for (int i = 0; i < 1000; i++) {
            String text = randomAddr(r).text();
            String got = forward.mask(text);
            assertThat(reverse.mask(text)).as("bare %s with the same registered subnets", text).isEqualTo(got);
            if (!got.equals(text) && !got.equals(REDACTED)) {
                bareSynthetic++;
            }
        }
        assertThat(bareSynthetic).as("bare addresses really masked, not redacted").isGreaterThanOrEqualTo(500);

        // The dependence on registration is only through registerSubnet: a fresh masker without the subnet answers
        // differently for an address inside it, a fresh masker with it answers like any other masker with it.
        SubnetPreservingIpMasker plain = masker(KEY_SEED);
        SubnetPreservingIpMasker registered = masker(KEY_SEED);
        SubnetPreservingIpMasker registeredToo = masker(KEY_SEED);
        registered.registerSubnet("198.18.0.0/16");
        registeredToo.registerSubnet("198.18.0.0/16");
        int differs = 0;
        for (int i = 0; i < 200; i++) {
            String a = dotted(0xC6120000L | r.below(65536));
            assertThat(registeredToo.mask(a)).isEqualTo(registered.mask(a));
            if (!plain.mask(a).equals(registered.mask(a))) {
                differs++;
            }
        }
        assertThat(differs).as("registering a /16 changes the answer for bare addresses inside it").isGreaterThanOrEqualTo(150);
        // mask() caches the first answer per text (the cache is part of the contract of peek: an already handed-out
        // pseudonym is returned as it is), so a later registerSubnet does not rewrite an answer already given.
        SubnetPreservingIpMasker sticky = masker(KEY_SEED);
        String first = sticky.mask("198.18.7.9");
        sticky.registerSubnet("198.18.0.0/16");
        assertThat(sticky.mask("198.18.7.9")).isEqualTo(first);
        assertThat(sticky.peek("198.18.7.9")).isEqualTo(first);
    }

    @Test
    void peekAndMaskNetworkWithoutSideEffectsChangeNothing() {
        SubnetPreservingIpMasker m = masker(KEY_SEED);
        m.registerSubnet("192.0.2.0/24");
        m.registerSubnet("198.51.100.0/23");
        m.registerSubnet("198.18.0.0/16");
        Prng r = new Prng(DETERMINISM_SEED + 5);
        List<String> pseudonyms = new ArrayList<>();
        for (int i = 0; i < 100; i++) {
            pseudonyms.add(m.mask(dotted(0xC0000200L | r.below(256))));
            pseudonyms.add(m.mask(dotted(0xC6336400L | r.below(512)) + (i % 2 == 0 ? "" : "/24")));
        }
        List<String> registeredBefore = sorted(m.registeredSubnets());
        List<List<String>> handedBefore = new ArrayList<>();
        for (String p : pseudonyms) {
            handedBefore.add(sorted(m.handedOutAs(p)));
        }
        List<String> probes = new ArrayList<>();
        List<String> probeAnswers = new ArrayList<>();
        for (int i = 0; i < 250; i++) {
            probes.add(dotted(0xCB007100L | r.below(256)));
            probes.add(dotted(0xCB007100L | r.below(256)) + "/" + (8 + r.below(25)));
        }
        for (String probe : probes) {
            String viaPeek = m.peek(probe);
            assertThat(m.peek(probe)).as("peek of %s twice", probe).isEqualTo(viaPeek);
            if (probe.contains("/")) {
                assertThat(m.maskNetworkWithoutSideEffects(probe)).as("maskNetworkWithoutSideEffects of %s", probe).isEqualTo(viaPeek);
            }
            probeAnswers.add(viaPeek);
        }
        assertThat(sorted(m.registeredSubnets())).isEqualTo(registeredBefore);
        for (int i = 0; i < pseudonyms.size(); i++) {
            assertThat(sorted(m.handedOutAs(pseudonyms.get(i)))).isEqualTo(handedBefore.get(i));
        }
        for (int i = 0; i < probes.size(); i++) {
            // never handed out: nothing was cached by peeking
            assertThat(m.handedOutAs(probeAnswers.get(i))).as("peek of %s must not cache", probes.get(i)).isEmpty();
        }
        // An explicit length gives the same answer however it is asked and whatever was registered before or after.
        SubnetPreservingIpMasker fresh = masker(KEY_SEED);
        for (String probe : probes) {
            if (probe.contains("/")) {
                assertThat(fresh.mask(probe)).as("mask(%s) on a fresh masker", probe).isEqualTo(m.mask(probe));
            }
        }
    }

    private static List<String> sorted(List<String> in) {
        List<String> copy = new ArrayList<>(in);
        Collections.sort(copy);
        return copy;
    }

    // ---------------------------------------------------------------------------------------------------------------
    // 4. Structure
    // ---------------------------------------------------------------------------------------------------------------

    @Test
    void structure_hostOffsetsSubnetMembershipDistinctnessAndKeyedness() {
        SubnetPreservingIpMasker m = masker(KEY_SEED);
        m.registerSubnet("192.0.2.0/24");
        m.registerSubnet("198.18.0.0/16");
        Prng r = new Prng(STRUCTURE_SEED);

        // A /24 holds 256 hosts: all of them (a seeded 2000 would only repeat addresses).
        Set<String> masked24 = new HashSet<>();
        long net24 = -1;
        for (int host = 0; host < 256; host++) {
            long mv = quadValue(m.mask("192.0.2." + host));
            assertThat(isSyntheticSpace(mv)).as("192.0.2.%s -> %s", host, dotted(mv)).isTrue();
            assertThat(mv & 0xFF).as("host offset of 192.0.2.%s", host).isEqualTo(host);
            if (net24 < 0) {
                net24 = mv & 0xFFFFFF00L;
            }
            assertThat(mv & 0xFFFFFF00L).as("one masked /24 for 192.0.2.%s", host).isEqualTo(net24);
            masked24.add(dotted(mv));
        }
        assertThat(masked24).hasSize(256);

        // 2000 seeded distinct hosts of one registered /16.
        Set<Long> rawHosts = new LinkedHashSet<>();
        while (rawHosts.size() < 2000) {
            rawHosts.add(0xC6120000L | r.below(65536));
        }
        Set<Long> maskedHosts = new HashSet<>();
        long net16 = -1;
        long prevRaw = -1;
        long prevMasked = -1;
        for (long raw : rawHosts) {
            long mv = quadValue(m.mask(dotted(raw)));
            assertThat(isSyntheticSpace(mv)).as("%s -> %s", dotted(raw), dotted(mv)).isTrue();
            assertThat(mv & 0xFFFF).as("host offset of %s", dotted(raw)).isEqualTo(raw & 0xFFFF);
            if (net16 < 0) {
                net16 = mv & 0xFFFF0000L;
            }
            assertThat(mv & 0xFFFF0000L).as("one masked /16 for %s", dotted(raw)).isEqualTo(net16);
            assertThat(maskedHosts.add(mv)).as("collision inside the /16 for %s", dotted(raw)).isTrue();
            if (prevRaw >= 0) {
                assertThat((mv & 0xFFFF) - (prevMasked & 0xFFFF)).as("host difference %s/%s", dotted(raw), dotted(prevRaw))
                        .isEqualTo((raw & 0xFFFF) - (prevRaw & 0xFFFF));
            }
            prevRaw = raw;
            prevMasked = mv;
        }
        assertThat(maskedHosts).hasSize(2000);

        // Two different raw subnets never share a masked subnet (500 seeded pairs of /24s out of 515).
        List<Long> nets = new ArrayList<>();
        for (int i = 0; i < 512; i++) {
            nets.add(0xC6120000L + i * 256L);
        }
        nets.add(0xC0000200L);
        nets.add(0xC6336400L);
        nets.add(0xCB007100L);
        SubnetPreservingIpMasker pure = masker(KEY_SEED);
        Set<String> pairs = new HashSet<>();
        int checked = 0;
        while (checked < 500) {
            int a = r.below(nets.size());
            int c = r.below(nets.size());
            if (a == c || !pairs.add(Math.min(a, c) + ":" + Math.max(a, c))) {
                continue;
            }
            long ma = quadValue(pure.maskNetworkWithoutSideEffects(dotted(nets.get(a)) + "/24").replace("/24", ""));
            long mc = quadValue(pure.maskNetworkWithoutSideEffects(dotted(nets.get(c)) + "/24").replace("/24", ""));
            assertThat(ma & 0xFFFFFF00L).as("%s/24 and %s/24 share a masked /24", dotted(nets.get(a)), dotted(nets.get(c)))
                    .isNotEqualTo(mc & 0xFFFFFF00L);
            checked++;
        }

        // mask(x) is never x for a non-special address, bare or with a length.
        SubnetPreservingIpMasker plain = masker(KEY_SEED);
        int nonSpecial = 0;
        for (int i = 0; i < 2000; i++) {
            Addr a = randomAddr(r);
            String text = a.text() + (i % 2 == 0 ? "" : "/" + (8 + r.below(25)));
            String got = plain.mask(text);
            if (isPreservedSpecial(a.value())) {
                assertThat(got).as("special %s", text).isEqualTo(text);
            } else {
                nonSpecial++;
                assertThat(got).as("non-special %s", text).isNotEqualTo(text);
            }
        }
        assertThat(nonSpecial).isGreaterThanOrEqualTo(1700);

        // A keyed pseudonym, not an unkeyed mapping.
        SubnetPreservingIpMasker keyA = masker(KEY_SEED);
        SubnetPreservingIpMasker keyB = masker(KEY_SEED + 1);
        int differs = 0;
        for (int i = 0; i < 1000; i++) {
            String a = dotted(0xC6120000L | r.below(131072));
            if (!keyA.mask(a).equals(keyB.mask(a))) {
                differs++;
            }
        }
        assertThat(differs).as("a different key gives a different answer").isGreaterThanOrEqualTo(950);
    }

    // ---------------------------------------------------------------------------------------------------------------
    // 5. Fail closed on malformed input
    // ---------------------------------------------------------------------------------------------------------------

    @Test
    void malformedInputFailsClosedThroughMaskAndMaskText() {
        SubnetPreservingIpMasker m = masker(KEY_SEED);
        // octet above 255, five octets, empty octet, three octets, bad lengths, non-ASCII digits, junk around a quad
        for (String bad : List.of("192.0.2.256", "256.256.256.256", "192.0.2.1.5", "192..2.1", "192.0.2", "192.0.2.1/33",
                "192.0.2.1/40", "192.0.2.1/", "192.0.2.1/123", "192.0.2.1 x", "١٩٢.٠.٢.١")) {
            assertThat(m.mask(bad)).as("mask(%s)", esc(bad)).isEqualTo(REDACTED);
        }
        // identity law: no digit normalisation is promised, and today the code reads a leading-zero octet as its
        // number ("010" as 10); assert exactly that and that the raw text never comes back.
        assertThat(m.mask("192.0.2.010")).isNotEqualTo("192.0.2.010").isEqualTo(m.mask("192.0.2.10"));
        // a trailing newline is whitespace around the value
        assertThat(m.mask("192.0.2.1\n")).isEqualTo(m.mask("192.0.2.1")).isNotEqualTo("192.0.2.1");
        assertThat(m.mask("1".repeat(5000))).isEqualTo(REDACTED);

        // maskText: never an exception, never the raw address back where an address token is read
        assertThat(m.maskText("a 192.0.2.256 b")).isEqualTo("a " + REDACTED + " b");
        assertThat(m.maskText("a 192.0.2.010 b")).doesNotContain("192.0.2.010").doesNotContain("192.0.2.10")
                .isEqualTo("a " + m.mask("192.0.2.10") + " b");
        // five octets: the scanner reads the first four (a boundary follows them), the fifth group stays
        String five = m.maskText("a 192.0.2.1.5 b");
        assertThat(five).doesNotContain("192.0.2.1").endsWith(".5 b");
        assertThat(m.maskText("a 192.0.2.1/33 b")).isEqualTo("a " + REDACTED + " b");
        assertThat(m.maskText("a 192.0.2.1/123 b")).doesNotContain("192.0.2.1/").endsWith("/123 b");
        assertThat(m.maskText("192.0.2.1\n")).isEqualTo(m.mask("192.0.2.1") + "\n");
        // empty octet and three octets are not addresses: left as written
        assertThat(m.maskText("a 192..2.1 b")).isEqualTo("a 192..2.1 b");
        assertThat(m.maskText("a 192.0.2 b")).isEqualTo("a 192.0.2 b");
        // OBSERVED: an address written with non-ASCII digits is not an address to the scanner (only ASCII digits are),
        // maskText leaves it as written while mask() redacts it. Pinned so a change is visible.
        String arabic = "١٩٢.٠.٢.١";
        assertThat(m.maskText("a " + arabic + " b")).isEqualTo("a " + arabic + " b");
        // a very long digit run and a very long run of dotted groups stay linear and never throw
        String longDigits = "x " + "1".repeat(200_000) + " y";
        assertThat(org.junit.jupiter.api.Assertions.assertTimeoutPreemptively(TestTimeouts.scaled(Duration.ofSeconds(5)),
                () -> m.maskText(longDigits))).isEqualTo(longDigits);
        String longDots = "1.".repeat(20_000);
        String maskedDots = org.junit.jupiter.api.Assertions.assertTimeoutPreemptively(TestTimeouts.scaled(Duration.ofSeconds(5)),
                () -> m.maskText(longDots));
        assertThat(maskedDots).isNotEmpty();
        assertThat(m.mask(null)).isNull();
        assertThat(m.maskText(null)).isNull();
        assertThat(m.maskText("")).isEmpty();
        assertThat(m.maskText("   ")).isEqualTo("   ");
    }
}
