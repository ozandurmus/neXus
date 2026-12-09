package com.securityexpert.nexus.ui2.service.privacy;

import static org.assertj.core.api.Assertions.assertThat;

import java.lang.management.ManagementFactory;
import java.lang.management.ThreadMXBean;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.TreeMap;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;

/**
 * Seeded leak oracle for {@link TopologyNamePseudonymizer#maskText}, the free-text hostname masker (backlog
 * {@code aiview_masking_leak_audit}; AGENTS.md "Mandatory AIView inspection and post-parsing masking law").
 *
 * <p>The property: for any set of registered names and any text, no registered raw name survives at a token boundary,
 * nothing else in the text changes, and a minted pseudonym is never re-masked or eaten. The boundary rule is the one the
 * existing tests state: a name is a whole token when the characters next to it are not ASCII letters or digits.
 * Every check names the seed and the text. A reference scanner (no regular expression, written from the rule above)
 * is compared with the real masker on every text; independent expectations (exact tokens, clean non-boundary tokens,
 * minted pseudonyms) are asserted without the reference. All names are synthetic.</p>
 *
 * <p>Documented choices (not leaks): a name shorter than three characters, or one made only of digits, is never a
 * text replacement ({@code registerTextName}); a character outside ASCII letters and digits, including a non-ASCII
 * letter, is a boundary; the match is case sensitive (see the {@code OBSERVED_case_variant_*} tests, a PO question).</p>
 */
class TopologyNameTextMaskerLeakOracleTest {

    private static final byte[] KEY_A = "leak-oracle-key-0123456789abcdef".getBytes(StandardCharsets.UTF_8);
    private static final byte[] KEY_B = "other-oracle-key-9876543210fedcb".getBytes(StandardCharsets.UTF_8);

    private static final long NAME_SEED = 1059L;
    private static final long[] TEXT_SEEDS = {20261129L, 20261130L, 20261201L};
    private static final int TEXTS_PER_SEED = 1000;
    private static final int NAME_COUNT = 150;

    /** Characters the brief lists as boundaries (plus the three the existing test says delimit). */
    private static final String DELIM_CHARS = " ,;:()[]\"'/\\|=<>.-_";
    /** Boundary characters that no registered name contains and that no pseudonym contains: segments split on them. */
    private static final String SAFE_CHARS = " ,;:\"'/|=<>";
    private static final List<String> SAFE_SEPS = List.of(" ", ",", ", ", ";", ":", " : ", "\"", "'", "/", "|", "=", "<", ">", "\n");
    private static final List<String> FILLERS = List.of("failed", "backup", "retry", "job", "to", "from", "step", "reason", "ok",
            "x1", "na", "12", "2026", "ab", "build-20261002-123", "02/10/2026", "GMT+3", "z9", "error", "timeout", "123456");
    private static final List<String> WORDS = List.of("edge", "core", "lab", "dmz", "wan", "branch", "hub", "spoke", "vpn",
            "mgmt", "dc1", "dc2", "site", "pop");
    private static final List<String> DICT = List.of("ALPHA", "BRAVO", "CHARLIE", "DELTA", "ECHO", "FOXTROT", "GOLF", "HOTEL",
            "TANGO", "ZULU", "SIERRA", "ORION");

    /** The pseudonym shape of the production masker, restated here so the oracle does not read private state. */
    private static final Pattern SHAPE = Pattern.compile(
            "^(?:FW|CLS|VS|DOM|MD|POL|RULE|ADDR|GRP|SVC|APP|TAG|ZONE|PROF|OBJ)-[A-Z]+-(?:\\d{2,4}|M\\d{1,2})(?:-(?:M\\d{1,2}|\\d{2,4}))?$");
    private static final Pattern UNKNOWN_HOST = Pattern.compile("^UNKNOWN-HOST-[0-9a-f]{6}$");

    private static final List<String> FIXED_NAMES = List.of(
            "edge", "edge-1", "edge-10", "edge-1.example.invalid", "dc1.example.invalid", "dc1",
            "core_a", "core_a.example.invalid", "fw-edge-1", "fw-edge-10", "Edge", "EDGE-1",
            "FW-TANGO-104", "FW-TANGO-77", "TANGO", "ALPHA-03", "golf", "SEC", "VS-SEC", "wan_link-2",
            "a.c", "x+y", "a*c", "a?c", "^ab$", "q\\Ez", "$1abc", "\\1abc", "x{2}y", "core(1)", "lab[2]",
            "cost$1", "back\\slash", ".hidden", "-lead", "_under_");

    /** Raw names that are also words of the pseudonym vocabulary (a dictionary word, the default VS parent SEC). */
    private static final Set<String> INGREDIENT_NAMES = Set.of("TANGO", "ALPHA-03", "SEC", "VS-SEC");

    private static final List<String> NAMES = registeredNames(n -> true);
    private static final List<String> PLAIN_NAMES = registeredNames(n -> !INGREDIENT_NAMES.contains(n));

    // ---------------------------------------------------------------------------------------------------------------
    // Fixture
    // ---------------------------------------------------------------------------------------------------------------

    /** Registers one raw name through one of the five kinds; the returned value is the pseudonym the text masker uses. */
    private static String register(TopologyNamePseudonymizer p, int kind, String raw) {
        return switch (kind) {
            case 0 -> p.maskDeviceName(raw, null);
            case 1 -> p.maskClusterName(raw);
            case 2 -> p.maskVirtualSystem(raw, null);
            case 3 -> p.maskDomainName(raw);
            default -> p.maskManagedDeviceName(raw);
        };
    }

    private static final class Fixture {
        final TopologyNamePseudonymizer masker;
        final List<String> names;
        final Map<String, String> pseudonym = new LinkedHashMap<>();
        final Map<String, Integer> kindOf = new HashMap<>();
        final Set<String> minted = new HashSet<>();
        final Set<String> nameSet;

        Fixture(byte[] key, List<String> names) {
            this.masker = new TopologyNamePseudonymizer(key);
            this.names = names;
            this.nameSet = new HashSet<>(names);
            for (int i = 0; i < names.size(); i++) {
                String raw = names.get(i);
                String masked = register(masker, i % 5, raw);
                pseudonym.put(raw, masked);
                kindOf.put(raw, i % 5);
                minted.add(masked);
            }
        }

        List<String> mintedSorted() {
            if (mintedSorted == null) mintedSorted = new ArrayList<>(new java.util.TreeSet<>(minted));
            return mintedSorted;
        }

        private List<String> mintedSorted;
    }

    private static List<String> candidatePool() {
        Random r = new Random(NAME_SEED);
        LinkedHashSet<String> pool = new LinkedHashSet<>(FIXED_NAMES);
        String joiners = ".-_+([$\\";
        String alnum = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
        String letters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
        while (pool.size() < NAME_COUNT + 70) {
            String name = switch (r.nextInt(6)) {
                case 0 -> "fw-edge-" + (1 + r.nextInt(999));
                case 1 -> "FW-TANGO-" + (r.nextBoolean() ? 100 + r.nextInt(9900) : 10 + r.nextInt(90));
                case 2 -> WORDS.get(r.nextInt(WORDS.size())) + "-" + (1 + r.nextInt(99)) + ".example.invalid";
                case 3 -> WORDS.get(r.nextInt(WORDS.size())) + joiners.charAt(r.nextInt(joiners.length()))
                        + WORDS.get(r.nextInt(WORDS.size())) + (r.nextBoolean() ? "" : String.valueOf(r.nextInt(50)));
                default -> {
                    int length = 3 + r.nextInt(38);
                    StringBuilder sb = new StringBuilder().append(letters.charAt(r.nextInt(letters.length())));
                    while (sb.length() < length) {
                        sb.append(r.nextInt(100) < 15 ? joiners.charAt(r.nextInt(joiners.length()))
                                : alnum.charAt(r.nextInt(alnum.length())));
                    }
                    yield sb.toString();
                }
            };
            if (name.length() >= 3 && name.length() <= 40 && !TopologyNamePseudonymizer.isNotAHostname(name)
                    && !name.matches("\\p{N}+") && name.equals(name.trim())) {
                pool.add(name);
            }
        }
        return new ArrayList<>(pool);
    }

    /** The first 150 pool names that never equal a pseudonym minted for any registered name (the ambiguous case is pinned apart). */
    private static List<String> registeredNames(java.util.function.Predicate<String> allowed) {
        List<String> pool = candidatePool();
        Set<String> banned = new HashSet<>();
        for (int round = 0; round < 12; round++) {
            List<String> names = pool.stream().filter(allowed).filter(n -> !banned.contains(n)).limit(NAME_COUNT).toList();
            Fixture trial = new Fixture(KEY_A, names);
            Set<String> clash = new HashSet<>();
            for (String n : names) {
                if (trial.minted.contains(n)) clash.add(n);
            }
            if (clash.isEmpty()) return names;
            banned.addAll(clash);
        }
        throw new IllegalStateException("no collision-free name set");
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Reference scanner and independent finders
    // ---------------------------------------------------------------------------------------------------------------

    private static boolean alnum(char c) {
        return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9');
    }

    private static boolean tokenOrHyphen(char c) {
        return alnum(c) || c == '-';
    }

    private static boolean isBoundary(String s, int start, int end) {
        return (start == 0 || !alnum(s.charAt(start - 1))) && (end == s.length() || !alnum(s.charAt(end)));
    }

    private static final class Stats {
        int replaced;
        int exempt;
        final int[] byKind = new int[5];
        final Set<String> distinct = new HashSet<>();
        final Map<Character, Integer> prevChars = new TreeMap<>();
        final Map<Character, Integer> nextChars = new TreeMap<>();
    }

    private static final class Spec {
        final Fixture f;

        Spec(Fixture f) {
            this.f = f;
        }

        /** A token that is a pseudonym, or inside one, is kept; a real name shaped like a pseudonym is never kept by its shape. */
        boolean exempt(String text, int start, int end, String match) {
            int a = start;
            while (a > 0 && tokenOrHyphen(text.charAt(a - 1))) a--;
            int b = end;
            while (b < text.length() && tokenOrHyphen(text.charAt(b))) b++;
            if (a == start && b == end) return false;
            String token = text.substring(a, b);
            if (UNKNOWN_HOST.matcher(token).matches() || f.minted.contains(token)) return true;
            if (f.nameSet.contains(token)) return false;
            return SHAPE.matcher(token).matches() && !SHAPE.matcher(match).matches();
        }

        /** One masking pass: the output, where it inserted pseudonyms (in the output) and what it replaced (in the input). */
        final class Pass {
            String out;
            final List<int[]> inserted = new ArrayList<>();
            final List<int[]> replaced = new ArrayList<>();
        }

        /** Whole-token, longest-first, left to right, no regular expression. */
        Pass pass(String text, Stats st) {
            Pass pass = new Pass();
            StringBuilder out = new StringBuilder(text.length() + 32);
            int n = text.length();
            int i = 0;
            while (i < n) {
                String best = null;
                if (i == 0 || !alnum(text.charAt(i - 1))) {
                    for (String name : f.names) {
                        int len = name.length();
                        if ((best == null || len > best.length()) && text.startsWith(name, i)
                                && (i + len == n || !alnum(text.charAt(i + len)))) {
                            best = name;
                        }
                    }
                }
                if (best == null) {
                    out.append(text.charAt(i++));
                    continue;
                }
                int end = i + best.length();
                if (exempt(text, i, end, best)) {
                    out.append(best);
                    if (st != null) st.exempt++;
                } else {
                    String pseudonym = f.pseudonym.get(best);
                    pass.inserted.add(new int[] {out.length(), out.length() + pseudonym.length()});
                    pass.replaced.add(new int[] {i, end});
                    out.append(pseudonym);
                    if (st != null) {
                        st.replaced++;
                        st.byKind[f.kindOf.get(best)]++;
                        st.distinct.add(best);
                        st.prevChars.merge(i == 0 ? '^' : text.charAt(i - 1), 1, Integer::sum);
                        st.nextChars.merge(end == n ? '$' : text.charAt(end), 1, Integer::sum);
                    }
                }
                i = end;
            }
            pass.out = out.toString();
            return pass;
        }

        /** Registered names still present at a boundary in {@code out}, outside the pseudonyms this pass inserted, that no exemption covers. */
        List<String> survivors(Pass pass) {
            String out = pass.out;
            List<String> found = new ArrayList<>();
            for (String name : f.names) {
                for (int i = out.indexOf(name); i >= 0; i = out.indexOf(name, i + 1)) {
                    int end = i + name.length();
                    if (isBoundary(out, i, end) && !within(pass.inserted, i, end) && !exempt(out, i, end, name)) {
                        found.add("name#" + f.names.indexOf(name) + "@" + i);
                    }
                }
            }
            return found;
        }

        static boolean within(List<int[]> spans, int start, int end) {
            for (int[] span : spans) {
                if (start >= span[0] && end <= span[1]) return true;
            }
            return false;
        }

        /** True when no registered name occurs at a boundary in {@code s} taken alone. */
        boolean clean(String s) {
            for (String name : f.names) {
                for (int i = s.indexOf(name); i >= 0; i = s.indexOf(name, i + 1)) {
                    if (isBoundary(s, i, i + name.length())) return false;
                }
            }
            return true;
        }
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Text generator
    // ---------------------------------------------------------------------------------------------------------------

    private enum Place { EXACT, DELIM, ADJACENT_SAFE, ADJACENT_DOT, REPEATED, NB_PREFIX, NB_SUFFIX, NB_INFIX, PSEUDO, PLAIN, LONGEST }

    private record Seg(Place kind, String text, String expected) {
    }

    private static final class Gen {
        String text;
        String expected;
        final List<Seg> segs = new ArrayList<>();
        boolean exactAtStart;
        boolean exactAtEnd;
    }

    private static String pick(Random r, List<String> list) {
        return list.get(r.nextInt(list.size()));
    }

    private static Seg segment(Random r, Fixture f, Spec spec) {
        int roll = r.nextInt(100);
        if (roll < 24) {
            String name = pick(r, f.names);
            return new Seg(Place.EXACT, name, f.pseudonym.get(name));
        }
        if (roll < 44) {
            char d1 = DELIM_CHARS.charAt(r.nextInt(DELIM_CHARS.length()));
            char d2 = DELIM_CHARS.charAt(r.nextInt(DELIM_CHARS.length()));
            String pre = r.nextInt(3) == 0 ? pick(r, FILLERS) : "";
            String post = r.nextInt(3) == 0 ? pick(r, FILLERS) : "";
            String name = pick(r, f.names);
            boolean safe = SAFE_CHARS.indexOf(d1) >= 0 && SAFE_CHARS.indexOf(d2) >= 0;
            return new Seg(Place.DELIM, pre + d1 + name + d2 + post,
                    safe ? pre + d1 + f.pseudonym.get(name) + d2 + post : null);
        }
        if (roll < 52) {
            int k = 2 + r.nextInt(2);
            StringBuilder text = new StringBuilder();
            StringBuilder expected = new StringBuilder();
            for (int i = 0; i < k; i++) {
                String name = pick(r, f.names);
                if (i > 0) {
                    String sep = pick(r, SAFE_SEPS);
                    text.append(sep);
                    expected.append(sep);
                }
                text.append(name);
                expected.append(f.pseudonym.get(name));
            }
            return new Seg(Place.ADJACENT_SAFE, text.toString(), expected.toString());
        }
        if (roll < 59) {
            String joiner = String.valueOf(".-_()[]\\".charAt(r.nextInt(8)));
            return new Seg(Place.ADJACENT_DOT, pick(r, f.names) + joiner + pick(r, f.names), null);
        }
        if (roll < 64) {
            String name = pick(r, f.names);
            int k = 2 + r.nextInt(3);
            StringBuilder text = new StringBuilder();
            StringBuilder expected = new StringBuilder();
            for (int i = 0; i < k; i++) {
                if (i > 0) {
                    String sep = pick(r, SAFE_SEPS);
                    text.append(sep);
                    expected.append(sep);
                }
                text.append(name);
                expected.append(f.pseudonym.get(name));
            }
            return new Seg(Place.REPEATED, text.toString(), expected.toString());
        }
        if (roll < 71) {
            String text = pick(r, List.of("X", "9", "q", "build2", "pre", "2026")) + pick(r, f.names);
            return new Seg(Place.NB_PREFIX, text, spec.clean(text) ? text : null);
        }
        if (roll < 78) {
            String text = pick(r, f.names) + pick(r, List.of("9", "x", "post", "2026", "Z"));
            return new Seg(Place.NB_SUFFIX, text, spec.clean(text) ? text : null);
        }
        if (roll < 85) {
            String text = pick(r, List.of("X", "9", "pre", "q")) + pick(r, f.names) + pick(r, List.of("9", "x", "post", "Z"));
            return new Seg(Place.NB_INFIX, text, spec.clean(text) ? text : null);
        }
        if (roll < 91) {
            if (r.nextInt(10) < 7) {
                String minted = pick(r, f.mintedSorted());
                return new Seg(Place.PSEUDO, minted, minted);
            }
            String token = "FW-" + pick(r, DICT) + "-" + String.format("%02d", 1 + r.nextInt(9))
                    + (r.nextBoolean() ? "" : "-M" + (1 + r.nextInt(2)));
            return new Seg(Place.PSEUDO, token, spec.clean(token) ? token : null);
        }
        if (roll < 96) {
            String filler = pick(r, FILLERS);
            return new Seg(Place.PLAIN, filler, filler);
        }
        String family = pick(r, List.of("edge-1.example.invalid", "edge-1.example.invalid:443", "edge-1.example.invalidX",
                "edge-1.example", "edge-10.example.invalid", "edge-100", "edge-1-x", "edge-10.", "core_a.example.invalid.",
                "edge-1.example.invalid.edge-10"));
        return new Seg(Place.LONGEST, family, null);
    }

    private static Gen generate(Random r, Fixture f, Spec spec) {
        Gen gen = new Gen();
        int count = 1 + r.nextInt(5);
        String lead = r.nextInt(3) == 0 ? pick(r, SAFE_SEPS) : "";
        String trail = r.nextInt(3) == 0 ? pick(r, SAFE_SEPS) : "";
        StringBuilder text = new StringBuilder(lead);
        StringBuilder expected = new StringBuilder(lead);
        boolean known = true;
        for (int i = 0; i < count; i++) {
            if (i > 0) {
                String sep = pick(r, SAFE_SEPS);
                text.append(sep);
                expected.append(sep);
            }
            Seg seg = segment(r, f, spec);
            gen.segs.add(seg);
            text.append(seg.text());
            if (seg.expected() == null) {
                known = false;
            } else {
                expected.append(seg.expected());
            }
        }
        text.append(trail);
        expected.append(trail);
        gen.text = text.toString();
        gen.expected = known ? expected.toString() : null;
        gen.exactAtStart = lead.isEmpty() && gen.segs.get(0).kind() == Place.EXACT;
        gen.exactAtEnd = trail.isEmpty() && gen.segs.get(count - 1).kind() == Place.EXACT;
        return gen;
    }

    // ---------------------------------------------------------------------------------------------------------------
    // 1. Registration
    // ---------------------------------------------------------------------------------------------------------------

    @Test
    void registrationCoversFiveKindsPrefixFamiliesAndMetacharacters() {
        Fixture f = new Fixture(KEY_A, NAMES);
        assertThat(NAMES).hasSize(NAME_COUNT).doesNotHaveDuplicates();
        int[] perKind = new int[5];
        f.names.forEach(n -> perKind[f.kindOf.get(n)]++);
        assertThat(perKind).containsExactly(30, 30, 30, 30, 30);
        assertThat(NAMES).contains("edge", "edge-1", "edge-10", "edge-1.example.invalid");
        assertThat(NAMES.stream().mapToInt(String::length).min().orElse(0)).isGreaterThanOrEqualTo(3);
        assertThat(NAMES.stream().mapToInt(String::length).max().orElse(0)).isGreaterThanOrEqualTo(30).isLessThanOrEqualTo(40);
        for (char meta : ".-_+([$\\".toCharArray()) {
            assertThat(NAMES.stream().anyMatch(n -> n.indexOf(meta) >= 0)).as("a name with %s", meta).isTrue();
        }
        long prefixPairs = NAMES.stream().flatMap(a -> NAMES.stream().filter(b -> !a.equals(b) && b.startsWith(a))).count();
        assertThat(prefixPairs).as("names that are a prefix of another registered name").isGreaterThanOrEqualTo(10);
        // Precondition of the independent expectations: a separator never occurs inside a registered name or a pseudonym.
        for (String name : NAMES) {
            for (char c : SAFE_CHARS.toCharArray()) {
                assertThat(name.indexOf(c)).as("separator %s in a name", c).isNegative();
            }
            assertThat(name).isEqualTo(name.trim()).doesNotContain("\n");
            assertThat(f.pseudonym.get(name)).as("pseudonym of name#%d", NAMES.indexOf(name)).isNotEqualTo(name).matches(SHAPE);
            assertThat(f.masker.maskText(name)).as("name#%d alone", NAMES.indexOf(name)).isEqualTo(f.pseudonym.get(name));
        }
        for (String filler : FILLERS) {
            assertThat(new Spec(f).clean(filler)).as("filler %s", filler).isTrue();
        }
    }

    @Test
    void shortAndNumericNamesAreNeverTextReplacements_documentedChoiceNotALeak() {
        Fixture f = new Fixture(KEY_A, NAMES);
        List<String> notRegistered = List.of("ab", "x1", "12", "2026", "123456", "7", "zz");
        for (int kind = 0; kind < 5; kind++) {
            for (String name : notRegistered) {
                register(f.masker, kind, name);
            }
        }
        String text = String.join(" ", notRegistered) + " (ab) 2026-11-29 x1,zz;12/7";
        assertThat(f.masker.maskText(text)).isEqualTo(text);
        // The registered names around them still work.
        assertThat(f.masker.maskText("ab " + NAMES.get(0) + " 12")).isEqualTo("ab " + f.pseudonym.get(NAMES.get(0)) + " 12");
    }

    // ---------------------------------------------------------------------------------------------------------------
    // 2. Placement: the seeded oracle
    // ---------------------------------------------------------------------------------------------------------------

    /** What one oracle run counted: the non-vacuity evidence. */
    private static final class Run {
        final Stats st = new Stats();
        final EnumMap<Place, Integer> placed = new EnumMap<>(Place.class);
        int known;
        int nonBoundaryClean;
        int starts;
        int ends;
        int texts;
        int idempotenceRemasks;
    }

    /**
     * Every property on every generated text. With {@code strictIdempotence} the second pass must change nothing; without
     * it the second pass may only re-mask a registered word inside a pseudonym the first pass inserted (a registered raw
     * name equal to a pseudonym word, glued by a hyphen to other text: see the DEFECT test below).
     */
    private static Run runOracle(Fixture f, Fixture twin, boolean strictIdempotence, long[] seeds, int perSeed) {
        Spec spec = new Spec(f);
        Run run = new Run();
        for (long seed : seeds) {
            Random r = new Random(seed);
            for (int i = 0; i < perSeed; i++) {
                Gen gen = generate(r, f, spec);
                String ctx = "seed=" + seed + " #" + i;
                String text = gen.text;
                String out = f.masker.maskText(text);
                Spec.Pass first = spec.pass(text, run.st);

                // (a)(b)(c)(d): the reference scanner decides every text, longest name first, whole tokens only.
                assertThat(out).as("%s reference text=[%s]", ctx, text).isEqualTo(first.out);
                // Independent expectations (exact tokens, clean non-boundary tokens, minted pseudonyms, plain words).
                if (gen.expected != null) {
                    run.known++;
                    assertThat(out).as("%s expected text=[%s]", ctx, text).isEqualTo(gen.expected);
                }
                // The law: no registered raw name survives at a boundary outside a pseudonym.
                assertThat(spec.survivors(first)).as("%s survivors text=[%s] out=[%s]", ctx, text, out).isEmpty();
                // (e) idempotence.
                String again = f.masker.maskText(out);
                if (strictIdempotence) {
                    assertThat(again).as("%s idempotence text=[%s]", ctx, text).isEqualTo(out);
                } else if (!again.equals(out)) {
                    Spec.Pass second = spec.pass(out, null);
                    assertThat(again).as("%s second pass text=[%s]", ctx, text).isEqualTo(second.out);
                    for (int[] span : second.replaced) {
                        assertThat(Spec.within(first.inserted, span[0], span[1]))
                                .as("%s second pass changed text outside the first pass's pseudonyms: text=[%s] out=[%s] again=[%s]",
                                        ctx, text, out, again).isTrue();
                    }
                    run.idempotenceRemasks++;
                }
                // (g) determinism: same key, same registration order.
                assertThat(twin.masker.maskText(text)).as("%s determinism text=[%s]", ctx, text).isEqualTo(out);
                // (f) a minted pseudonym that appears as a token is never changed.
                for (Seg seg : gen.segs) {
                    run.placed.merge(seg.kind(), 1, Integer::sum);
                    if ((seg.kind() == Place.NB_PREFIX || seg.kind() == Place.NB_SUFFIX || seg.kind() == Place.NB_INFIX)
                            && seg.expected() != null) {
                        run.nonBoundaryClean++;
                    }
                    if (seg.kind() == Place.PSEUDO && seg.expected() != null) {
                        assertThat(out).as("%s minted pseudonym kept text=[%s]", ctx, text).contains(seg.text());
                    }
                }
                if (gen.exactAtStart) run.starts++;
                if (gen.exactAtEnd) run.ends++;
                run.texts++;
            }
        }
        return run;
    }

    private static void assertNonVacuous(Run run, int texts, int replacedFloor, int perKindFloor, int delimFloor) {
        Stats st = run.st;
        assertThat(run.texts).isEqualTo(texts);
        assertThat(st.replaced).as("replacements made").isGreaterThanOrEqualTo(replacedFloor);
        for (int kind = 0; kind < 5; kind++) {
            assertThat(st.byKind[kind]).as("replacements of registration kind %d", kind).isGreaterThanOrEqualTo(perKindFloor);
        }
        assertThat(st.distinct.size()).as("distinct names replaced").isGreaterThanOrEqualTo(135);
        for (char c : DELIM_CHARS.toCharArray()) {
            assertThat(st.prevChars.getOrDefault(c, 0)).as("replaced names preceded by [%s]", c).isGreaterThanOrEqualTo(delimFloor);
            assertThat(st.nextChars.getOrDefault(c, 0)).as("replaced names followed by [%s]", c).isGreaterThanOrEqualTo(delimFloor);
        }
        assertThat(st.prevChars.getOrDefault('^', 0)).as("replaced at text start").isGreaterThanOrEqualTo(texts / 30);
        assertThat(st.nextChars.getOrDefault('$', 0)).as("replaced at text end").isGreaterThanOrEqualTo(texts / 30);
        assertThat(run.starts).as("exact name at text start").isGreaterThanOrEqualTo(texts / 30);
        assertThat(run.ends).as("exact name at text end").isGreaterThanOrEqualTo(texts / 30);
        assertThat(run.known).as("texts with an independent expectation").isGreaterThanOrEqualTo(texts / 6);
        assertThat(run.nonBoundaryClean).as("clean non-boundary tokens checked unchanged").isGreaterThanOrEqualTo(texts / 15);
        assertThat(run.placed.get(Place.EXACT)).isGreaterThanOrEqualTo(texts / 6);
        assertThat(run.placed.get(Place.DELIM)).isGreaterThanOrEqualTo(texts / 10);
        assertThat(run.placed.get(Place.ADJACENT_SAFE)).isGreaterThanOrEqualTo(texts / 30);
        assertThat(run.placed.get(Place.ADJACENT_DOT)).isGreaterThanOrEqualTo(texts / 30);
        assertThat(run.placed.get(Place.REPEATED)).isGreaterThanOrEqualTo(texts / 50);
        for (Place p : List.of(Place.NB_PREFIX, Place.NB_SUFFIX, Place.NB_INFIX)) {
            assertThat(run.placed.get(p)).as(p.name()).isGreaterThanOrEqualTo(texts / 20);
        }
        assertThat(run.placed.get(Place.PSEUDO)).isGreaterThanOrEqualTo(texts / 30);
        assertThat(run.placed.get(Place.PLAIN)).isGreaterThanOrEqualTo(texts / 40);
        assertThat(run.placed.get(Place.LONGEST)).isGreaterThanOrEqualTo(texts / 80);
    }

    @Test
    void seededTextsEveryRegisteredNameIsMaskedAtABoundaryAndNothingElseChanges() {
        Run run = runOracle(new Fixture(KEY_A, NAMES), new Fixture(KEY_A, NAMES), false, TEXT_SEEDS, TEXTS_PER_SEED);
        assertNonVacuous(run, 3000, 4000, 300, 15);
        assertThat(run.st.exempt).as("exemptions exercised (minted pseudonyms next to registered words)").isGreaterThanOrEqualTo(30);
    }

    @Test
    void seededTextsWithoutPseudonymWordNamesAreIdempotentToTheLetter() {
        Fixture f = new Fixture(KEY_A, PLAIN_NAMES);
        assertThat(PLAIN_NAMES).hasSize(NAME_COUNT).doesNotContainAnyElementsOf(INGREDIENT_NAMES);
        Run run = runOracle(f, new Fixture(KEY_A, PLAIN_NAMES), true, TEXT_SEEDS, TEXTS_PER_SEED);
        assertNonVacuous(run, 3000, 4000, 300, 15);
    }

    /**
     * DEFECT (pinned, not fixed by this lane): a registered raw name equal to a word of the pseudonym vocabulary (here SEC,
     * the default virtual-system parent word; a dictionary word does the same) is re-masked on a second pass when a
     * pseudonym that holds the word is glued by a hyphen to other text, because the token that decides the exemption is then longer than the pseudonym. The second pass masks
     * more, never less, so no raw name leaks; the fix would exempt more than today, which this lane may not do.
     */
    @org.junit.jupiter.api.Disabled("DEFECT: maskText(maskText(\"x-SEC\")) is not maskText(\"x-SEC\") when SEC is a registered name")
    @Test
    void DEFECT_second_pass_remasks_a_pseudonym_word_glued_by_a_hyphen() {
        TopologyNamePseudonymizer p = new TopologyNamePseudonymizer(KEY_A);
        p.maskVirtualSystem("SEC", null);
        String once = p.maskText("x-SEC");
        assertThat(p.maskText(once)).isEqualTo(once);
    }

    @Test
    void OBSERVED_second_pass_remasks_a_pseudonym_word_glued_by_a_hyphen() {
        TopologyNamePseudonymizer p = new TopologyNamePseudonymizer(KEY_A);
        String vs = p.maskVirtualSystem("SEC", null);
        assertThat(vs).startsWith("VS-SEC-");
        String once = p.maskText("x-SEC");
        assertThat(once).isEqualTo("x-" + vs);
        assertThat(p.maskText(once)).as("today the already masked text is masked again").isEqualTo("x-" + vs.replace("SEC", vs));
        assertThat(p.maskText(vs)).as("the same pseudonym on its own is kept").isEqualTo(vs);
    }

    @Test
    void longestRegisteredNameWinsAtOnePosition() {
        Fixture f = new Fixture(KEY_A, NAMES);
        String longest = "edge-1.example.invalid";
        String p = f.pseudonym.get(longest);
        assertThat(f.pseudonym.get("edge-1")).isNotEqualTo(p);
        assertThat(f.masker.maskText(longest)).isEqualTo(p);
        assertThat(f.masker.maskText("host " + longest + ":443")).isEqualTo("host " + p + ":443");
        assertThat(f.masker.maskText("(" + longest + ")")).isEqualTo("(" + p + ")");
        // The longer name fails its right boundary: the next longest that fits wins, the tail stays.
        assertThat(f.masker.maskText(longest + "X")).isEqualTo(f.pseudonym.get("edge-1") + ".example.invalidX");
        assertThat(f.masker.maskText("edge-10.")).isEqualTo(f.pseudonym.get("edge-10") + ".");
        assertThat(f.masker.maskText("edge-100")).isEqualTo(f.pseudonym.get("edge") + "-100");
        assertThat(f.masker.maskText("edge-1,edge-10,edge")).isEqualTo(String.join(",",
                f.pseudonym.get("edge-1"), f.pseudonym.get("edge-10"), f.pseudonym.get("edge")));
    }

    @Test
    void differentKeyGivesDifferentPseudonymsForAtLeastNinetyPercentOfNames() {
        Fixture a = new Fixture(KEY_A, NAMES);
        Fixture b = new Fixture(KEY_B, NAMES);
        long different = NAMES.stream().filter(n -> !a.pseudonym.get(n).equals(b.pseudonym.get(n))).count();
        assertThat(different).as("names with a different pseudonym under another key").isGreaterThanOrEqualTo(135);
        for (String name : NAMES) {
            assertThat(b.masker.maskText("x " + name + " y")).isEqualTo("x " + b.pseudonym.get(name) + " y");
        }
    }

    // ---------------------------------------------------------------------------------------------------------------
    // 3. Pseudonym-shaped real names
    // ---------------------------------------------------------------------------------------------------------------

    @Test
    void realNamesShapedLikePseudonymsAreMaskedAndMintedPseudonymsAreNot() {
        TopologyNamePseudonymizer p = new TopologyNamePseudonymizer(KEY_A);
        String device = p.maskDeviceName("FW-DC-01", null);
        String cluster = p.maskClusterName("CLS-NORTH-02");
        String vs = p.maskVirtualSystem("VS-LAB-3", null);
        String other = p.maskDeviceName("plain-host-7", null);
        assertThat(List.of(device, cluster, vs)).doesNotContain("FW-DC-01", "CLS-NORTH-02", "VS-LAB-3");
        assertThat(p.maskText("FW-DC-01 CLS-NORTH-02 VS-LAB-3 down")).isEqualTo(device + " " + cluster + " " + vs + " down");
        assertThat(p.maskText("archive_FW-DC-01_x.tgz,(CLS-NORTH-02);VS-LAB-3.")).isEqualTo(
                "archive_" + device + "_x.tgz,(" + cluster + ");" + vs + ".");
        // A pseudonym minted for another name is never touched, with or without a member or ordinal tail.
        assertThat(p.maskText(other + " " + other + "-M1 " + device + "-M2")).isEqualTo(other + " " + other + "-M1 " + device + "-M2");
        assertThat(p.maskText(device + " " + cluster + " " + vs)).isEqualTo(device + " " + cluster + " " + vs);
    }

    /** Regression: a registered real name with the shape of a pseudonym was kept when a shape-matching tail followed it. */
    @Test
    void aRealNameShapedLikeAPseudonymIsMaskedBeforeAShapeMatchingTail() {
        TopologyNamePseudonymizer p = new TopologyNamePseudonymizer(KEY_A);
        String device = p.maskDeviceName("FW-DC-01", null);
        assertThat(p.maskText("FW-DC-01-02")).isEqualTo(device + "-02");
        assertThat(p.maskText("FW-DC-01-M1")).isEqualTo(device + "-M1");
        assertThat(p.maskText("FW-DC-01-extra")).isEqualTo(device + "-extra");
        assertThat(p.maskText("x FW-DC-01-1234 y")).isEqualTo("x " + device + "-1234 y");
    }

    @Test
    void aRegisteredWordInsideAMintedPseudonymIsLeftAlone() {
        TopologyNamePseudonymizer p = new TopologyNamePseudonymizer(KEY_A);
        String vs = p.maskVirtualSystem("SEC", null);      // VS-SEC-nn: the registered word SEC is inside it
        String tango = p.maskVirtualSystem("TANGO", null);
        assertThat(vs).contains("-SEC-");
        assertThat(p.maskText(vs + " FW-TANGO-09 FW-TANGO-09-M1 " + tango)).isEqualTo(vs + " FW-TANGO-09 FW-TANGO-09-M1 " + tango);
        assertThat(p.maskText("SEC TANGO")).isEqualTo(vs + " " + tango);
        // A shape that is not a pseudonym (no known prefix) does not protect the word.
        assertThat(p.maskText("X-TANGO-09")).isEqualTo("X-" + tango + "-09");
        // The keyed gap token is kept whole.
        String unknown = p.maskUnknownHost("device-a");
        p.maskDeviceName("HOST", null);
        assertThat(p.maskText(unknown)).isEqualTo(unknown);
    }

    @Test
    void OBSERVED_registered_name_equal_to_another_names_pseudonym_is_remasked_not_idempotent() {
        TopologyNamePseudonymizer p = new TopologyNamePseudonymizer(KEY_A);
        String minted = p.maskDeviceName("alpha-host-1", null);
        // A real name that happens to equal that pseudonym (the ambiguous case; practically a coincidence).
        String second = p.maskDeviceName(minted, null);
        assertThat(second).isNotEqualTo(minted).startsWith("FW-");
        assertThat(p.maskText("alpha-host-1")).isEqualTo(minted);
        // Today the registered raw name wins on an exact token: the pseudonym issued for the first name is masked again.
        assertThat(p.maskText(minted)).isEqualTo(second);
        assertThat(p.maskText(p.maskText("alpha-host-1"))).isEqualTo(second);
    }

    // ---------------------------------------------------------------------------------------------------------------
    // 4. Case (PO question)
    // ---------------------------------------------------------------------------------------------------------------

    @Test
    void OBSERVED_case_variant_text_of_a_registered_name_survives_unmasked_in_all_five_kinds() {
        for (int kind = 0; kind < 5; kind++) {
            TopologyNamePseudonymizer p = new TopologyNamePseudonymizer(KEY_A);
            String masked = register(p, kind, "FW-TANGO-04");
            assertThat(p.maskText("FW-TANGO-04 down")).as("kind %d exact case", kind).isEqualTo(masked + " down");
            for (String variant : List.of("fw-tango-04", "Fw-Tango-04", "fw-TANGO-04")) {
                assertThat(p.maskText(variant + " down")).as("kind %d variant %s", kind, variant).isEqualTo(variant + " down");
            }
        }
    }

    @Test
    void OBSERVED_case_variant_gets_the_same_pseudonym_but_is_masked_only_once_registered_itself() {
        TopologyNamePseudonymizer p = new TopologyNamePseudonymizer(KEY_A);
        String upper = p.maskDeviceName("FW-TANGO-04", null);
        assertThat(p.maskText("fw-tango-04")).isEqualTo("fw-tango-04");
        String lower = p.maskDeviceName("fw-tango-04", null);
        assertThat(lower).as("the pseudonym hash upper-cases its input").isEqualTo(upper);
        assertThat(p.maskText("fw-tango-04 FW-TANGO-04 Fw-Tango-04")).isEqualTo(upper + " " + upper + " Fw-Tango-04");
        String domainUpper = p.maskDomainName("DC1.EXAMPLE.INVALID");
        assertThat(p.maskDomainName("dc1.example.invalid")).isEqualTo(domainUpper);
        String managedUpper = p.maskManagedDeviceName("MGD-EDGE-01");
        assertThat(p.maskManagedDeviceName("mgd-edge-01")).isEqualTo(managedUpper);
    }

    @Test
    void OBSERVED_non_ascii_letter_next_to_a_name_counts_as_a_boundary_so_the_name_is_masked() {
        TopologyNamePseudonymizer p = new TopologyNamePseudonymizer(KEY_A);
        String masked = p.maskDeviceName("synthetic-edge", null);
        assertThat(p.maskText("ésynthetic-edge synthetic-edgeé")).isEqualTo("é" + masked + " " + masked + "é");
    }

    // ---------------------------------------------------------------------------------------------------------------
    // 5. Failure modes
    // ---------------------------------------------------------------------------------------------------------------

    @Test
    void nullAndBlankTextAreReturnedUnchanged() {
        Fixture f = new Fixture(KEY_A, NAMES);
        assertThat(f.masker.maskText(null)).isNull();
        assertThat(f.masker.maskText("")).isEmpty();
        assertThat(f.masker.maskText("   ")).isEqualTo("   ");
        assertThat(f.masker.maskText("\n\t ")).isEqualTo("\n\t ");
        assertThat(new TopologyNamePseudonymizer(KEY_A).maskText("no names registered yet")).isEqualTo("no names registered yet");
    }

    @Test
    void aTwoHundredThousandCharacterTextWithHundredFiftyNamesIsMaskedWithinOneSecondOfCpuTime() {
        Fixture f = new Fixture(KEY_A, NAMES);
        Random r = new Random(77L);
        StringBuilder text = new StringBuilder();
        StringBuilder expected = new StringBuilder();
        int replaced = 0;
        while (text.length() < 200_000) {
            if (r.nextInt(3) == 0) {
                String name = pick(r, f.names);
                text.append(name);
                expected.append(f.pseudonym.get(name));
                replaced++;
            } else {
                String filler = pick(r, FILLERS);
                text.append(filler);
                expected.append(filler);
            }
            String sep = pick(r, SAFE_SEPS);
            text.append(sep);
            expected.append(sep);
        }
        assertThat(replaced).isGreaterThan(1000);
        f.masker.maskText(text.substring(0, 20_000));   // warm-up: pattern compiled, code paths loaded
        ThreadMXBean bean = ManagementFactory.getThreadMXBean();
        boolean cpu = bean.isCurrentThreadCpuTimeSupported();
        long before = cpu ? bean.getCurrentThreadCpuTime() : System.nanoTime();
        String out = f.masker.maskText(text.toString());
        long elapsed = (cpu ? bean.getCurrentThreadCpuTime() : System.nanoTime()) - before;
        assertThat(out).isEqualTo(expected.toString());
        assertThat(TimeUnit.NANOSECONDS.toMillis(elapsed)).as("cpu ms for %d characters", text.length()).isLessThan(1000);
    }

    @Test
    void aNameWithRegexMetacharactersNeverThrowsAndNeverMatchesAsAPattern() {
        TopologyNamePseudonymizer p = new TopologyNamePseudonymizer(KEY_A);
        Map<String, List<String>> lookalikes = new LinkedHashMap<>();
        lookalikes.put("a.c", List.of("abc", "a-c", "axc"));
        lookalikes.put("a*c", List.of("aaac", "ac ", "aac"));
        lookalikes.put("a|c", List.of("a", "c", "a c"));
        lookalikes.put("(a|b)c", List.of("ac", "bc", "(a|b)", "abc"));
        lookalikes.put("[abc]d", List.of("ad", "bd", "cd", "abcd"));
        lookalikes.put("^ab$", List.of("ab", "xab", "abx"));
        lookalikes.put("q\\Ez", List.of("qz", "qEz", "q\\z"));
        lookalikes.put("a?c", List.of("ac", "aac"));
        lookalikes.put("$1abc", List.of("1abc", "xabc", "$abc"));
        lookalikes.put("\\1abc", List.of("\u0001abc", "1abc", "\\abc"));
        lookalikes.put("x{2}y", List.of("xxy", "xy", "x2y"));
        lookalikes.put("x+y", List.of("xxy", "xy", "x y"));
        lookalikes.put("\\Q.\\E", List.of("Q.E", "\\Q.E"));
        Map<String, String> masked = new HashMap<>();
        for (String name : lookalikes.keySet()) {
            masked.put(name, p.maskDeviceName(name, null));
        }
        for (Map.Entry<String, List<String>> e : lookalikes.entrySet()) {
            String name = e.getKey();
            for (String lookalike : e.getValue()) {
                String text = "x " + lookalike + " y";
                if (lookalikes.containsKey(lookalike)) continue;
                assertThat(p.maskText(text)).as("lookalike %s of %s", lookalike, name).isEqualTo(text);
            }
            assertThat(p.maskText("x " + name + " y")).as(name).isEqualTo("x " + masked.get(name) + " y");
            assertThat(p.maskText(name)).as(name).isEqualTo(masked.get(name));
        }
        assertThat(p.maskText("abc a.c")).isEqualTo("abc " + masked.get("a.c"));
    }

    @Test
    void aNameRegisteredAfterTheFirstMaskCallIsMaskedByTheNextCall() {
        TopologyNamePseudonymizer p = new TopologyNamePseudonymizer(KEY_A);
        String first = p.maskDeviceName("synthetic-first", null);
        assertThat(p.maskText("synthetic-first synthetic-later")).isEqualTo(first + " synthetic-later");
        String later = p.maskClusterName("synthetic-later");
        assertThat(p.maskText("synthetic-first synthetic-later")).isEqualTo(first + " " + later);
        String vs = p.maskVirtualSystem("synthetic-vs", null);
        String domain = p.maskDomainName("synthetic-domain");
        String managed = p.maskManagedDeviceName("synthetic-managed");
        assertThat(p.maskText("synthetic-vs,synthetic-domain,synthetic-managed")).isEqualTo(vs + "," + domain + "," + managed);
    }

    /**
     * Contract: once {@code maskDeviceName(name)} has returned on a thread, that thread's own next {@code maskText} masks
     * {@code name}, whatever other threads register at the same moment. 2026-12-09 root cause (a real leak, not a test
     * defect): the compiled pattern was reused when the dictionary's {@code ConcurrentHashMap.size()} equalled the size
     * it was built at, but that map counts a key after linking it, so a pattern built while another thread's put was half
     * done had the same size as a dictionary holding a different key; the thread's own name came out raw. The race is
     * narrow (about 6 in 1000 single rounds under CPU pressure), so the scenario runs on a fresh masker many times.
     */
    @Test
    void concurrentRegistrationAndMaskingNeverLeaksAThreadsOwnRegisteredName() throws Exception {
        ConcurrentLinkedQueue<String> leaks = new ConcurrentLinkedQueue<>();
        AtomicInteger calls = new AtomicInteger();
        int rounds = 40;
        for (int round = 0; round < rounds; round++) {
            int r = round;
            TopologyNamePseudonymizer p = new TopologyNamePseudonymizer(KEY_A);
            for (int i = 0; i < 100; i++) {
                p.maskDeviceName("pre-host-" + i + ".example.invalid", null);
            }
            runThreads(8, t -> {
                int n = 0;
                while (n < 25) {
                    String name = "thr" + t + "-node-" + n++;
                    String masked = p.maskDeviceName(name, null);
                    String out = p.maskText("see " + name + " and pre-host-" + (n % 100) + ".example.invalid now");
                    calls.incrementAndGet();
                    if (out.contains(name) || out.contains("pre-host-")) leaks.add("round " + r + " thread " + t + " call " + n);
                    if (!out.startsWith("see " + masked + " and ")) leaks.add("round " + r + " thread " + t + " wrong replacement " + n);
                }
            });
        }
        assertThat(calls.get()).as("calls made").isEqualTo(rounds * 8 * 25);
        assertThat(leaks).as("calls whose output still held a registered name").isEmpty();
    }

    /**
     * One thread registers a name and publishes it; the others mask text holding that name straight after. While the
     * writer rebuilds the compiled pattern the readers must neither see a pattern without the name nor the raw name.
     */
    @Test
    void aNameIsMaskedByEveryThreadOnceItsRegistrationHasReturned_evenWhileThePatternIsRebuilt() throws Exception {
        TopologyNamePseudonymizer p = new TopologyNamePseudonymizer(KEY_A);
        for (int i = 0; i < 200; i++) {
            p.maskDeviceName("pre-host-" + i + "-mixed.Example.invalid", null);
        }
        p.maskText("warm");
        AtomicReference<String> latest = new AtomicReference<>();
        ConcurrentLinkedQueue<String> leaks = new ConcurrentLinkedQueue<>();
        AtomicInteger reads = new AtomicInteger();
        AtomicInteger writes = new AtomicInteger();
        java.util.concurrent.atomic.AtomicBoolean writerDone = new java.util.concurrent.atomic.AtomicBoolean();
        // Operation-count bound, not a wall-clock window: the writer makes 100 registrations, every reader keeps masking
        // until the writer is done and it has itself made 50 reads.
        runThreads(8, t -> {
            if (t == 0) {
                for (int n = 0; n < 100; n++) {
                    String name = "wr-" + n + "-node";
                    p.maskDeviceName(name, null);
                    latest.set(name);
                    p.maskText("x " + name + " y");
                    writes.incrementAndGet();
                }
                writerDone.set(true);
                return;
            }
            int mine = 0;
            while (!writerDone.get() || mine < 50) {
                String name = latest.get();
                if (name == null) {
                    Thread.onSpinWait();
                    continue;
                }
                String out = p.maskText("x " + name + " y");
                reads.incrementAndGet();
                mine++;
                if (out.contains(name)) leaks.add(name);
            }
        });
        assertThat(writes.get()).as("registrations made").isEqualTo(100);
        assertThat(reads.get()).as("reads made").isGreaterThanOrEqualTo(7 * 50);
        assertThat(leaks).as("registered names that a reader saw unmasked").isEmpty();
    }

    /** Runs {@code body} on {@code threads} threads released together; each body ends on its own (operation-count bound). */
    private static void runThreads(int threads, java.util.function.IntConsumer body) throws Exception {
        ExecutorService pool = Executors.newFixedThreadPool(threads);
        CountDownLatch start = new CountDownLatch(1);
        List<java.util.concurrent.Future<?>> futures = new ArrayList<>();
        AtomicReference<Throwable> failure = new AtomicReference<>();
        for (int t = 0; t < threads; t++) {
            int id = t;
            futures.add(pool.submit(() -> {
                try {
                    start.await();
                    body.accept(id);
                } catch (Throwable e) {
                    if (!(e instanceof InterruptedException)) failure.compareAndSet(null, e);
                }
            }));
        }
        start.countDown();
        pool.shutdown();
        // The timeout only guards against a hang; it is not a work window.
        boolean finished = pool.awaitTermination(120, TimeUnit.SECONDS);
        if (!finished) pool.shutdownNow();
        assertThat(finished).as("workers finished their fixed operation counts").isTrue();
        assertThat(failure.get()).as("a worker threw").isNull();
    }

    // ---------------------------------------------------------------------------------------------------------------
    // 6. Cold process
    // ---------------------------------------------------------------------------------------------------------------

    @Test
    void aDirectoryThatNeverLoadedWithholdsEveryTextAndNeverReturnsTheRawOne() {
        TopologyNamePseudonymizer p = new TopologyNamePseudonymizer(KEY_A);
        p.maskDeviceName("fw-cold-1", null);
        p.setDeviceDirectory(() -> {
            throw new IllegalStateException("directory unavailable");
        });
        assertThat(p.maskText("fw-cold-1 is down")).isEqualTo(FreeTextEstate.UNAVAILABLE);
        assertThat(p.maskText("a text without a known name")).isEqualTo(FreeTextEstate.UNAVAILABLE);
        assertThat(p.maskText(null)).isNull();
        assertThat(p.maskText(" ")).isEqualTo(" ");
    }

    @Test
    void afterOneSuccessfulDirectoryReadALaterFailedReadKeepsTheEarlierState() {
        TopologyNamePseudonymizer p = new TopologyNamePseudonymizer(KEY_A);
        List<MaskingDeviceDirectory.Entry> entries = List.of(
                new MaskingDeviceDirectory.Entry("dev-1", "fw-dir-1.example.invalid", null),
                new MaskingDeviceDirectory.Entry("dev-2", "fw-dir-2", null));
        p.setDeviceDirectory(() -> entries);
        String masked = p.maskText("fw-dir-1.example.invalid unreachable, fw-dir-2 too");
        assertThat(masked).doesNotContain("fw-dir-").startsWith("FW-").endsWith(" too");
        p.setDeviceDirectory(() -> {
            throw new IllegalStateException("directory unavailable");
        });
        assertThat(p.maskText("fw-dir-1.example.invalid unreachable, fw-dir-2 too")).isEqualTo(masked);
        assertThat(p.maskText("plain")).isEqualTo("plain");
    }
}
