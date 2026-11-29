package com.securityexpert.nexus.ui2.platform;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Random;
import java.util.Set;

import org.junit.jupiter.api.Test;

/**
 * Seeded oracle test of script output masking ({@code SCRIPT_EXECUTION_CONTRACT.md} section 3.3, Amendment 2026-11-18
 * item 5 and Amendment 2026-11-18 (b) item 6: every injected value is masked in every listed form, the whole stream is
 * masked before it is cut to 256 KiB, the cut never splits a character). Warn-never-refuse
 * ({@code PO_DECISION_RECORD_2026_11_18_SCRIPT_EXECUTION_NO_REFUSALS.md}) is untouched: masking never rejects output.
 *
 * <p>Every random draw comes from {@code new Random(<constant seed>)}; every assertion message carries the seed and the
 * case index, so a failure reproduces exactly. Values are generated at run time (no secret-shaped literal). The oracle
 * forms are computed here with {@code java.util.Base64}, {@code URLEncoder} and {@code HexFormat}, independently of
 * {@link ScriptOutputMasking#variants}.</p>
 *
 * <p>Proven (automated, synthetic values only):</p>
 * <ul>
 *   <li>{@code mask}: for random values (3..40 characters of letters, digits, {@code +/=_-!@#$%^&*()} and non-ASCII
 *   letters including one supplementary character, some with an embedded {@code "}, {@code \} or newline, some with a
 *   trailing newline) every oracle form (value, stripped value, each line of length &gt;= 6, Base64 standard and
 *   URL-safe with and without padding of the value with and without a trailing newline, URL-encoding, lower and upper
 *   hex, JSON-escaped and ASCII-only JSON-escaped) is removed wherever it stands: at the start, at the end, adjacent to
 *   another form, repeated, inside a longer token; nothing but filler, token digits and the placeholder is left; a text
 *   without a form comes back byte-identical; values shorter than {@link ScriptOutputMasking#MIN_MASKED_LENGTH}
 *   stay.</li>
 *   <li>{@code maskThenTruncate}: for ten values and every byte offset of a form from -len..+len around
 *   {@link ScriptExecutionJob#MAX_STREAM_BYTES} (stdout, stderr, both), each stream is at most the cap, is flagged
 *   truncated, and no 6-character substring of any form survives in either stream, in the combined text or in the
 *   inline tail; the inline tail is at most {@link ScriptExecutionJob#MAX_TAIL_BYTES} and a suffix of the combined
 *   text.</li>
 *   <li>{@code truncateUtf8Bytes} / {@code tailUtf8Bytes}: for 1-, 2-, 3-, 4-byte and mixed text at every budget
 *   0..40 and at the 4096 and 262144 limits: within budget, no new U+FFFD, a prefix / suffix of the input, and the
 *   longest such string.</li>
 *   <li>{@link ScriptOutputMasking#variants} contains every oracle form.</li>
 * </ul>
 *
 * <p>Defects this oracle found, fixed in {@link ScriptOutputMasking} with a regression case each below: the
 * ASCII-only JSON form ({@code \\u00e9}, the json.dumps default) of a non-ASCII value was not masked; overlapping
 * occurrences of two forms were replaced one after the other, which cut the second and left part of it readable; the
 * scrub pass dropped blank lines at the start of the output.</p>
 *
 * <p>Honest limits (stated, not proven away): values shorter than {@code MIN_MASKED_LENGTH} and lines of a multi-line
 * value shorter than 6 characters are not masked on their own; a value that is a substring of the placeholder (for
 * example {@code RED}) is replaced again inside the placeholder (pinned below); a value whose form occurs in the fixed
 * text the run output adds after masking (the placeholder, the {@code === STDOUT ===} / {@code === STDERR ===} headers,
 * the truncation note) is excluded from the generator, because that text is a label, not script output; any other
 * transformation of a value (reversed, split, encrypted, lower-case percent-encoding) is outside the listed forms, as
 * the class javadoc of {@link ScriptOutputMasking} says.</p>
 */
class ScriptOutputMaskingOracleTest {

    private static final long SEED_MASK = 20_261_129_001L;
    private static final long SEED_CUT = 20_261_129_002L;
    private static final long SEED_UTF8 = 20_261_129_003L;
    private static final long SEED_VARIANTS = 20_261_129_004L;
    private static final long SEED_SHORT = 20_261_129_005L;

    private static final int MASK_CASES = 3000;
    private static final int CUT_VALUES = 10;
    private static final int GRAM = 6;

    private static final String ASCII_ALPHABET =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZ" + "abcdefghijklmnopqrstuvwxyz" + "0123456789" + "+/=_-!@#$%^&*()";
    /** e-acute, sharp s, g-breve, Cyrillic Zhe, a CJK letter, and one supplementary (4-byte) mathematical letter. */
    private static final String[] NON_ASCII_LETTERS = {
        "é", "ß", "ğ", "Ж", "中", "𝒜"
    };
    private static final String FILLER_ALPHABET = ". \n";
    private static final String TOKEN_ALPHABET = "0123456789";
    /** Text the masking or the combined format writes itself; a form inside it is a label, not a leak. */
    private static final List<String> FIXED_OUTPUT_TEXTS = List.of(
            ScriptOutputMasking.REDACTED_PLACEHOLDER,
            "[SECRET REDACTED]",
            "=== STDOUT ===",
            "=== STDERR ===",
            " [TRUNCATED AT 256 KiB]");

    // ---------------------------------------------------------------- generator and oracle

    private static String randomValue(Random r) {
        while (true) {
            String v = candidate(r);
            if (usable(v)) {
                return v;
            }
        }
    }

    private static String candidate(Random r) {
        int codePoints = 3 + r.nextInt(37); // 3..39, plus at most one inserted character: 3..40
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < codePoints; i++) {
            if (r.nextInt(10) == 0) {
                sb.append(NON_ASCII_LETTERS[r.nextInt(NON_ASCII_LETTERS.length)]);
            } else {
                sb.append(ASCII_ALPHABET.charAt(r.nextInt(ASCII_ALPHABET.length())));
            }
        }
        String base = sb.toString();
        return switch (r.nextInt(8)) {
            case 0 -> insertAt(base, r, "\"");
            case 1 -> insertAt(base, r, "\\");
            case 2 -> insertAt(base, r, "\n"); // multi-line value
            case 3 -> base + "\n"; // trailing newline: the stripped form differs
            default -> base;
        };
    }

    private static String insertAt(String base, Random r, String inserted) {
        int cps = base.codePointCount(0, base.length());
        int at = base.offsetByCodePoints(0, 1 + r.nextInt(cps - 1));
        return base.substring(0, at) + inserted + base.substring(at);
    }

    /** Item 5 of the brief, widened to every fixed text the output can carry and to 6-character fragments. */
    private static boolean usable(String value) {
        if (value.strip().length() < ScriptOutputMasking.MIN_MASKED_LENGTH) {
            return false;
        }
        for (String form : oracleForms(value)) {
            for (String fixed : FIXED_OUTPUT_TEXTS) {
                if (fixed.contains(form)) {
                    return false;
                }
                for (String gram : grams(form)) {
                    if (fixed.contains(gram)) {
                        return false;
                    }
                }
            }
        }
        return true;
    }

    /** The forms of {@code SCRIPT_EXECUTION_CONTRACT.md} 3.3 / the class javadoc, computed independently. */
    static Set<String> oracleForms(String value) {
        Set<String> forms = new LinkedHashSet<>();
        forms.add(value);
        forms.add(value.strip());
        for (String line : value.split("\n")) {
            if (line.length() >= 6) {
                forms.add(line);
            }
        }
        for (byte[] bytes : List.of(utf8(value), utf8(value + "\n"))) {
            for (Base64.Encoder encoder : List.of(Base64.getEncoder(), Base64.getUrlEncoder())) {
                forms.add(encoder.encodeToString(bytes));
                forms.add(encoder.withoutPadding().encodeToString(bytes));
            }
        }
        forms.add(URLEncoder.encode(value, StandardCharsets.UTF_8));
        forms.add(HexFormat.of().formatHex(utf8(value)));
        forms.add(HexFormat.of().withUpperCase().formatHex(utf8(value)));
        forms.add(json(value, false));
        forms.add(json(value, true));
        forms.removeIf(f -> f.length() < ScriptOutputMasking.MIN_MASKED_LENGTH);
        return forms;
    }

    /** JSON string body; {@code asciiOnly} escapes each non-ASCII UTF-16 unit as {@code \\uxxxx} (json.dumps default). */
    private static String json(String value, boolean asciiOnly) {
        StringBuilder sb = new StringBuilder();
        for (char c : value.toCharArray()) {
            switch (c) {
                case '"' -> sb.append("\\\"");
                case '\\' -> sb.append("\\\\");
                case '\n' -> sb.append("\\n");
                default -> {
                    if (c < 0x20 || (asciiOnly && c > 0x7e)) {
                        sb.append("\\u").append(HexFormat.of().toHexDigits(c));
                    } else {
                        sb.append(c);
                    }
                }
            }
        }
        return sb.toString();
    }

    private static byte[] utf8(String s) {
        return s.getBytes(StandardCharsets.UTF_8);
    }

    private static List<String> grams(String form) {
        List<String> out = new ArrayList<>();
        for (int i = 0; i + GRAM <= form.length(); i++) {
            out.add(form.substring(i, i + GRAM));
        }
        return out;
    }

    private static String randomFrom(Random r, String alphabet, int min, int max) {
        int n = min + r.nextInt(max - min + 1);
        StringBuilder sb = new StringBuilder(n);
        for (int i = 0; i < n; i++) {
            sb.append(alphabet.charAt(r.nextInt(alphabet.length())));
        }
        return sb.toString();
    }

    // ---------------------------------------------------------------- property A: mask

    @Test
    void maskRemovesEveryOracleFormWhereverItStands() {
        Random r = new Random(SEED_MASK);
        for (int c = 0; c < MASK_CASES; c++) {
            String where = "seed=" + SEED_MASK + " case=" + c;
            int valueCount = 1 + r.nextInt(3);
            List<String> values = new ArrayList<>();
            List<List<String>> formsByValue = new ArrayList<>();
            for (int i = 0; i < valueCount; i++) {
                String v = randomValue(r);
                values.add(v);
                formsByValue.add(List.copyOf(oracleForms(v)));
            }
            StringBuilder text = new StringBuilder();
            if (r.nextBoolean()) {
                text.append(randomFrom(r, FILLER_ALPHABET, 1, 30)); // else the first form is at the very start
            }
            int placements = 1 + r.nextInt(4);
            for (int p = 0; p < placements; p++) {
                List<String> forms = formsByValue.get(r.nextInt(valueCount));
                String form = forms.get(r.nextInt(forms.size()));
                switch (r.nextInt(4)) {
                    case 0 -> text.append(form); // adjacent to whatever precedes it
                    case 1 -> text.append(form).append(form); // repeated back to back
                    case 2 -> text.append(randomFrom(r, TOKEN_ALPHABET, 1, 4))
                            .append(form)
                            .append(randomFrom(r, TOKEN_ALPHABET, 1, 4)); // inside a longer token
                    default -> text.append(randomFrom(r, FILLER_ALPHABET, 1, 30)).append(form);
                }
            }
            if (r.nextBoolean()) {
                text.append(randomFrom(r, FILLER_ALPHABET, 1, 30)); // else the last form is at the very end
            }

            String out = ScriptOutputMasking.mask(text.toString(), values);
            for (int i = 0; i < valueCount; i++) {
                List<String> forms = formsByValue.get(i);
                for (int k = 0; k < forms.size(); k++) {
                    assertFalse(out.contains(forms.get(k)), where + " value=" + i + " form#" + k + " survived");
                }
            }
            assertTrue(out.contains(ScriptOutputMasking.REDACTED_PLACEHOLDER), where + " no placeholder");
            String residue = out.replace(ScriptOutputMasking.REDACTED_PLACEHOLDER, "");
            for (int i = 0; i < residue.length(); i++) {
                char ch = residue.charAt(i);
                assertTrue(FILLER_ALPHABET.indexOf(ch) >= 0 || TOKEN_ALPHABET.indexOf(ch) >= 0,
                        where + " residue keeps a non-filler character at " + i);
            }

            String fillerOnly = randomFrom(r, FILLER_ALPHABET, 0, 80);
            assertEquals(fillerOnly, ScriptOutputMasking.mask(fillerOnly, values), where + " filler changed");
        }
    }

    @Test
    void valuesShorterThanTheMinimumStayUnmaskedAndTheLimitIsStated() {
        assertEquals(3, ScriptOutputMasking.MIN_MASKED_LENGTH);
        Random r = new Random(SEED_SHORT);
        for (int c = 0; c < 200; c++) {
            String where = "seed=" + SEED_SHORT + " case=" + c;
            String shortValue = randomFrom(r, ASCII_ALPHABET, 1, ScriptOutputMasking.MIN_MASKED_LENGTH - 1);
            String text = randomFrom(r, FILLER_ALPHABET, 0, 10) + shortValue + randomFrom(r, FILLER_ALPHABET, 0, 10);
            assertEquals(text, ScriptOutputMasking.mask(text, List.of(shortValue)), where);
        }
    }

    // ---------------------------------------------------------------- property B: maskThenTruncate

    @Test
    void maskThenTruncateLeavesNoFragmentAtAnyCutOffset() {
        // All draws happen here, in order; the cases then run in parallel (each one masks two 256 KiB streams), which
        // changes nothing in what is checked: every case is independent and names its seed and index.
        Random r = new Random(SEED_CUT);
        List<CutCase> cases = new ArrayList<>();
        for (int vi = 0; vi < CUT_VALUES; vi++) {
            String value = randomValue(r);
            List<String> forms = List.copyOf(oracleForms(value));
            Set<String> grams = new HashSet<>();
            List<String> shortForms = new ArrayList<>();
            for (String form : forms) {
                grams.addAll(grams(form));
                if (form.length() < GRAM) {
                    shortForms.add(form);
                }
            }
            int len = utf8(value).length;
            for (int offset = -len; offset <= len; offset++) {
                String form = forms.get(Math.floorMod(offset, forms.size()));
                for (int mode = 0; mode < 3; mode++) {
                    cases.add(new CutCase(cases.size(), vi, value, form, Set.copyOf(grams), List.copyOf(shortForms),
                            offset, mode));
                }
            }
        }
        assertTrue(cases.size() >= CUT_VALUES * 3 * 7, "seed=" + SEED_CUT + " too few cases: " + cases.size());
        cases.parallelStream().forEach(ScriptOutputMaskingOracleTest::checkCut);
    }

    private record CutCase(
            int index, int valueIndex, String value, String form, Set<String> grams, List<String> shortForms,
            int offset, int mode) {
    }

    private static final String CUT_DOTS = ".".repeat(ScriptExecutionJob.MAX_STREAM_BYTES + 1024);
    private static final String CUT_TRAILER = ".".repeat(512);

    private static void checkCut(CutCase c) {
        int cut = ScriptExecutionJob.MAX_STREAM_BYTES;
        String where = "seed=" + SEED_CUT + " case=" + c.index() + " value=" + c.valueIndex() + " offset=" + c.offset()
                + " mode=" + List.of("stdout", "stderr", "both").get(c.mode());
        String stream = CUT_DOTS.substring(0, cut + c.offset()) + c.form() + CUT_TRAILER;
        boolean onOut = c.mode() != 1;
        boolean onErr = c.mode() != 0;
        ScriptOutputMasking.MaskedRunOutput res = ScriptOutputMasking.maskThenTruncate(
                onOut ? stream : "", onErr ? stream : "", false, false, List.of(c.value()));

        assertTrue(res.stdoutBytes() <= cut, where);
        assertTrue(res.stderrBytes() <= cut, where);
        assertEquals(utf8(res.maskedStdout()).length, res.stdoutBytes(), where);
        assertEquals(utf8(res.maskedStderr()).length, res.stderrBytes(), where);
        assertEquals(onOut, res.stdoutTruncated(), where);
        assertEquals(onErr, res.stderrTruncated(), where);

        String combined = new String(res.combinedUtf8Bytes(), StandardCharsets.UTF_8);
        String tail = res.inlineTail();
        assertTrue(utf8(tail).length <= ScriptExecutionJob.MAX_TAIL_BYTES, where);
        assertTrue(combined.endsWith(tail), where + " tail is not a suffix of the combined text");

        assertNoFragment(res.maskedStdout(), c.grams(), c.shortForms(), where + " stdout");
        assertNoFragment(res.maskedStderr(), c.grams(), c.shortForms(), where + " stderr");
        assertNoFragment(combined, c.grams(), c.shortForms(), where + " combined");
        assertNoFragment(tail, c.grams(), c.shortForms(), where + " tail");
    }

    /** '.' is in no form, so a fragment can only sit inside a run of non-'.' characters: checking runs is exhaustive. */
    private static void assertNoFragment(String text, Set<String> grams, List<String> shortForms, String where) {
        int i = 0;
        while (i < text.length()) {
            if (text.charAt(i) == '.') {
                i++;
                continue;
            }
            int start = i;
            while (i < text.length() && text.charAt(i) != '.') {
                i++;
            }
            String run = text.substring(start, i);
            for (String gram : grams(run)) {
                assertFalse(grams.contains(gram), where + " keeps a 6-character fragment at " + start);
            }
            for (String form : shortForms) {
                assertFalse(run.contains(form), where + " keeps a short form at " + start);
            }
        }
    }

    // ---------------------------------------------------------------- UTF-8 safety

    @Test
    void utf8TruncateAndTailNeverSplitACharacterAndUseTheWholeBudget() {
        Random r = new Random(SEED_UTF8);
        String[] classes = {"a", "é", "中", "😀"}; // 1-, 2-, 3- and 4-byte characters
        List<String> texts = new ArrayList<>();
        for (String one : classes) {
            texts.add(one.repeat(15));
        }
        for (int i = 0; i < 40; i++) {
            StringBuilder mixed = new StringBuilder();
            int n = r.nextInt(25);
            for (int j = 0; j < n; j++) {
                mixed.append(classes[r.nextInt(classes.length)]);
            }
            texts.add(mixed.toString());
        }
        for (int t = 0; t < texts.size(); t++) {
            for (int n = 0; n <= 40; n++) {
                checkUtf8Cut(texts.get(t), n, "seed=" + SEED_UTF8 + " text=" + t + " n=" + n);
            }
        }

        StringBuilder longText = new StringBuilder();
        while (longText.length() < ScriptExecutionJob.MAX_STREAM_BYTES + 4096) {
            longText.append(classes[r.nextInt(classes.length)]);
        }
        String big = longText.toString();
        for (int limit : List.of(ScriptExecutionJob.MAX_TAIL_BYTES, ScriptExecutionJob.MAX_STREAM_BYTES)) {
            for (int n = limit - 4; n <= limit + 4; n++) {
                checkUtf8Cut(big, n, "seed=" + SEED_UTF8 + " long n=" + n);
            }
        }
        for (int shift = 0; shift < 4; shift++) {
            String shifted = big.substring(0, big.length() - shift * 2);
            for (int limit : List.of(ScriptExecutionJob.MAX_TAIL_BYTES, ScriptExecutionJob.MAX_STREAM_BYTES)) {
                checkUtf8Cut(shifted, limit, "seed=" + SEED_UTF8 + " shifted=" + shift + " limit=" + limit);
            }
        }
    }

    private static void checkUtf8Cut(String text, int n, String where) {
        int total = utf8(text).length;
        String head = ScriptOutputMasking.truncateUtf8Bytes(text, n);
        String tail = ScriptOutputMasking.tailUtf8Bytes(text, n);
        for (String[] pair : new String[][] {{"truncate", head}, {"tail", tail}}) {
            String result = pair[1];
            String at = where + " " + pair[0];
            assertTrue(utf8(result).length <= n, at + " over budget");
            assertFalse(result.indexOf('�') >= 0, at + " U+FFFD appeared");
            assertEquals(result, new String(utf8(result), StandardCharsets.UTF_8), at + " not well-formed");
        }
        assertTrue(text.startsWith(head), where + " truncate is not a prefix");
        assertTrue(text.endsWith(tail), where + " tail is not a suffix");
        if (total <= n) {
            assertEquals(text, head, where + " truncate changed a text within budget");
            assertEquals(text, tail, where + " tail changed a text within budget");
        } else {
            int nextWidth = utf8(new String(Character.toChars(text.codePointAt(head.length())))).length;
            assertTrue(utf8(head).length + nextWidth > n, where + " truncate left budget unused");
            int prevWidth = utf8(new String(Character.toChars(text.codePointBefore(text.length() - tail.length()))))
                    .length;
            assertTrue(utf8(tail).length + prevWidth > n, where + " tail left budget unused");
        }
    }

    // ---------------------------------------------------------------- variants is a superset of the oracle

    @Test
    void variantsContainEveryOracleForm() {
        Random r = new Random(SEED_VARIANTS);
        for (int c = 0; c < 2000; c++) {
            String value = randomValue(r);
            Set<String> variants = new HashSet<>(ScriptOutputMasking.variants(List.of(value)));
            List<String> forms = List.copyOf(oracleForms(value));
            for (int k = 0; k < forms.size(); k++) {
                assertTrue(variants.contains(forms.get(k)),
                        "seed=" + SEED_VARIANTS + " case=" + c + " missing form#" + k + " " + describe(forms.get(k)));
            }
        }
    }

    /** Shape of a form for a failure message: length and character classes, never the value itself. */
    private static String describe(String form) {
        boolean nonAscii = form.chars().anyMatch(ch -> ch > 0x7e);
        return "(length=" + form.length() + " nonAscii=" + nonAscii + " escaped=" + form.contains("\\u") + ")";
    }

    // ---------------------------------------------------------------- regression cases found by the oracle

    /** Found by seed 20261129004 case 0: the default json.dumps output of a non-ASCII value was not masked. */
    @Test
    void regressionAsciiOnlyJsonEscapeOfANonAsciiValueIsMasked() {
        String value = "p" + "\u00e9" + "w" + Integer.toString(48_879, 16) + "\u4e2d" + "\uD835\uDC9C";
        String escaped = "p\\u00e9w" + Integer.toString(48_879, 16) + "\\u4e2d\\ud835\\udc9c";
        String out = ScriptOutputMasking.mask("{\"pw\": \"" + escaped + "\"}", List.of(value));
        assertEquals("{\"pw\": \"" + ScriptOutputMasking.REDACTED_PLACEHOLDER + "\"}", out);
    }

    /** Found by seed 20261129005 case 3: blank lines at the start of the output were dropped by the scrub pass. */
    @Test
    void regressionLeadingBlankLinesSurviveMasking() {
        String value = "q" + "7" + "x" + Integer.toString(4_660, 16);
        assertEquals("\n\n ok.", ScriptOutputMasking.mask("\n\n ok.", List.of(value)));
        assertEquals("\n" + ScriptOutputMasking.REDACTED_PLACEHOLDER + "\n",
                ScriptOutputMasking.mask("\n" + value + "\n", List.of(value)));
        ScriptOutputMasking.MaskedRunOutput run =
                ScriptOutputMasking.maskThenTruncate("\n\nline", "\nerr", false, false, List.of(value));
        assertEquals("\n\nline", run.maskedStdout());
        assertEquals("\nerr", run.maskedStderr());
    }

    /**
     * Found by seed 20261129001 case 516: the URL-safe unpadded Base64 of a value printed twice back to back contains
     * the unpadded Base64 of the value plus a newline across the joint; replacing that longer form first cut the second
     * copy and left five of its characters readable. Overlapping occurrences now become one placeholder.
     */
    @Test
    void regressionOverlappingFormsLeaveNoRemainder() {
        String value = ")" + "aus" + "\n";
        String once = Base64.getEncoder().withoutPadding().encodeToString(utf8(value));
        assertTrue((once + once).contains(Base64.getEncoder().withoutPadding().encodeToString(utf8(value + "\n"))));
        assertEquals(ScriptOutputMasking.REDACTED_PLACEHOLDER, ScriptOutputMasking.mask(once + once, List.of(value)));

        String left = "tango" + 4 + "x";
        String right = "x" + 4 + "juliet";
        String joined = "tango" + 4 + "x" + 4 + "juliet";
        assertEquals(". " + ScriptOutputMasking.REDACTED_PLACEHOLDER + " .",
                ScriptOutputMasking.mask(". " + joined + " .", List.of(left, right)));
        assertEquals(ScriptOutputMasking.REDACTED_PLACEHOLDER + ScriptOutputMasking.REDACTED_PLACEHOLDER,
                ScriptOutputMasking.mask(left + left, List.of(left)), "touching occurrences stay two placeholders");
    }

    // ---------------------------------------------------------------- observation (item 6), not a property

    @Test
    void aValueInsideThePlaceholderIsReplacedAgainAndTheMaskingTerminates() {
        String value = "R" + "E" + "D";
        String out = assertDoesNotThrow(() -> ScriptOutputMasking.mask("x " + value + " y", List.of(value)));
        // Observed: the first pass writes the placeholder, the second pass (after scrubSecrets) finds the value inside
        // it and replaces it once more; String.replace is not recursive, so it stops there.
        assertEquals("x [[REDACTED]ACTED] y", out);
    }
}
