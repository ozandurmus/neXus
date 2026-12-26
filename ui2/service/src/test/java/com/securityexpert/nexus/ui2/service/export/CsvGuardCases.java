package com.securityexpert.nexus.ui2.service.export;

import java.util.ArrayList;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;

/**
 * Shared generator, independent rule and reader for the CSV formula-guard parity tests. Test sources only.
 *
 * <p>Producers of delimited text in {@code ui2/service/src/main} (audited 2026-11-29) and the cell writer each uses:
 * <ul>
 *   <li>Operations job export, {@code GET /api/v2/jobs/export.csv}: {@code audit.JobLogQueryService.toCsv} ->
 *       {@code JobLogQueryService.csvCell} (quotes only when needed).</li>
 *   <li>Policy hygiene export, {@code .../hygiene.csv}: {@code policy.PolicyQueryService.hygieneCsv} ->
 *       {@code PolicyQueryService.csvCell} (every field quoted).</li>
 *   <li>Policy insight list export, {@code .../insights.csv}: {@code policy.PolicyQueryService.insightsCsv} ->
 *       {@code PolicyQueryService.csvCell} (the same writer as the hygiene export).</li>
 *   <li>Policy risky rules export, {@code .../risky-rules.csv}: {@code policy.PolicyRiskyRules.csv} ->
 *       {@code PolicyQueryService.csvCell} (the same writer as the hygiene export).</li>
 *   <li>Policy rule decisions export, {@code .../rule-decisions.csv}: {@code policy.PolicyRuleDecisions.csv} ->
 *       {@code PolicyQueryService.csvCell} (the same writer as the hygiene export).</li>
 *   <li>Policy download of all policies, {@code /api/v2/policy/export.zip}: the rules CSV renderer plus {@code policy.PolicyExportZip}'s
 *       index -> {@code PolicyQueryService.csvCell}.</li>
 *   <li>Policy changes export, {@code /api/v2/policy/changes.csv}: {@code policy.PolicyChangesService.csv} ->
 *       {@code PolicyChangesService.csvCell} (every field quoted).</li>
 *   <li>Reports (every template, including the zone matrix evidence report and its blocks appendix, which pass
 *       text unchanged to the renderer): {@code report.CsvReportRenderer.render} -> {@code CsvReportRenderer.cell}
 *       (every field quoted).</li>
 *   <li>Not a producer: packet analysis table export (packet-analysis module, outside the service sources),
 *       lifecycle catalog and offline analysis CSV readers (parsers, they write nothing), the sanitizer controller
 *       (delegates to the sanitizer module).</li>
 * </ul>
 *
 * <p>The independent rule (written without the production regular expressions): a cell needs the single-quote
 * prefix when it starts with TAB, CR or LF, or when, after skipping leading ASCII whitespace and ISO control
 * characters, its first character is {@code =}, {@code +}, {@code -} or {@code @}. No-break space and U+FEFF are
 * neither whitespace nor control characters for the repository convention and are generated as observations.
 */
public final class CsvGuardCases {

    /** Prefix classes; each is generated at least {@link #MIN_PER_CLASS} times. */
    public enum PrefixClass { NONE, SPACE, TAB, CR, LF, OTHER_CONTROL, DEL, NBSP, BOM, COMBINATION }

    public enum Body { WORD, DDE, COMMA_QUOTE, EMBEDDED_BREAKS, EMPTY }

    /** One generated cell: the text (never null here), the classes it was built from. */
    public record Case(String text, PrefixClass prefix, char formula, Body body) { }

    public static final int COUNT = 2_000;
    public static final int MIN_PER_CLASS = 50;
    public static final char[] FORMULA_CHARS = {'=', '+', '-', '@', 'x'};
    private static final String DDE = "cmd|' /C calc'!A0";

    private CsvGuardCases() { }

    /** Tiny deterministic generator (splitmix64). */
    private static final class Rng {
        private long state;
        Rng(long seed) { state = seed; }
        int next(int bound) {
            state += 0x9E3779B97F4A7C15L;
            long z = state;
            z = (z ^ (z >>> 30)) * 0xBF58476D1CE4E5B9L;
            z = (z ^ (z >>> 27)) * 0x94D049BB133111EBL;
            z ^= z >>> 31;
            return (int) Long.remainderUnsigned(z, bound);
        }
    }

    private static String singlePrefix(PrefixClass cls, Rng rng) {
        return switch (cls) {
            case NONE -> "";
            case SPACE -> " ";
            case TAB -> "\t";
            case CR -> "\r";
            case LF -> "\n";
            case OTHER_CONTROL -> {
                int c = rng.next(29); // NUL..US without TAB, LF, CR
                int code = c;
                if (code >= 9) code += 1;   // skip TAB (9)
                if (code >= 10) code += 1;  // skip LF (10)
                if (code >= 13) code += 1;  // skip CR (13)
                yield String.valueOf((char) code);
            }
            case DEL -> "\u007f";
            case NBSP -> " ";
            case BOM -> "﻿";
            case COMBINATION -> throw new IllegalStateException();
        };
    }

    private static String prefixOf(PrefixClass cls, Rng rng) {
        if (cls != PrefixClass.COMBINATION) return singlePrefix(cls, rng);
        PrefixClass[] singles = {PrefixClass.SPACE, PrefixClass.TAB, PrefixClass.CR, PrefixClass.LF,
                PrefixClass.OTHER_CONTROL, PrefixClass.DEL, PrefixClass.NBSP, PrefixClass.BOM};
        return singlePrefix(singles[rng.next(singles.length)], rng) + singlePrefix(singles[rng.next(singles.length)], rng);
    }

    private static String bodyOf(Body body) {
        return switch (body) {
            case WORD -> "report";
            case DDE -> DDE;
            case COMMA_QUOTE -> "a,b \"quoted\" c";
            case EMBEDDED_BREAKS -> "line one\r\nline two\nthree\rfour";
            case EMPTY -> "";
        };
    }

    /** {@code count} cells for {@code seed}; classes rotate so every class is hit, details are drawn from the seed. */
    public static List<Case> generate(long seed, int count) {
        Rng rng = new Rng(seed);
        PrefixClass[] prefixes = PrefixClass.values();
        Body[] bodies = Body.values();
        List<Case> out = new ArrayList<>(count);
        for (int i = 0; i < count; i++) {
            PrefixClass prefix = prefixes[i % prefixes.length];
            char formula = FORMULA_CHARS[rng.next(FORMULA_CHARS.length)];
            Body body = bodies[rng.next(bodies.length)];
            out.add(new Case(prefixOf(prefix, rng) + formula + bodyOf(body), prefix, formula, body));
        }
        return out;
    }

    /** Hand-written cells added to every run; {@code null} is a null cell. */
    public static List<String> fixedCells() {
        List<String> cells = new ArrayList<>();
        cells.add(null);
        cells.add("");
        cells.add("plain text");
        cells.add("a=b");
        cells.add("x,=y");
        cells.add("report - final");
        cells.add("12");
        cells.add("-12");
        cells.add("+12");
        cells.add(" ");
        cells.add("\t");
        cells.add("\n");
        cells.add("\t\t");
        cells.add("\u0001");
        cells.add("=HYPERLINK(\"http://192.0.2.1/x\")");
        cells.add("\n=HYPERLINK(\"http://192.0.2.1/x\")");
        cells.add("\u0001=HYPERLINK(\"http://192.0.2.1/x\")");
        cells.add("\tplain");
        cells.add("\nplain");
        cells.add("\rplain");
        cells.add(" \t \n @SUM(A1:A9)");
        return cells;
    }

    // ---- independent rule -------------------------------------------------------------------------------------

    private static boolean skippable(char c) {
        return c == ' ' || c == '\t' || c == '\n' || c == '\u000b' || c == '\f' || c == '\r' || Character.isISOControl(c);
    }

    /** Does the repository convention demand the single-quote prefix for this cell text. */
    public static boolean needsGuard(String text) {
        if (text == null || text.isEmpty()) return false;
        char first = text.charAt(0);
        if (first == '\t' || first == '\r' || first == '\n') return true;
        int i = 0;
        while (i < text.length() && skippable(text.charAt(i))) i++;
        if (i >= text.length()) return false;
        char c = text.charAt(i);
        return c == '=' || c == '+' || c == '-' || c == '@';
    }

    /** The decoded value the written field must carry: the input, one quote in front when guarded, "" for null. */
    public static String expectedDecoded(String text) {
        if (text == null) return "";
        return needsGuard(text) ? "'" + text : text;
    }

    // ---- reader -----------------------------------------------------------------------------------------------

    /** Decodes exactly one RFC 4180 field (the whole string); throws when the string is not one well-formed field. */
    public static String readField(String field) {
        if (field.isEmpty() || field.charAt(0) != '"') {
            for (int i = 0; i < field.length(); i++) {
                char c = field.charAt(i);
                if (c == ',' || c == '"' || c == '\r' || c == '\n') throw new IllegalArgumentException("unquoted field holds a delimiter");
            }
            return field;
        }
        StringBuilder out = new StringBuilder();
        int i = 1;
        while (i < field.length()) {
            char c = field.charAt(i);
            if (c == '"') {
                if (i + 1 < field.length() && field.charAt(i + 1) == '"') { out.append('"'); i += 2; continue; }
                if (i + 1 == field.length()) return out.toString();
                throw new IllegalArgumentException("text after the closing quote");
            }
            out.append(c);
            i++;
        }
        throw new IllegalArgumentException("unterminated quoted field");
    }

    /** Parses a whole CSV text (CRLF records, RFC 4180 quoting) into records of decoded fields. */
    public static List<List<String>> readRecords(String csv) {
        List<List<String>> records = new ArrayList<>();
        List<String> record = new ArrayList<>();
        StringBuilder field = new StringBuilder();
        boolean quoted = false;
        boolean any = false;
        for (int i = 0; i < csv.length(); i++) {
            char c = csv.charAt(i);
            if (quoted) {
                if (c == '"') {
                    if (i + 1 < csv.length() && csv.charAt(i + 1) == '"') { field.append('"'); i++; } else quoted = false;
                } else field.append(c);
            } else if (c == '"' && field.length() == 0) {
                quoted = true; any = true;
            } else if (c == ',') {
                record.add(field.toString()); field.setLength(0); any = true;
            } else if (c == '\r' && i + 1 < csv.length() && csv.charAt(i + 1) == '\n') {
                record.add(field.toString()); field.setLength(0); records.add(record); record = new ArrayList<>(); any = false; i++;
            } else { field.append(c); any = true; }
        }
        if (quoted) throw new IllegalArgumentException("unterminated quoted field");
        if (any) { record.add(field.toString()); records.add(record); }
        return records;
    }

    /** Printable form of a cell: control characters and non-ASCII as escapes. */
    public static String show(String text) {
        if (text == null) return "<null>";
        StringBuilder sb = new StringBuilder("[");
        for (char c : text.toCharArray()) {
            if (c >= 0x20 && c < 0x7f && c != '\\') sb.append(c);
            else sb.append(String.format("\\u%04x", (int) c));
        }
        return sb.append(']').toString();
    }

    // ---- assertions -------------------------------------------------------------------------------------------

    public record Check(long seed, int cells, Map<PrefixClass, Integer> perPrefix, Map<Character, Integer> perFormula, int guarded) { }

    /**
     * Drives one writer through every generated and fixed cell. {@code alwaysQuoted} states the writer's documented
     * quoting: true when every field is quoted, false when a field is quoted only if it needs it.
     *
     * @throws AssertionError naming the writer, the seed and the offending cell
     */
    public static Check verify(String writerName, long seed, Function<String, String> writer, boolean alwaysQuoted) {
        List<Case> cases = generate(seed, COUNT);
        Map<PrefixClass, Integer> perPrefix = new EnumMap<>(PrefixClass.class);
        Map<Character, Integer> perFormula = new java.util.TreeMap<>();
        List<String> texts = new ArrayList<>();
        for (Case c : cases) {
            texts.add(c.text());
            perPrefix.merge(c.prefix(), 1, Integer::sum);
            perFormula.merge(c.formula(), 1, Integer::sum);
        }
        texts.addAll(fixedCells());
        int guarded = 0;
        for (String text : texts) {
            String field = writer.apply(text);
            String where = writerName + " seed=" + seed + " cell=" + show(text) + " field=" + show(field);
            String decoded;
            try {
                decoded = readField(field);
            } catch (IllegalArgumentException malformed) {
                throw new AssertionError(where + " not one RFC 4180 field: " + malformed.getMessage());
            }
            if (!expectedDecoded(text).equals(decoded)) {
                throw new AssertionError(where + " expected decoded " + show(expectedDecoded(text)) + " but read " + show(decoded));
            }
            boolean mustQuote = decoded.contains(",") || decoded.contains("\"") || decoded.contains("\n") || decoded.contains("\r");
            boolean quoted = field.startsWith("\"");
            if (alwaysQuoted ? !(quoted && field.length() >= 2) : quoted != mustQuote) {
                throw new AssertionError(where + " quoting changed (alwaysQuoted=" + alwaysQuoted + ")");
            }
            if (needsGuard(text)) guarded++;
        }
        return new Check(seed, texts.size(), perPrefix, perFormula, guarded);
    }

    /** The generator is non-vacuous: every prefix class and every formula character is hit at least 50 times. */
    public static void assertCoverage(Check check) {
        for (PrefixClass cls : PrefixClass.values()) {
            int n = check.perPrefix().getOrDefault(cls, 0);
            if (n < MIN_PER_CLASS) throw new AssertionError("seed=" + check.seed() + " prefix class " + cls + " generated " + n + " times");
        }
        for (char f : FORMULA_CHARS) {
            int n = check.perFormula().getOrDefault(f, 0);
            if (n < MIN_PER_CLASS) throw new AssertionError("seed=" + check.seed() + " formula character " + f + " generated " + n + " times");
        }
        if (check.guarded() < MIN_PER_CLASS) throw new AssertionError("seed=" + check.seed() + " too few guarded cells: " + check.guarded());
    }

    /** Observation the tests pin: what each writer does with a plain negative number today. */
    public static String negativeNumberDecoded(Function<String, String> writer) {
        return readField(writer.apply("-12"));
    }
}
