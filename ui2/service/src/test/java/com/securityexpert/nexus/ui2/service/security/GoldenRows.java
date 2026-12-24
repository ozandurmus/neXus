package com.securityexpert.nexus.ui2.service.security;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.regex.Pattern;

/**
 * Compares a decision-table golden file with the transcript as sorted distinct rows. The golden files are merged with
 * {@code merge=union} (.gitattributes), so their row order carries no meaning: what fails is a doubled, a missing or an
 * extra row, each named. The files carry no counts; {@link #assertCounts} checks them from the rows.
 */
final class GoldenRows {

    /**
     * The counts the header carried before G2795. A branch recorded before then union-merges its counted header line beside
     * the plain one; both read as the same title. The next recording removes the line.
     */
    private static final Pattern LEGACY_COUNTS = Pattern.compile("; kinds=\\d+ routes=\\d+ rows=\\d+$");
    /** Rows named per problem kind before the rest is only counted. */
    private static final int NAMED = 20;

    private GoldenRows() {
    }

    /** Every line that is not a {@code #} header line, in file order. */
    static List<String> rows(String text) {
        return text.lines().filter(line -> !line.startsWith("#")).toList();
    }

    static Set<String> header(String text) {
        var header = new TreeSet<String>();
        text.lines().filter(line -> line.startsWith("#"))
                .forEach(line -> header.add(LEGACY_COUNTS.matcher(line).replaceFirst("")));
        return header;
    }

    /** The route label of one decision row ({@code kind | METHOD path | verdict...}). */
    static String routeOf(String row) {
        return row.split(" \\| ", 3)[1];
    }

    /** One line per problem: rows doubled in the golden file, decided but not in it, or in it but not decided. */
    static List<String> problems(String golden, String actual) {
        var seen = new TreeSet<String>();
        var doubled = new TreeSet<String>();
        for (String row : rows(golden)) {
            if (!seen.add(row)) doubled.add(row);
        }
        var decided = new TreeSet<>(rows(actual));
        var missing = new TreeSet<>(decided);
        missing.removeAll(seen);
        var extra = new TreeSet<>(seen);
        extra.removeAll(decided);
        var problems = new ArrayList<String>();
        name(problems, "duplicate row (twice or more in the golden file)", doubled);
        name(problems, "missing row (decided, not in the golden file)", missing);
        name(problems, "extra row (in the golden file, not decided)", extra);
        return problems;
    }

    private static void name(List<String> problems, String what, Collection<String> rows) {
        rows.stream().limit(NAMED).forEach(row -> problems.add(what + ": " + row));
        if (rows.size() > NAMED) problems.add(what + ": +" + (rows.size() - NAMED) + " more");
    }

    static void assertSame(String golden, String actual, String file) {
        List<String> problems = problems(golden, actual);
        assertEquals(List.of(), problems, file + ":\n" + String.join("\n", problems) + "\n");
        assertEquals(header(actual), header(golden), file + " header");
    }

    /** Every route has exactly {@code kinds} rows, and the file holds no other route. */
    static void assertCounts(String golden, List<String> routes, int kinds, String file) {
        Map<String, Integer> expected = new TreeMap<>();
        for (String route : routes) expected.merge(route, kinds, Integer::sum);
        Map<String, Integer> found = new LinkedHashMap<>();
        for (String row : rows(golden)) found.merge(routeOf(row), 1, Integer::sum);
        assertEquals(expected, new TreeMap<>(found), file + ": rows per route (one per session kind)");
        assertEquals(routes.size() * kinds, rows(golden).size(), file + ": total rows");
    }
}
