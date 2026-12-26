package com.securityexpert.nexus.ui2.worker.inventory.ciscorouter;

import java.util.ArrayList;
import java.util.List;
import java.util.function.Function;
import java.util.regex.Pattern;

/**
 * The text rules of one IOS XR or IOS answer (ROUTER_READ_COMMANDS_CONTRACT_2026_12_26.md), shared by the parsers. The
 * pager can take the indentation of the line that follows it, so no parser may depend on indentation.
 */
public final class RouterText {
    private RouterText() {}

    /** The in-memory bound of one answer (contract section 5). */
    static final int MAX_CHARS = 16 * 1024 * 1024;

    private static final Pattern SECRET = Pattern.compile(
            "(?i)\\b(password|passwd|secret|community|key-string|pre-shared|preshared|passphrase)\\b"
                    + "|-----BEGIN|\\bkey\\s+[0-9]\\s+\\S|\\$[0-9]\\$");
    /** The time line IOS XR prints above every answer. */
    private static final Pattern DATE_LINE = Pattern.compile(
            "(Mon|Tue|Wed|Thu|Fri|Sat|Sun) [A-Z][a-z]{2} +\\d{1,2} \\d{1,2}:\\d{2}:\\d{2}(\\.\\d+)? [A-Za-z+\\-0-9]{1,6}");
    private static final Pattern PROMPT_ECHO = Pattern.compile("(\\S+#\\s*)?show .*");
    private static final Pattern CONTROL = Pattern.compile("[\\p{Cntrl}&&[^\t]]");
    private static final String PAGER = "--More--";

    /** Whether a line has the shape of a secret; such an answer is not read. */
    public static boolean secretShaped(String line) {
        return SECRET.matcher(line).find();
    }

    /** The data lines, indentation kept: no blank line, pager rest, date line or (wrapped) echo of the command. */
    static List<String> lines(String text) {
        List<String> lines = new ArrayList<>();
        text.lines().forEach(raw -> {
            String line = CONTROL.matcher(raw.replace(PAGER, "")).replaceAll("").replace('\t', ' ').stripTrailing();
            String bare = line.strip();
            if (bare.isEmpty() || DATE_LINE.matcher(bare).matches() || echo(bare)) return;
            lines.add(line);
        });
        return lines;
    }

    /** A wrapped echo is scrolled sideways by the terminal and marked with {@code $}. */
    private static boolean echo(String line) {
        return PROMPT_ECHO.matcher(line).matches()
                || (line.indexOf('$') >= 0 && (line.contains("show ") || line.contains("route ")));
    }

    /**
     * The common frame: no text or no data line is EMPTY; over the bound, secret-shaped or refused by the router (a {@code %}
     * line other than {@code allowed}) is NOT_READABLE.
     */
    static <T> RouterAnswer<T> read(String text, String allowed, Function<List<String>, RouterAnswer<T>> parser) {
        if (text == null || text.isBlank()) return RouterAnswer.empty(0);
        if (text.length() > MAX_CHARS) return RouterAnswer.notReadable(0);
        List<String> lines = lines(text);
        if (lines.isEmpty()) return RouterAnswer.empty(0);
        for (String line : lines) {
            String bare = line.strip();
            if (secretShaped(bare) || (bare.startsWith("%") && !bare.equals(allowed))) {
                return RouterAnswer.notReadable(lines.size());
            }
        }
        return parser.apply(lines);
    }
}
