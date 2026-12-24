package com.securityexpert.nexus.ui2.worker.inventory.nxos;

import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;

/**
 * The text rules of one NX-OS answer (contract SWITCH_AND_ACI_REGULAR_READ_CONTRACT_2026_12_24 sections 5.1 and 5.2),
 * shared by the parsers and the measurement job.
 */
public final class NxosAnswerText {
    private NxosAnswerText() {}

    /** The in-memory bound of one answer. */
    public static final int MAX_CHARS = 16 * 1024 * 1024;

    private static final List<String> SECRET_TERMS = List.of("auth", "key", "pass", "secret");
    private static final Pattern ERROR_LINE = Pattern.compile("(?i)^(%|error\\b|invalid\\b|syntax error|cmd exec error|"
            + "permission denied|not authorized)");

    /** Whether the first line has the shape of a CLI error. */
    public static boolean errorShaped(String body) {
        if (body.isEmpty()) return false;
        int nl = body.indexOf('\n');
        String first = (nl < 0 ? body : body.substring(0, nl)).strip();
        return ERROR_LINE.matcher(first).lookingAt();
    }

    /**
     * The rejoin of a line the terminal broke at its width: the line breaks are removed, nothing is repaired. A raw line
     * break is not legal inside a JSON string and has no meaning outside one.
     */
    public static String joinLines(String body) {
        return body.replace("\r", "").replace("\n", "");
    }

    static boolean secretShaped(String text) {
        String lower = text.toLowerCase(Locale.ROOT);
        return SECRET_TERMS.stream().anyMatch(lower::contains);
    }
}
