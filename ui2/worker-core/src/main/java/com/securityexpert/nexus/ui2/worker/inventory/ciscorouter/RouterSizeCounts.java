package com.securityexpert.nexus.ui2.worker.inventory.ciscorouter;

import java.util.List;
import java.util.Optional;
import java.util.regex.Pattern;

import com.securityexpert.nexus.ui2.jobs.diagnostic.RouterCommandTrial.Row;

/**
 * The counts of the size rows (contract section 5): routes of XR6, XR7 (the sum of all tables) and IO5, tables of XR7 and
 * IO3. Anything that is not the expected layout is unreadable (empty), so the guarded route row is not sent. Pure function.
 */
public final class RouterSizeCounts {
    private RouterSizeCounts() {}

    /** {@code routes} is null for IO3, {@code tables} is null for XR6 and IO5. */
    public record Counts(Long routes, Long tables) {}

    private static final Pattern NUMBER = Pattern.compile("\\d{1,12}");
    private static final Pattern VRF_HEADER = Pattern.compile("^\\s*Name\\s+Default RD\\s+.*Interfaces\\s*$");

    public static Optional<Counts> of(Row row, List<String> lines) {
        return switch (row) {
            case XR6 -> summaries(lines, 1).filter(s -> s.tables() == 1).map(s -> new Counts(s.routes(), null));
            case IO5 -> summaries(lines, 2).filter(s -> s.tables() == 1).map(s -> new Counts(s.routes(), null));
            case XR7 -> summaries(lines, 1).map(s -> new Counts(s.routes(), s.tables()));
            case IO3 -> vrfTables(lines).map(tables -> new Counts(null, tables));
            default -> Optional.empty();
        };
    }

    /** The same counts as a parsed answer, for the comparison with the parsed routes. */
    public static RouterAnswer<Counts> answer(Row row, String text) {
        return RouterText.read(text, null, lines -> of(row, lines)
                .map(counts -> RouterAnswer.read(counts, lines.size(), 0))
                .orElseGet(() -> RouterAnswer.notReadable(lines.size())));
    }

    private record Summary(long routes, long tables) {}

    /**
     * Every {@code Route Source} table has exactly one {@code Total} line of numbers only; the routes are its first
     * {@code columns} numbers (IOS XR: Routes; IOS: Networks and Subnets).
     */
    private static Optional<Summary> summaries(List<String> lines, int columns) {
        long headers = 0;
        long totals = 0;
        long routes = 0;
        boolean open = false;
        for (String line : lines) {
            String text = line.strip();
            if (text.startsWith("Route Source")) {
                if (open) return Optional.empty();
                open = true;
                headers++;
                continue;
            }
            String[] words = text.split("\\s+");
            if (!words[0].equals("Total")) continue;
            if (!open || words.length < columns + 1) return Optional.empty();
            for (int i = 1; i < words.length; i++) {
                if (!NUMBER.matcher(words[i]).matches()) return Optional.empty();
            }
            for (int i = 1; i <= columns; i++) routes += Long.parseLong(words[i]);
            totals++;
            open = false;
        }
        return headers > 0 && headers == totals ? Optional.of(new Summary(routes, totals)) : Optional.empty();
    }

    /**
     * {@code show vrf}: under the header, one line per table indented by one to four spaces; deeper lines continue one
     * (more interfaces). A line that starts at the margin is not this layout.
     */
    private static Optional<Long> vrfTables(List<String> lines) {
        boolean header = false;
        long tables = 0;
        for (String line : lines) {
            if (line.isBlank()) continue;
            if (!header) {
                header = VRF_HEADER.matcher(line).matches();
                continue;
            }
            int indent = 0;
            while (indent < line.length() && line.charAt(indent) == ' ') indent++;
            if (indent == 0) return Optional.empty();
            if (indent <= 4) tables++;
        }
        return header ? Optional.of(tables) : Optional.empty();
    }
}
