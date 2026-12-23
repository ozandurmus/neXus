package com.securityexpert.nexus.ui2.service.label;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Pattern;

/**
 * The deterministic table lookup from name parts to labels (PO 2026-12-23). A name is split at every character that is not
 * a letter. A part counts when it equals a whole piece of the name; a piece that matches nothing is then split where lower
 * case turns into upper case. A part of {@link #INSIDE_A_PIECE_FROM} letters or more also counts at the start or the end of
 * a longer piece; a shorter part ({@code app}, {@code db}, {@code mf}, {@code dr}) only ever counts as a whole piece.
 *
 * <p>An ambiguous name gives no suggestion and says so: a part that two labels claim, or {@code inter} (internet or
 * intranet) when no label claims it.</p>
 */
final class LabelNameMatcher {

    static final int INSIDE_A_PIECE_FROM = 6;
    /** Pieces that could mean more than one label; reported as ambiguous unless a label claims them itself. */
    static final Set<String> CONFUSABLE = Set.of("inter");

    private static final Pattern NOT_A_LETTER = Pattern.compile("[^\\p{L}]+");
    private static final Pattern CASE_BOUNDARY = Pattern.compile("(?<=\\p{Ll})(?=\\p{Lu})|(?<=\\p{Lu})(?=\\p{Lu}\\p{Ll})");

    /** {@code hits}: label id to the name part that led to it (the first one). {@code ambiguous}: parts that gave nothing. */
    record Result(Map<String, String> hits, Set<String> ambiguous) {
    }

    private final Map<String, List<String>> labelsByPart = new LinkedHashMap<>();

    LabelNameMatcher(Map<String, List<String>> partsByLabel) {
        partsByLabel.forEach((labelId, parts) -> parts.forEach(part ->
                labelsByPart.computeIfAbsent(part, key -> new ArrayList<>()).add(labelId)));
    }

    Result match(String name) {
        Map<String, String> hits = new LinkedHashMap<>();
        Set<String> ambiguous = new TreeSet<>();
        if (name == null) {
            return new Result(hits, ambiguous);
        }
        // Turkish dotted capital I would otherwise lower-case to two characters.
        for (String piece : NOT_A_LETTER.split(name.replace('İ', 'I'))) {
            if (piece.isEmpty() || take(piece, hits, ambiguous)) {
                continue;
            }
            String[] smaller = CASE_BOUNDARY.split(piece);
            if (smaller.length > 1) {
                for (String sub : smaller) {
                    take(sub, hits, ambiguous);
                }
            }
        }
        return new Result(hits, ambiguous);
    }

    /** True when the piece said something: a label, or that it is ambiguous. */
    private boolean take(String piece, Map<String, String> hits, Set<String> ambiguous) {
        String lower = piece.toLowerCase(Locale.ROOT);
        boolean said = false;
        for (Map.Entry<String, List<String>> entry : labelsByPart.entrySet()) {
            String part = entry.getKey();
            boolean matches = lower.equals(part) || part.length() >= INSIDE_A_PIECE_FROM && lower.length() > part.length()
                    && (lower.startsWith(part) || lower.endsWith(part));
            if (!matches) {
                continue;
            }
            said = true;
            if (entry.getValue().size() > 1) {
                ambiguous.add(part);
            } else {
                hits.putIfAbsent(entry.getValue().get(0), part);
            }
        }
        if (!said && CONFUSABLE.contains(lower)) {
            ambiguous.add(lower);
            return true;
        }
        return said;
    }
}
