package com.securityexpert.nexus.ui2.policy;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.List;

/**
 * Canonical form and hash of one scope's item list (contract 3.2). Items are ordered by {@code type} and then
 * {@code name} in code point order; the JSON has a fixed key order and no whitespace; the hash is the SHA-256 (hex) of
 * its UTF-8 bytes, never of raw XML. The same text is what a chunk generation stores.
 */
public final class PanScopeInventory {
    private PanScopeInventory() {}

    /** The opaque scope reference of Shared. */
    public static String sharedRef(String sourceId) { return PolicySnapshot.ref(sourceId, "shared"); }

    /** Code point order (not UTF-16 code unit order). */
    public static int compareCodePoints(String a, String b) {
        return java.util.Arrays.compare(a.codePoints().toArray(), b.codePoints().toArray());
    }

    public static final Comparator<PanScopeItem> CANONICAL = Comparator
            .<PanScopeItem, String>comparing(PanScopeItem::type, PanScopeInventory::compareCodePoints)
            .thenComparing(PanScopeItem::name, PanScopeInventory::compareCodePoints);

    public static List<PanScopeItem> canonical(List<PanScopeItem> items) {
        List<PanScopeItem> sorted = new ArrayList<>(items);
        sorted.sort(CANONICAL);
        return List.copyOf(sorted);
    }

    /** JSON array of the items in the order given (callers pass {@link #canonical}). */
    public static String json(List<PanScopeItem> items) {
        StringBuilder out = new StringBuilder(items.size() * 96 + 2).append('[');
        boolean first = true;
        for (PanScopeItem item : items) {
            if (!first) out.append(',');
            first = false;
            out.append("{\"id\":"); string(out, item.id());
            out.append(",\"name\":"); string(out, item.name());
            out.append(",\"type\":"); string(out, item.type());
            out.append(",\"family\":"); string(out, item.family());
            out.append(",\"members\":"); strings(out, item.members());
            out.append(",\"values\":"); strings(out, item.values());
            out.append(",\"status\":"); string(out, item.status());
            out.append(",\"schedule\":");
            schedule(out, item.schedule());
            out.append('}');
        }
        return out.append(']').toString();
    }

    public static String hash(List<PanScopeItem> items) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                    .digest(json(canonical(items)).getBytes(StandardCharsets.UTF_8)));
        } catch (java.security.NoSuchAlgorithmException impossible) { throw new IllegalStateException(impossible); }
    }

    private static void schedule(StringBuilder out, PolicySchedule schedule) {
        if (schedule == null) { out.append("null"); return; }
        out.append("{\"kind\":"); string(out, schedule.kind());
        out.append(",\"start\":"); string(out, schedule.start());
        out.append(",\"end\":"); string(out, schedule.end());
        out.append(",\"windows\":[");
        boolean first = true;
        for (PolicySchedule.Window window : schedule.windows()) {
            if (!first) out.append(',');
            first = false;
            out.append("{\"days\":"); ints(out, window.days());
            out.append(",\"monthDays\":"); ints(out, window.monthDays());
            out.append(",\"start\":"); string(out, window.start());
            out.append(",\"end\":"); string(out, window.end());
            out.append(",\"months\":"); ints(out, window.months());
            out.append('}');
        }
        // An unknown zone is hashed in the form every stored inventory was hashed in before zones were read ("UTC", not known), so the
        // first collection after that change does not read as a change of every schedule.
        out.append("],\"timezone\":"); string(out, schedule.timezoneKnown() ? schedule.timezone() : "UTC");
        out.append(",\"timezoneKnown\":").append(schedule.timezoneKnown()).append('}');
    }

    private static void strings(StringBuilder out, List<String> values) {
        out.append('[');
        for (int i = 0; i < values.size(); i++) {
            if (i > 0) out.append(',');
            string(out, values.get(i));
        }
        out.append(']');
    }

    private static void ints(StringBuilder out, List<Integer> values) {
        out.append('[');
        for (int i = 0; i < values.size(); i++) {
            if (i > 0) out.append(',');
            out.append(values.get(i));
        }
        out.append(']');
    }

    private static void string(StringBuilder out, String value) {
        if (value == null) { out.append("null"); return; }
        out.append('"');
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            switch (c) {
                case '"' -> out.append("\\\"");
                case '\\' -> out.append("\\\\");
                case '\n' -> out.append("\\n");
                case '\r' -> out.append("\\r");
                case '\t' -> out.append("\\t");
                default -> {
                    if (c < 0x20) out.append(String.format("\\u%04x", (int) c));
                    else out.append(c);
                }
            }
        }
        out.append('"');
    }
}
