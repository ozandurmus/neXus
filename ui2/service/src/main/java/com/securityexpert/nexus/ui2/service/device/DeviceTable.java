package com.securityexpert.nexus.ui2.service.device;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.function.Supplier;

/**
 * One table of one kind of fact on a Generic Device page. A table with no read time was not read: it has no total and no
 * rows, so it can never be taken for an empty one. Rows are built only when they are shown or searched, and already in the
 * viewer's form (masked for the replay viewer), so the text filter can only match what the viewer sees.
 *
 * @param readAt       the age of the evidence: the oldest read among the classes the table shows; null is not read
 * @param note         what a reader must know beside the rows (a class not read this run, an unconfirmed empty answer)
 * @param childColumns the columns of the rows that open under a row ({@code children}); empty when rows do not open
 */
record DeviceTable(String key, String title, List<Column> columns, List<Column> childColumns, Instant readAt, int skipped,
        String note, List<Supplier<Map<String, Object>>> rows, boolean applicable) {

    record Column(String key, String label) {}

    static Column col(String key, String label) {
        return new Column(key, label);
    }

    static DeviceTable of(String key, String title, List<Column> columns, Instant readAt, int skipped, String note,
            List<Supplier<Map<String, Object>>> rows) {
        return new DeviceTable(key, title, columns, List.of(), readAt, skipped, note, rows, true);
    }

    static DeviceTable notRead(String key, String title, List<Column> columns, String note) {
        return of(key, title, columns, null, 0, note, List.of());
    }

    /** The thing the table lists does not exist on the device: {@code note} says so, and there is no total. */
    static DeviceTable notApplicable(String key, String title, List<Column> columns, Instant readAt, String note) {
        return new DeviceTable(key, title, columns, List.of(), readAt, 0, note, List.of(), false);
    }

    /** A row in column order; values are pairs of column key and value. */
    static Map<String, Object> row(Object... pairs) {
        Map<String, Object> row = new LinkedHashMap<>();
        for (int i = 0; i < pairs.length; i += 2) {
            row.put((String) pairs[i], pairs[i + 1]);
        }
        return row;
    }

    /** One page of the rows that match {@code filter} (a case-insensitive part of any shown value; blank matches all). */
    Map<String, Object> page(String filter, int offset, int limit) {
        Map<String, Object> view = new LinkedHashMap<>();
        view.put("key", key);
        view.put("title", title);
        view.put("state", !applicable ? "NOT_APPLICABLE" : readAt == null ? "NOT_READ" : "READ");
        view.put("read_at", readAt == null ? null : readAt.toString());
        view.put("skipped", skipped);
        view.put("note", note);
        view.put("columns", columnViews(columns));
        view.put("child_columns", columnViews(childColumns));
        String needle = filter == null ? "" : filter.strip().toLowerCase(Locale.ROOT);
        List<Map<String, Object>> shown = new ArrayList<>();
        int matched;
        if (needle.isEmpty()) {
            matched = rows.size();
            for (int i = offset; i < matched && shown.size() < limit; i++) shown.add(rows.get(i).get());
        } else {
            matched = 0;
            for (Supplier<Map<String, Object>> supplier : rows) {
                Map<String, Object> row = supplier.get();
                if (!matches(row, needle)) continue;
                if (matched >= offset && shown.size() < limit) shown.add(row);
                matched++;
            }
        }
        view.put("total", readAt == null || !applicable ? null : rows.size());
        view.put("matched", readAt == null || !applicable ? null : matched);
        view.put("offset", offset);
        view.put("rows", shown);
        return view;
    }

    private static List<Map<String, String>> columnViews(List<Column> columns) {
        return columns.stream().map(c -> Map.of("key", c.key(), "label", c.label())).toList();
    }

    private static boolean matches(Object value, String needle) {
        if (value == null) return false;
        if (value instanceof Map<?, ?> map) return map.values().stream().anyMatch(v -> matches(v, needle));
        if (value instanceof List<?> list) return list.stream().anyMatch(v -> matches(v, needle));
        return value.toString().toLowerCase(Locale.ROOT).contains(needle);
    }
}
