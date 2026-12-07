package com.securityexpert.nexus.ui2.service.logdetect;

import java.math.BigDecimal;
import java.math.RoundingMode;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * The figures of a labelled review sample (LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md section 6.2 items 5 and 6) as a pure function
 * of explicit inputs: the sample's items, the labels given and the labellers in a fixed order. No clock, no store.
 *
 * <p>Precision proxy = (ACTIONABLE + INFORMATIVE) / (labelled - CANNOT_TELL); a denominator of 0 is {@code UNKNOWN}, never 0 or
 * 100 %. The actionable share per severity is ACTIONABLE / (labelled - CANNOT_TELL) over the items of that severity. Agreement is
 * the share of items both labellers labelled that got the same word. "Together" pools the labels of both labellers, each label
 * counted once. The figures are over the stratified sample as drawn (40 top decile, 40 uniform, 20 bottom half); they are not
 * weighted back to the pool. The item 6 targets are PROVISIONAL: CRITICAL at least 90 % ACTIONABLE, ATTENTION at least 60 %
 * ACTIONABLE or INFORMATIVE, each {@code MET}, {@code NOT_MET} or {@code NOT_EVALUABLE} (fewer than two labellers, no item of
 * that severity, or no readable label there).</p>
 */
public final class ReviewSampleResult {
    public static final List<String> LABELS = List.of("ACTIONABLE", "INFORMATIVE", "NOISE", "CANNOT_TELL");
    public static final List<String> SEVERITIES = List.of("CRITICAL", "ATTENTION", "INFO", "UNKNOWN");
    public static final String MET = "MET";
    public static final String NOT_MET = "NOT_MET";
    public static final String NOT_EVALUABLE = "NOT_EVALUABLE";

    /** One item of the sample: the finding id, its severity and its stratum. */
    public record Item(String findingId, String severity, String stratum) {
    }

    /** One label of one labeller (an index into the labeller list) on one item. */
    public record Label(String findingId, int labeller, String label) {
    }

    /** A share {@code numerator / denominator}; a denominator of 0 reads UNKNOWN (value null), never 0 or 100 %. */
    public record Share(long numerator, long denominator, String counts) {
        public boolean unknown() {
            return denominator == 0;
        }

        public Double value() {
            return unknown() ? null : BigDecimal.valueOf(numerator).divide(BigDecimal.valueOf(denominator), 4, RoundingMode.HALF_UP).doubleValue();
        }

        Map<String, Object> toMap() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("value", value());
            m.put("state", unknown() ? "UNKNOWN" : "KNOWN");
            m.put("numerator", numerator);
            m.put("denominator", denominator);
            m.put("counts", counts);
            return m;
        }
    }

    private ReviewSampleResult() {
    }

    /**
     * @param labellerCount how many labellers have labelled (0 to 2); the labels' {@code labeller} indexes are below it
     */
    public static Map<String, Object> compute(List<Item> items, List<Label> labels, int labellerCount) {
        Set<String> itemIds = new java.util.HashSet<>();
        Map<String, Item> byId = new HashMap<>();
        for (Item i : items) {
            itemIds.add(i.findingId());
            byId.put(i.findingId(), i);
        }
        List<Label> valid = new ArrayList<>();
        for (Label l : labels) {
            if (itemIds.contains(l.findingId()) && LABELS.contains(l.label()) && l.labeller() >= 0 && l.labeller() < labellerCount) valid.add(l);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("items", items.size());
        out.put("labellers", labellerCount);
        out.put("status", "PROVISIONAL");
        out.put("counts", "items of the sample and the labels given on them; a label is ACTIONABLE, INFORMATIVE, NOISE or CANNOT_TELL; "
                + "figures are over the stratified sample as drawn (40 top decile, 40 uniform, 20 bottom half), not weighted back to the pool");

        List<Map<String, Object>> perLabeller = new ArrayList<>();
        boolean complete = labellerCount >= 2;
        for (int k = 0; k < labellerCount; k++) {
            List<Label> mine = new ArrayList<>();
            for (Label l : valid) {
                if (l.labeller() == k) mine.add(l);
            }
            if (mine.size() < items.size()) complete = false;
            perLabeller.add(group("LABELLER_" + (k + 1), mine, items, byId, "labels of this labeller"));
        }
        out.put("per_labeller", perLabeller);
        out.put("together", group("TOGETHER", valid, items, byId, "labels of both labellers pooled, each label counted once"));
        out.put("agreement", agreement(valid, labellerCount));
        out.put("labelling_state", valid.isEmpty() ? "NOT_STARTED" : complete ? "COMPLETE" : "IN_PROGRESS");
        out.put("targets", targets(valid, items, byId, labellerCount));
        return out;
    }

    private static Map<String, Object> group(String ref, List<Label> labels, List<Item> items, Map<String, Item> byId, String what) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("ref", ref);
        m.put("labelled", labels.size());
        m.put("per_label", perLabel(labels));
        m.put("precision_proxy", precision(labels, what));
        List<Map<String, Object>> bySeverity = new ArrayList<>();
        for (String severity : SEVERITIES) {
            long itemCount = items.stream().filter(i -> severity.equals(i.severity())).count();
            if (itemCount == 0) continue;
            List<Label> ofSeverity = new ArrayList<>();
            for (Label l : labels) {
                if (severity.equals(byId.get(l.findingId()).severity())) ofSeverity.add(l);
            }
            Map<String, Object> s = new LinkedHashMap<>();
            s.put("severity", severity);
            s.put("items", itemCount);
            s.put("labelled", ofSeverity.size());
            s.put("per_label", perLabel(ofSeverity));
            Counts c = counts(ofSeverity);
            String over = "of the " + severity + " items' labels that are not CANNOT_TELL (" + what + ")";
            s.put("actionable_share", new Share(c.actionable, c.readable(), "ACTIONABLE " + over).toMap());
            s.put("useful_share", new Share(c.actionable + c.informative, c.readable(), "ACTIONABLE or INFORMATIVE " + over).toMap());
            bySeverity.add(s);
        }
        m.put("by_severity", bySeverity);
        return m;
    }

    private record Counts(long actionable, long informative, long noise, long cannotTell) {
        long readable() {
            return actionable + informative + noise;
        }
    }

    private static Counts counts(List<Label> labels) {
        long a = 0;
        long i = 0;
        long n = 0;
        long c = 0;
        for (Label l : labels) {
            switch (l.label()) {
                case "ACTIONABLE" -> a++;
                case "INFORMATIVE" -> i++;
                case "NOISE" -> n++;
                default -> c++;
            }
        }
        return new Counts(a, i, n, c);
    }

    private static Map<String, Object> perLabel(List<Label> labels) {
        Counts c = counts(labels);
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("ACTIONABLE", c.actionable);
        m.put("INFORMATIVE", c.informative);
        m.put("NOISE", c.noise);
        m.put("CANNOT_TELL", c.cannotTell);
        return m;
    }

    private static Map<String, Object> precision(List<Label> labels, String what) {
        Counts c = counts(labels);
        return new Share(c.actionable + c.informative, c.readable(),
                "(ACTIONABLE + INFORMATIVE) / (labelled - CANNOT_TELL) over the " + what).toMap();
    }

    private static Map<String, Object> agreement(List<Label> valid, int labellerCount) {
        Map<String, String> first = new HashMap<>();
        Map<String, String> second = new HashMap<>();
        for (Label l : valid) {
            if (l.labeller() == 0) first.put(l.findingId(), l.label());
            if (l.labeller() == 1) second.put(l.findingId(), l.label());
        }
        long both = 0;
        long same = 0;
        for (Map.Entry<String, String> e : first.entrySet()) {
            String other = second.get(e.getKey());
            if (other == null) continue;
            both++;
            if (other.equals(e.getValue())) same++;
        }
        Map<String, Object> m = new LinkedHashMap<>();
        Share share = new Share(same, both, "items both labellers labelled that got the same word, of the items both labelled "
                + "(CANNOT_TELL counts as a word)");
        m.putAll(share.toMap());
        m.put("items_both_labelled", both);
        m.put("same_word", same);
        m.put("reason", labellerCount < 2 ? "FEWER_THAN_2_LABELLERS" : both == 0 ? "NO_ITEM_LABELLED_BY_BOTH" : null);
        return m;
    }

    private static List<Map<String, Object>> targets(List<Label> valid, List<Item> items, Map<String, Item> byId, int labellerCount) {
        List<Map<String, Object>> out = new ArrayList<>();
        out.add(target("CRITICAL_ACTIONABLE", "CRITICAL: at least 90 % ACTIONABLE", "CRITICAL", true, 9, 10, valid, items, byId, labellerCount));
        out.add(target("ATTENTION_USEFUL", "ATTENTION: at least 60 % ACTIONABLE or INFORMATIVE", "ATTENTION", false, 3, 5, valid, items,
                byId, labellerCount));
        return out;
    }

    private static Map<String, Object> target(String id, String words, String severity, boolean actionableOnly, long num, long den,
            List<Label> valid, List<Item> items, Map<String, Item> byId, int labellerCount) {
        List<Label> ofSeverity = new ArrayList<>();
        for (Label l : valid) {
            if (severity.equals(byId.get(l.findingId()).severity())) ofSeverity.add(l);
        }
        Counts c = counts(ofSeverity);
        long hits = actionableOnly ? c.actionable : c.actionable + c.informative;
        boolean hasItem = items.stream().anyMatch(i -> severity.equals(i.severity()));
        String reason = labellerCount < 2 ? "FEWER_THAN_2_LABELLERS" : !hasItem ? "NO_" + severity + "_ITEM" : c.readable() == 0 ? "NO_READABLE_LABEL" : null;
        String status = reason != null ? NOT_EVALUABLE : hits * den >= c.readable() * num ? MET : NOT_MET;
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", id);
        m.put("target", words);
        m.put("provisional", true);
        m.put("threshold", BigDecimal.valueOf(num).divide(BigDecimal.valueOf(den), 2, RoundingMode.HALF_UP).doubleValue());
        m.put("status", status);
        m.put("reason", reason);
        m.put("observed", new Share(hits, c.readable(), (actionableOnly ? "ACTIONABLE" : "ACTIONABLE or INFORMATIVE") + " labels of both labellers on "
                + severity + " items, of those that are not CANNOT_TELL").toMap());
        return m;
    }
}
