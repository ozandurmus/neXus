package com.securityexpert.nexus.ui2.service.logdetect;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.service.logdetect.ReviewSampleResult.Item;
import com.securityexpert.nexus.ui2.service.logdetect.ReviewSampleResult.Label;

/** The figures of a labelled review sample: pure arithmetic over explicit inputs (design section 6.2 items 5 and 6). */
class ReviewSampleResultTest {
    private static String id(int n) {
        return String.format("%032x", n);
    }

    /** Items 0..n-1 of the given severities in order. */
    private static List<Item> items(String... severities) {
        List<Item> out = new ArrayList<>();
        for (int i = 0; i < severities.length; i++) out.add(new Item(id(i), severities[i], "RANDOM"));
        return out;
    }

    private static List<Label> labels(int labeller, String... words) {
        List<Label> out = new ArrayList<>();
        for (int i = 0; i < words.length; i++) {
            if (words[i] != null) out.add(new Label(id(i), labeller, words[i]));
        }
        return out;
    }

    private static List<Label> both(List<Label> a, List<Label> b) {
        List<Label> out = new ArrayList<>(a);
        out.addAll(b);
        return out;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> map(Object o) {
        return (Map<String, Object>) o;
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> list(Object o) {
        return (List<Map<String, Object>>) o;
    }

    private static Map<String, Object> target(Map<String, Object> result, String id) {
        return list(result.get("targets")).stream().filter(t -> t.get("id").equals(id)).findFirst().orElseThrow();
    }

    private static Map<String, Object> severity(Map<String, Object> group, String severity) {
        return list(group.get("by_severity")).stream().filter(s -> s.get("severity").equals(severity)).findFirst().orElseThrow();
    }

    @Test
    void thePrecisionProxyIsActionablePlusInformativeOverLabelledMinusCannotTell() {
        // ACTIONABLE x2, INFORMATIVE x1, NOISE x1, CANNOT_TELL x1: (2 + 1) / (5 - 1) = 0.75
        var items = items("ATTENTION", "ATTENTION", "ATTENTION", "INFO", "INFO");
        var one = labels(0, "ACTIONABLE", "ACTIONABLE", "INFORMATIVE", "NOISE", "CANNOT_TELL");
        var result = ReviewSampleResult.compute(items, one, 1);
        Map<String, Object> p = map(map(list(result.get("per_labeller")).get(0)).get("precision_proxy"));
        assertEquals(0.75, p.get("value"));
        assertEquals("KNOWN", p.get("state"));
        assertEquals(3L, p.get("numerator"));
        assertEquals(4L, p.get("denominator"));
        assertTrue(p.get("counts").toString().contains("(ACTIONABLE + INFORMATIVE) / (labelled - CANNOT_TELL)"));
        assertEquals(Map.of("ACTIONABLE", 2L, "INFORMATIVE", 1L, "NOISE", 1L, "CANNOT_TELL", 1L),
                map(map(list(result.get("per_labeller")).get(0)).get("per_label")));
    }

    @Test
    void aDenominatorOfZeroReadsUnknownNeverZeroNorOneHundredPercent() {
        var items = items("CRITICAL", "ATTENTION");
        var none = ReviewSampleResult.compute(items, List.of(), 0);
        Map<String, Object> p0 = map(map(none.get("together")).get("precision_proxy"));
        assertNull(p0.get("value"));
        assertEquals("UNKNOWN", p0.get("state"));
        assertEquals("NOT_STARTED", none.get("labelling_state"));
        // everything CANNOT_TELL: labelled 2, readable 0 -> UNKNOWN too
        var allUnreadable = ReviewSampleResult.compute(items, labels(0, "CANNOT_TELL", "CANNOT_TELL"), 1);
        Map<String, Object> p1 = map(map(list(allUnreadable.get("per_labeller")).get(0)).get("precision_proxy"));
        assertNull(p1.get("value"));
        assertEquals("UNKNOWN", p1.get("state"));
        assertEquals(0L, p1.get("denominator"));
        Map<String, Object> share = map(severity(map(list(allUnreadable.get("per_labeller")).get(0)), "CRITICAL").get("actionable_share"));
        assertNull(share.get("value"));
        assertEquals("UNKNOWN", share.get("state"));
    }

    @Test
    void agreementIsTheShareOfItemsBothLabelledThatGotTheSameWord() {
        // labeller 1 labelled items 0..3, labeller 2 labelled items 2..4: both labelled items 2 and 3
        var items = items("INFO", "INFO", "INFO", "INFO", "INFO");
        var first = labels(0, "NOISE", "NOISE", "NOISE", "ACTIONABLE", null);
        var second = labels(1, null, null, "NOISE", "NOISE", "CANNOT_TELL");
        var result = ReviewSampleResult.compute(items, both(first, second), 2);
        var agreement = map(result.get("agreement"));
        assertEquals(2L, agreement.get("items_both_labelled"));
        assertEquals(1L, agreement.get("same_word"));
        assertEquals(0.5, agreement.get("value"));
        assertEquals(null, agreement.get("reason"));
        assertEquals("IN_PROGRESS", result.get("labelling_state"));
    }

    @Test
    void agreementIsUnknownWithOneLabellerOrNoSharedItem() {
        var items = items("INFO", "INFO");
        var one = ReviewSampleResult.compute(items, labels(0, "NOISE", "NOISE"), 1);
        assertEquals("UNKNOWN", map(one.get("agreement")).get("state"));
        assertEquals("FEWER_THAN_2_LABELLERS", map(one.get("agreement")).get("reason"));
        var apart = ReviewSampleResult.compute(items, both(labels(0, "NOISE", null), labels(1, null, "NOISE")), 2);
        assertEquals("UNKNOWN", map(apart.get("agreement")).get("state"));
        assertEquals("NO_ITEM_LABELLED_BY_BOTH", map(apart.get("agreement")).get("reason"));
    }

    @Test
    void theActionableShareIsPerSeverityPerLabellerAndTogether() {
        var items = items("CRITICAL", "CRITICAL", "ATTENTION", "ATTENTION", "INFO");
        var first = labels(0, "ACTIONABLE", "INFORMATIVE", "ACTIONABLE", "NOISE", "NOISE");
        var second = labels(1, "ACTIONABLE", "ACTIONABLE", "CANNOT_TELL", "NOISE", "INFORMATIVE");
        var result = ReviewSampleResult.compute(items, both(first, second), 2);
        var together = map(result.get("together"));
        Map<String, Object> critical = map(severity(together, "CRITICAL").get("actionable_share"));
        assertEquals(3L, critical.get("numerator"));
        assertEquals(4L, critical.get("denominator"));
        assertEquals(0.75, critical.get("value"));
        Map<String, Object> attention = map(severity(together, "ATTENTION").get("actionable_share"));
        assertEquals(1L, attention.get("numerator"));
        assertEquals(3L, attention.get("denominator"), "the CANNOT_TELL label is out of the denominator");
        Map<String, Object> useful = map(severity(together, "ATTENTION").get("useful_share"));
        assertEquals(1L, useful.get("numerator"));
        // per labeller: labeller 1 on CRITICAL: ACTIONABLE of (ACTIONABLE, INFORMATIVE) = 1 / 2
        Map<String, Object> mineCritical = map(severity(map(list(result.get("per_labeller")).get(0)), "CRITICAL").get("actionable_share"));
        assertEquals(1L, mineCritical.get("numerator"));
        assertEquals(2L, mineCritical.get("denominator"));
        // a severity with no item is absent, not zero
        assertTrue(list(together.get("by_severity")).stream().noneMatch(s -> s.get("severity").equals("UNKNOWN")));
        assertTrue(critical.get("counts").toString().contains("ACTIONABLE"));
    }

    @Test
    void theCriticalTargetIsMetAtNinetyPercentActionableAndNotMetBelow() {
        // ten CRITICAL items, both labellers: 18 ACTIONABLE of 20 readable = 90 % -> MET (exactly the threshold)
        String[] sev = new String[10];
        java.util.Arrays.fill(sev, "CRITICAL");
        String[] allActionable = new String[10];
        java.util.Arrays.fill(allActionable, "ACTIONABLE");
        String[] oneNoise = allActionable.clone();
        oneNoise[0] = "NOISE";
        String[] twoNoise = oneNoise.clone();
        twoNoise[1] = "NOISE";
        var met = ReviewSampleResult.compute(items(sev), both(labels(0, oneNoise), labels(1, oneNoise)), 2);
        assertEquals("MET", target(met, "CRITICAL_ACTIONABLE").get("status"));
        assertEquals(true, target(met, "CRITICAL_ACTIONABLE").get("provisional"));
        assertEquals(0.9, target(met, "CRITICAL_ACTIONABLE").get("threshold"));
        var notMet = ReviewSampleResult.compute(items(sev), both(labels(0, oneNoise), labels(1, twoNoise)), 2);
        assertEquals("NOT_MET", target(notMet, "CRITICAL_ACTIONABLE").get("status"));
        assertEquals(17L, map(target(notMet, "CRITICAL_ACTIONABLE").get("observed")).get("numerator"));
    }

    @Test
    void theAttentionTargetCountsActionableOrInformativeAtSixtyPercent() {
        // five ATTENTION items, one labeller each pair: 3 useful of 5 = 60 % -> MET; 2 of 5 -> NOT_MET
        var items = items("ATTENTION", "ATTENTION", "ATTENTION", "ATTENTION", "ATTENTION");
        var met = ReviewSampleResult.compute(items, both(labels(0, "ACTIONABLE", "INFORMATIVE", "ACTIONABLE", "NOISE", "NOISE"),
                labels(1, "ACTIONABLE", "INFORMATIVE", "ACTIONABLE", "NOISE", "NOISE")), 2);
        assertEquals("MET", target(met, "ATTENTION_USEFUL").get("status"));
        var notMet = ReviewSampleResult.compute(items, both(labels(0, "ACTIONABLE", "INFORMATIVE", "NOISE", "NOISE", "NOISE"),
                labels(1, "ACTIONABLE", "INFORMATIVE", "NOISE", "NOISE", "NOISE")), 2);
        assertEquals("NOT_MET", target(notMet, "ATTENTION_USEFUL").get("status"));
    }

    @Test
    void aTargetIsNotEvaluableWithFewerThanTwoLabellersNoItemOfThatSeverityOrNoReadableLabel() {
        var items = items("CRITICAL", "ATTENTION");
        var oneLabeller = ReviewSampleResult.compute(items, labels(0, "ACTIONABLE", "ACTIONABLE"), 1);
        assertEquals("NOT_EVALUABLE", target(oneLabeller, "CRITICAL_ACTIONABLE").get("status"));
        assertEquals("FEWER_THAN_2_LABELLERS", target(oneLabeller, "CRITICAL_ACTIONABLE").get("reason"));
        assertEquals("NOT_EVALUABLE", target(oneLabeller, "ATTENTION_USEFUL").get("status"));
        // two labellers, no CRITICAL item in the sample
        var noCritical = items("ATTENTION", "INFO");
        var none = ReviewSampleResult.compute(noCritical, both(labels(0, "ACTIONABLE", "NOISE"), labels(1, "ACTIONABLE", "NOISE")), 2);
        assertEquals("NOT_EVALUABLE", target(none, "CRITICAL_ACTIONABLE").get("status"));
        assertEquals("NO_CRITICAL_ITEM", target(none, "CRITICAL_ACTIONABLE").get("reason"));
        assertNull(map(target(none, "CRITICAL_ACTIONABLE").get("observed")).get("value"));
        // two labellers, the CRITICAL item is CANNOT_TELL for both
        var unreadable = ReviewSampleResult.compute(items, both(labels(0, "CANNOT_TELL", "ACTIONABLE"), labels(1, "CANNOT_TELL", "ACTIONABLE")), 2);
        assertEquals("NOT_EVALUABLE", target(unreadable, "CRITICAL_ACTIONABLE").get("status"));
        assertEquals("NO_READABLE_LABEL", target(unreadable, "CRITICAL_ACTIONABLE").get("reason"));
        assertEquals("COMPLETE", unreadable.get("labelling_state"));
    }

    @Test
    void labelsOutsideTheSampleOrOutsideTheFourWordsAreIgnoredAndEveryFigureSaysWhatItCounts() {
        var items = items("INFO");
        var stray = new ArrayList<>(labels(0, "NOISE"));
        stray.add(new Label(id(99), 0, "ACTIONABLE"));
        stray.add(new Label(id(0), 0, "MAYBE"));
        stray.add(new Label(id(0), 5, "NOISE"));
        var result = ReviewSampleResult.compute(items, stray, 1);
        assertEquals(1, map(list(result.get("per_labeller")).get(0)).get("labelled"));
        assertEquals("PROVISIONAL", result.get("status"));
        assertTrue(result.get("counts").toString().contains("not weighted back to the pool"));
        for (Map<String, Object> t : list(result.get("targets"))) assertEquals(true, t.get("provisional"));
    }
}
