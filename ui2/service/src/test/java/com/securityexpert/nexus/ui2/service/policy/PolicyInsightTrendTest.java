package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.*;

import com.securityexpert.nexus.ui2.persistence.policy.PolicyInsightCountRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyInsightCountRepository.Facts;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyInsightCountRepository.Header;
import com.securityexpert.nexus.ui2.service.policy.PolicyInsightCounts.Card;
import java.time.Instant;
import java.util.*;
import java.util.function.Function;
import org.junit.jupiter.api.Test;

/**
 * Policy Insights S6 (count storage contract, FROZEN 2026-12-17, section 10 "S6 -- trend of one package" step 3): the pure trend of one
 * package's stored collections. Fixed instants only; the class reads no clock and no database. Synthetic data only.
 */
class PolicyInsightTrendTest {
    private static final Instant T0 = Instant.parse("2026-12-01T00:00:00Z");
    private static final Facts FACTS = new Facts(10, 1, 4, 0, 0, 0, 8, 2, 0, 8, 0);
    private static long nextId = 1;

    private static Instant at(int collection) { return T0.plusSeconds(21_600L * collection); }

    private static Header counted(int collection, int unused, int horizon) {
        return new Header(nextId++, "pol-s6-1", at(collection), "src-1", "box-1", "CP", PolicyInsightCountRepository.COUNTED, null, unused, horizon,
            java.time.LocalDate.parse("2026-12-01"), PolicyInsightCounts.DEFINITION_VERSION, FACTS);
    }

    private static Header notCounted(int collection, int unused, int horizon, String reason) {
        return new Header(nextId++, "pol-s6-1", at(collection), "src-1", "box-1", "CP", PolicyInsightCountRepository.NOT_COUNTED, reason, unused, horizon,
            null, PolicyInsightCounts.DEFINITION_VERSION, null);
    }

    private static Card card(String queue, Integer count) {
        return new Card(queue, count, count == null ? 0 : count, null, count == null, Map.of());
    }

    /** Six cards, every queue holding {@code value} insights. */
    private static List<Card> cards(Integer value) {
        return PolicyInsightCounts.QUEUES.stream().map(q -> card(q, value)).toList();
    }

    private static final Function<Header, List<Card>> SEVEN = h -> cards(7);

    /** Headers are given newest first, as the repository returns them. */
    private static Map<String, Object> trend(List<Header> newestFirst, Function<Header, List<Card>> cards, int unused, int horizon) {
        return PolicyInsightTrend.build(PolicyInsightTrend.page(newestFirst, 1000), cards, unused, horizon, PolicyInsightTrend.Earlier.NONE, 0);
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> points(Map<String, Object> trend) { return (List<Map<String, Object>>) trend.get("points"); }
    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> series(Map<String, Object> trend) { return (List<Map<String, Object>>) trend.get("series"); }
    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> queues(Map<String, Object> point) { return (List<Map<String, Object>>) point.get("queues"); }

    @Test void pointsAreInTimeOrderOldestFirstAndEveryQueueIsListed() {
        var t = trend(List.of(counted(3, 180, 14), counted(2, 180, 14), counted(1, 180, 14)), SEVEN, 180, 14);
        assertEquals(List.of(at(1).toString(), at(2).toString(), at(3).toString()), points(t).stream().map(p -> p.get("snapshotCollectedAt")).toList());
        assertEquals(3, t.get("pointCount"));
        assertEquals(PolicyInsightCounts.QUEUES, queues(points(t).get(0)).stream().map(q -> q.get("findingQueue")).toList());
        assertTrue(queues(points(t).get(0)).stream().allMatch(q -> Integer.valueOf(7).equals(q.get("count")) && q.get("unknownReason") == null));
        assertEquals(1, t.get("seriesCount"));
        assertEquals(PolicyInsightTrend.FIRST_COLLECTION, series(t).get(0).get("startReason"));
        assertTrue(points(t).stream().allMatch(p -> Boolean.TRUE.equals(p.get("underCurrentSettings")) && p.get("seriesBreak") == null));
        assertTrue(String.valueOf(t.get("trendNote")).contains("as counted at that collection"));
    }

    @Test void oneCollectionIsOnePointUnderTheCurrentThresholdsAndTheOtherHeadersAreListedNeverMerged() {
        var oldThresholds = counted(2, 90, 14);
        var currentThresholds = counted(2, 180, 14);
        var failedOther = notCounted(2, 365, 30, PolicyInsightCountRepository.ENGINE_FAILED);
        Function<Header, List<Card>> cards = h -> cards(h == currentThresholds ? 5 : 99);
        // Newest written first, as the repository orders ties on the collection time (count_collection_id descending).
        var t = trend(List.of(failedOther, currentThresholds, oldThresholds, counted(1, 180, 14)), cards, 180, 14);
        assertEquals(2, points(t).size(), "one point per collection");
        var point = points(t).get(1);
        assertEquals(180, point.get("unusedDays"));
        assertEquals(true, point.get("underCurrentSettings"));
        assertTrue(queues(point).stream().allMatch(q -> Integer.valueOf(5).equals(q.get("count"))), "the other thresholds' counts are never merged into the point");
        @SuppressWarnings("unchecked") var others = (List<Map<String, Object>>) point.get("countedUnderOtherThresholds");
        assertEquals(2, others.size());
        assertEquals(List.of(365, 90), others.stream().map(o -> o.get("unusedDays")).toList());
        assertEquals(List.of(30, 14), others.stream().map(o -> o.get("expiringHorizonDays")).toList());
        assertEquals(PolicyInsightCountRepository.NOT_COUNTED, others.get(0).get("countState"));
        assertEquals(PolicyInsightCountRepository.ENGINE_FAILED, others.get(0).get("notCountedReason"));
        assertFalse(others.stream().anyMatch(o -> o.containsKey("queues") || o.containsKey("count")), "other thresholds list thresholds and state only");
        assertEquals(List.of(), points(t).get(0).get("countedUnderOtherThresholds"));
    }

    @Test void aCollectionWithNoHeaderUnderTheCurrentThresholdsUsesItsNewestHeaderAndSaysSo() {
        var t = trend(List.of(counted(2, 180, 14), counted(1, 90, 14), counted(1, 60, 14)), SEVEN, 180, 14);
        var first = points(t).get(0);
        assertEquals(90, first.get("unusedDays"), "the most recently written header of the collection");
        assertEquals(false, first.get("underCurrentSettings"));
        @SuppressWarnings("unchecked") var others = (List<Map<String, Object>>) first.get("countedUnderOtherThresholds");
        assertEquals(List.of(60), others.stream().map(o -> o.get("unusedDays")).toList());
    }

    @Test void aThresholdChangeStartsANewSeriesWithTheReasonAndBothValues() {
        var t = trend(List.of(counted(4, 180, 30), counted(3, 180, 30), counted(2, 180, 14), counted(1, 180, 14)), SEVEN, 180, 30);
        assertEquals(2, t.get("seriesCount"));
        assertEquals(List.of(0, 0, 1, 1), points(t).stream().map(p -> p.get("seriesIndex")).toList());
        assertNull(points(t).get(0).get("seriesBreak"));
        assertNull(points(t).get(1).get("seriesBreak"));
        @SuppressWarnings("unchecked") var brk = (Map<String, Object>) points(t).get(2).get("seriesBreak");
        assertEquals(PolicyInsightTrend.THRESHOLDS_CHANGED, brk.get("breakReason"));
        assertEquals(Map.of("unusedDays", 180, "expiringHorizonDays", 14), brk.get("before"));
        assertEquals(Map.of("unusedDays", 180, "expiringHorizonDays", 30), brk.get("after"));
        assertNull(points(t).get(3).get("seriesBreak"));
        assertEquals(PolicyInsightTrend.THRESHOLDS_CHANGED, series(t).get(1).get("startReason"));
        assertEquals(at(3).toString(), series(t).get(1).get("startsAt"));
        assertEquals(at(4).toString(), series(t).get(1).get("endsAt"));
        assertEquals(2, series(t).get(1).get("points"));
        assertEquals(false, points(t).get(0).get("underCurrentSettings"));
        assertEquals(true, points(t).get(2).get("underCurrentSettings"));
    }

    @Test void aNotCountedHeaderIsALabelledGapWithItsReasonAndNoQueueCounts() {
        var t = trend(List.of(counted(3, 180, 14), notCounted(2, 180, 14, PolicyInsightCountRepository.COLLECTION_INCOMPLETE), counted(1, 180, 14),
            notCounted(0, 180, 14, PolicyInsightCountRepository.ENGINE_FAILED)), SEVEN, 180, 14);
        var gap = points(t).get(2);
        assertEquals(PolicyInsightCountRepository.NOT_COUNTED, gap.get("countState"));
        assertEquals(PolicyInsightCountRepository.COLLECTION_INCOMPLETE, gap.get("notCountedReason"));
        assertEquals(List.of(), queues(gap), "a gap has no count, not even a zero");
        assertEquals(PolicyInsightCountRepository.ENGINE_FAILED, points(t).get(0).get("notCountedReason"));
        assertEquals(4, points(t).size(), "a gap is a point of the trend, not a hole in it");
        assertEquals(1, t.get("seriesCount"), "a gap alone does not change the thresholds; the reader draws no line across it");
    }

    @Test void aNullCardCountIsAGapPointNeverZero() {
        Function<Header, List<Card>> cards = h -> {
            var list = new ArrayList<>(cards(3));
            list.set(0, card("expired", null));
            list.set(3, new Card("unused", null, 0, 8, true, Map.of("noCounterReturned", 8)));
            return list;
        };
        var t = trend(List.of(counted(1, 180, 14)), cards, 180, 14);
        var q = queues(points(t).get(0));
        assertNull(q.get(0).get("count"));
        assertEquals(PolicyInsightTrend.NOT_EVALUABLE_FOR_PACKAGE, q.get(0).get("unknownReason"));
        assertNull(q.get(3).get("count"));
        assertEquals(PolicyInsightTrend.NO_COUNTER_RETURNED, q.get(3).get("unknownReason"));
        assertEquals(3, q.get(1).get("count"));
        assertNull(q.get(1).get("unknownReason"));
        assertTrue(q.stream().noneMatch(e -> Integer.valueOf(0).equals(e.get("count"))));
    }

    @Test void aGenuineZeroStaysZeroAndAMissingCardIsUnknownNotAbsent() {
        var t = trend(List.of(counted(2, 180, 14), counted(1, 180, 14)), h -> h.snapshotCollectedAt().equals(at(1)) ? cards(0) : List.of(), 180, 14);
        assertTrue(queues(points(t).get(0)).stream().allMatch(q -> Integer.valueOf(0).equals(q.get("count")) && q.get("unknownReason") == null));
        var missing = queues(points(t).get(1));
        assertEquals(6, missing.size());
        assertTrue(missing.stream().allMatch(q -> q.get("count") == null && PolicyInsightTrend.COUNT_NOT_STORED.equals(q.get("unknownReason"))));
    }

    @Test void headersOfAnEarlierDefinitionVersionAreNotJoinedTheAnswerOnlyCountsThem() {
        var t = PolicyInsightTrend.build(PolicyInsightTrend.page(List.of(counted(2, 180, 14), counted(1, 180, 14)), 50), SEVEN, 180, 14,
            PolicyInsightTrend.Earlier.NONE, 3);
        assertEquals(3L, t.get("earlierDefinitionVersionHeaders"));
        assertEquals(2, points(t).size(), "only the listed headers become points");
        assertEquals(0L, trend(List.of(counted(1, 180, 14)), SEVEN, 180, 14).get("earlierDefinitionVersionHeaders"));
    }

    @Test void plusNEarlierUsesTheCursorOfTheOldestListedCollection() {
        var fetched = List.of(counted(5, 180, 14), counted(4, 180, 14), counted(3, 180, 14));
        var page = PolicyInsightTrend.page(fetched, 2);
        assertTrue(page.moreEarlier());
        assertEquals(at(4), page.nextBefore());
        assertEquals(2, page.headers().size());
        var t = PolicyInsightTrend.build(page, SEVEN, 180, 14, new PolicyInsightTrend.Earlier(7, false), 0);
        assertEquals(7, t.get("earlierCollections"));
        assertEquals(false, t.get("earlierCapped"));
        var last = PolicyInsightTrend.page(List.of(counted(2, 180, 14), counted(1, 180, 14)), 2);
        assertFalse(last.moreEarlier());
        assertNull(last.nextBefore());
        var done = PolicyInsightTrend.build(last, SEVEN, 180, 14, new PolicyInsightTrend.Earlier(9, true), 0);
        assertEquals(0, done.get("earlierCollections"), "nothing earlier when the page is the oldest");
        assertEquals(false, done.get("earlierCapped"));
    }

    @Test void earlierCountsDistinctCollectionsAndSaysWhenItStoppedCounting() {
        var beyond = List.of(counted(9, 180, 14), counted(9, 90, 14), counted(8, 180, 14), counted(7, 180, 14));
        assertEquals(new PolicyInsightTrend.Earlier(3, false), PolicyInsightTrend.earlier(beyond, 4));
        assertEquals(new PolicyInsightTrend.Earlier(2, true), PolicyInsightTrend.earlier(beyond, 3), "three headers, two collections, more beyond the cap");
        assertEquals(PolicyInsightTrend.Earlier.NONE, PolicyInsightTrend.earlier(List.of(), 400));
    }

    @Test void theFourHundredAndFirstHeaderOnlyTellsThatEarlierOnesExist() {
        List<Header> fetched = new ArrayList<>();
        for (int i = 401; i >= 1; i--) fetched.add(counted(i, 180, 14));
        var page = PolicyInsightTrend.page(fetched, 400);
        assertEquals(400, page.headers().size());
        assertTrue(page.moreEarlier());
        assertEquals(at(2), page.nextBefore(), "the oldest listed collection is the cursor; the 401st header is not listed");
        var t = PolicyInsightTrend.build(page, SEVEN, 180, 14, PolicyInsightTrend.earlier(fetched.subList(400, 401), 400), 0);
        assertEquals(400, t.get("pointCount"));
        assertEquals(at(2).toString(), points(t).get(0).get("snapshotCollectedAt"));
        assertEquals(1, t.get("earlierCollections"));
        var exact = PolicyInsightTrend.page(fetched.subList(1, 401), 400);
        assertFalse(exact.moreEarlier(), "exactly 400 headers: nothing earlier");
        assertNull(exact.nextBefore());
        assertEquals(400, exact.headers().size());
        assertThrows(IllegalArgumentException.class, () -> PolicyInsightTrend.page(fetched, 0));
    }

    @Test void anEmptyPageIsAnEmptyTrendNotAnEmptyChartOfZeros() {
        var t = trend(List.of(), SEVEN, 180, 14);
        assertEquals(0, t.get("pointCount"));
        assertEquals(0, t.get("seriesCount"));
        assertEquals(List.of(), points(t));
    }

    @Test void theTrendHoldsNoClockAndNoDatabase() {
        for (var field : PolicyInsightTrend.class.getDeclaredFields()) {
            assertFalse(java.time.Clock.class.isAssignableFrom(field.getType()), field.getName());
            assertNotEquals(com.securityexpert.nexus.ui2.persistence.TransactionBoundary.class, field.getType(), field.getName());
            assertNotEquals(PolicyInsightCountRepository.class, field.getType(), field.getName());
        }
    }
}
