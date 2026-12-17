package com.securityexpert.nexus.ui2.service.policy;

import com.securityexpert.nexus.ui2.persistence.policy.PolicyInsightCountRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyInsightCountRepository.Header;
import com.securityexpert.nexus.ui2.service.policy.PolicyInsightCounts.Card;
import java.time.Instant;
import java.util.*;
import java.util.function.Function;

/**
 * Policy Insights S6: the trend of one package over its stored collections
 * (docs/design/POLICY_INSIGHTS_S4_COUNT_STORAGE_CONTRACT_DRAFT_2026_12_16.md, FROZEN, section 10 "S6 -- trend of one package" step 3).
 *
 * <p>Pure: it takes the page of headers the reader already fetched (newest first) and the cards of each counted header, and reads no
 * clock, no database and no snapshot. It holds no name and no address: counts, closed words, thresholds and collection times only.</p>
 *
 * <p>Rules (contract section 10, S6 step 3):</p>
 * <ul>
 *   <li>Time order, oldest first. One point per collection. The point uses the header counted under the current thresholds; the other
 *       headers of the same collection are listed as "counted under other thresholds" (their thresholds and state only, never merged
 *       into the point). A collection with no header under the current thresholds (the thresholds changed after it was counted; it cannot
 *       be recounted) uses its most recently written header and says so ({@code underCurrentSettings=false}).</li>
 *   <li>Consecutive points whose headers carry different thresholds start a new series; the point carries the break with the reason
 *       word {@link #THRESHOLDS_CHANGED} and both threshold sets. A NOT_COUNTED header is a labelled gap with its reason word; its
 *       thresholds take part in the series comparison like any other header's.</li>
 *   <li>A null card count is {@code count=null} with a closed {@code unknownReason}, never 0. No line is drawn across a gap, a null count
 *       or a break: the reader of this answer draws segments of consecutive counted points of one series only.</li>
 *   <li>Headers of an earlier definition version are never joined; the answer says how many exist.</li>
 * </ul>
 */
public final class PolicyInsightTrend {
    private PolicyInsightTrend() {}

    /** Why a new series starts at a point: the first collection of the page, or a change of the thresholds. */
    public static final String FIRST_COLLECTION = "FIRST_COLLECTION", THRESHOLDS_CHANGED = "THRESHOLDS_CHANGED";
    public static final List<String> BREAK_REASONS = List.of(THRESHOLDS_CHANGED);
    public static final List<String> START_REASONS = List.of(FIRST_COLLECTION, THRESHOLDS_CHANGED);
    /** Why a queue count of a counted point is unknown (never worded as zero). */
    public static final String NOT_EVALUABLE_FOR_PACKAGE = "NOT_EVALUABLE_FOR_PACKAGE", NO_COUNTER_RETURNED = "NO_COUNTER_RETURNED",
        COUNT_NOT_STORED = "COUNT_NOT_STORED";
    public static final List<String> UNKNOWN_REASONS = List.of(NOT_EVALUABLE_FOR_PACKAGE, NO_COUNTER_RETURNED, COUNT_NOT_STORED);
    /** What the trend counts, printed beside it (every count says what it counts; every time is the evidence time). */
    public static final String NOTE = "Trend of insights per queue, one point per stored collection of this package, oldest first: each value is "
        + "the number of insights in that queue as counted at that collection, never a live count. Only collections that were counted appear; "
        + "no line crosses a collection that could not be counted or a change of thresholds. A missing count is UNKNOWN, never zero.";

    /** One page of headers, newest first, cut at the limit; {@code nextBefore} is the oldest listed collection time when earlier ones exist. */
    public record Page(List<Header> headers, boolean moreEarlier, Instant nextBefore) {}

    /** The number of earlier collections known beyond a page ({@code capped}: at least that many). */
    public record Earlier(int collections, boolean capped) {
        public static final Earlier NONE = new Earlier(0, false);
    }

    /** Cuts the fetched headers (newest first, fetched with limit + 1 so that "earlier ones exist" is known) to {@code limit}. */
    public static Page page(List<Header> fetchedNewestFirst, int limit) {
        if (limit < 1) throw new IllegalArgumentException("limit");
        boolean more = fetchedNewestFirst.size() > limit;
        List<Header> kept = List.copyOf(more ? fetchedNewestFirst.subList(0, limit) : fetchedNewestFirst);
        return new Page(kept, more, more ? kept.get(kept.size() - 1).snapshotCollectedAt() : null);
    }

    /** The distinct collections among the first {@code cap} headers beyond a page; {@code capped} when there are more than {@code cap} headers. */
    public static Earlier earlier(List<Header> beyondNewestFirst, int cap) {
        if (cap < 1) throw new IllegalArgumentException("cap");
        Set<Instant> collections = new LinkedHashSet<>();
        for (var h : beyondNewestFirst.subList(0, Math.min(cap, beyondNewestFirst.size()))) collections.add(h.snapshotCollectedAt());
        return new Earlier(collections.size(), beyondNewestFirst.size() > cap);
    }

    private record Thresholds(int unusedDays, int expiringHorizonDays) {
        static Thresholds of(Header h) { return new Thresholds(h.unusedDays(), h.expiringHorizonDays()); }
        Map<String, Object> view() {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("unusedDays", unusedDays); out.put("expiringHorizonDays", expiringHorizonDays);
            return out;
        }
    }

    /**
     * The trend object of one page.
     *
     * @param cards the queue cards of a COUNTED header (the same cards the collection lists); empty for a header without facts
     * @param otherDefinitionVersions how many headers of other definition versions exist (never joined into the points)
     */
    public static Map<String, Object> build(Page page, Function<Header, List<Card>> cards, int currentUnusedDays, int currentHorizonDays,
            Earlier earlier, long otherDefinitionVersions) {
        var current = new Thresholds(currentUnusedDays, currentHorizonDays);
        // One group per collection, newest first as fetched; each group keeps the fetch order (most recently written header first).
        Map<Instant, List<Header>> groups = new LinkedHashMap<>();
        for (var h : page.headers()) groups.computeIfAbsent(h.snapshotCollectedAt(), k -> new ArrayList<>()).add(h);
        List<List<Header>> oldestFirst = new ArrayList<>(groups.values());
        Collections.reverse(oldestFirst);

        List<Map<String, Object>> points = new ArrayList<>();
        List<Map<String, Object>> series = new ArrayList<>();
        Thresholds previous = null;
        int seriesIndex = -1;
        for (var group : oldestFirst) {
            Header chosen = group.stream().filter(h -> Thresholds.of(h).equals(current)).findFirst().orElse(group.get(0));
            var thresholds = Thresholds.of(chosen);
            Map<String, Object> breakView = null;
            if (previous == null || !previous.equals(thresholds)) {
                seriesIndex++;
                Map<String, Object> s = new LinkedHashMap<>();
                s.put("seriesIndex", seriesIndex);
                s.putAll(thresholds.view());
                s.put("startReason", previous == null ? FIRST_COLLECTION : THRESHOLDS_CHANGED);
                s.put("startsAt", chosen.snapshotCollectedAt().toString());
                s.put("points", 0);
                series.add(s);
                if (previous != null) {
                    breakView = new LinkedHashMap<>();
                    breakView.put("breakReason", THRESHOLDS_CHANGED);
                    breakView.put("before", previous.view());
                    breakView.put("after", thresholds.view());
                }
            }
            var s = series.get(series.size() - 1);
            s.put("points", (Integer) s.get("points") + 1);
            s.put("endsAt", chosen.snapshotCollectedAt().toString());
            previous = thresholds;

            Map<String, Object> point = new LinkedHashMap<>();
            point.put("snapshotCollectedAt", chosen.snapshotCollectedAt().toString());
            point.put("countState", chosen.countState());
            point.put("notCountedReason", chosen.notCountedReason());
            point.putAll(thresholds.view());
            point.put("underCurrentSettings", thresholds.equals(current));
            point.put("seriesIndex", seriesIndex);
            point.put("seriesBreak", breakView);
            point.put("queues", PolicyInsightCountRepository.COUNTED.equals(chosen.countState()) ? queues(cards.apply(chosen)) : List.of());
            List<Map<String, Object>> others = new ArrayList<>();
            for (var other : group) {
                if (other == chosen) continue;
                Map<String, Object> o = new LinkedHashMap<>();
                o.putAll(Thresholds.of(other).view());
                o.put("countState", other.countState());
                o.put("notCountedReason", other.notCountedReason());
                others.add(o);
            }
            point.put("countedUnderOtherThresholds", others);
            points.add(point);
        }

        Map<String, Object> trend = new LinkedHashMap<>();
        trend.put("trendNote", NOTE);
        trend.put("pointCount", points.size());
        trend.put("seriesCount", series.size());
        trend.put("points", points);
        trend.put("series", series);
        trend.put("earlierCollections", page.moreEarlier() ? earlier.collections() : 0);
        trend.put("earlierCapped", page.moreEarlier() && earlier.capped());
        trend.put("earlierDefinitionVersionHeaders", otherDefinitionVersions);
        return trend;
    }

    /** All six queues in card order, so a missing card is an explicit UNKNOWN and never an absent (zero-looking) entry. */
    private static List<Map<String, Object>> queues(List<Card> cards) {
        Map<String, Card> byQueue = new HashMap<>();
        for (var c : cards) byQueue.put(c.queue(), c);
        List<Map<String, Object>> out = new ArrayList<>();
        for (var queue : PolicyInsightCounts.QUEUES) {
            var card = byQueue.get(queue);
            Map<String, Object> q = new LinkedHashMap<>();
            q.put("findingQueue", queue);
            q.put("count", card == null ? null : card.count());
            q.put("unknownReason", card == null ? COUNT_NOT_STORED : card.count() != null ? null : unknownReason(card));
            out.add(q);
        }
        return out;
    }

    /** A card without a count: the unused card with no counter returned, or a queue the whole package cannot be evaluated for. */
    private static String unknownReason(Card card) {
        if ("unused".equals(card.queue()) && card.breakdown().getOrDefault("noCounterReturned", 0) > 0) return NO_COUNTER_RETURNED;
        return NOT_EVALUABLE_FOR_PACKAGE;
    }
}
