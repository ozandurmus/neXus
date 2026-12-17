package com.securityexpert.nexus.ui2.service.policy;

import com.securityexpert.nexus.ui2.persistence.policy.PolicyCounterSampleRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyCounterSampleRepository.Header;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyCounterSampleRepository.Sample;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/**
 * The window of one rule key over its counter samples, and the grade a sample window allows (Policy Insights counter samples
 * contract, section 3, FROZEN 2026-12-16). Pure: every time is a parameter, nothing here reads the clock or the database.
 *
 * <p>Fail closed: a signal the product cannot prove ends a window and never extends one. The window of a rule is the longest suffix
 * of its samples in which, for every target, (W1) a sample exists at every SAMPLED collection, (W2) no sample after the first carries a
 * marker other than CONTINUES, (W3) consecutive evidence times are no more than {@code maxGap} apart. (W4, the key being present in
 * every collection, is W1 seen from the collection side.) A rule's window is the shortest of its targets' windows.
 *
 * <p>Check Point: the management server's hit value is a retention-period total, not a monotonic counter, so the words of this class
 * never say "reset" or "no reset observed" for it, and its sample window never grades above INDICATED (G4 unmet). A missing sample is
 * UNKNOWN, never "unused".
 */
final class PolicyCounterSampleWindows {
    private PolicyCounterSampleWindows() {}

    /** The starting value of the largest allowed gap between two consecutive samples (question 8); calibrated in the first sampling month. */
    static final Duration MAX_GAP = Duration.ofHours(72);

    /** Per-rule states. */
    static final String SAMPLES = "SAMPLES", NO_SAMPLES = "NO_SAMPLES", NOT_IN_LATEST_COLLECTION = "NOT_IN_LATEST_COLLECTION";
    static final List<String> RULE_STATES = List.of(SAMPLES, NO_SAMPLES, NOT_IN_LATEST_COLLECTION, PolicyInsightChangeTrace.ID_NOT_COMPARABLE);
    /** Sample grades: samples alone can give INDICATED or SUPPORTED, never PROVEN; no sample is UNKNOWN. */
    static final String UNKNOWN = "UNKNOWN", INDICATED = PolicyInsights.INDICATED, SUPPORTED = PolicyInsights.SUPPORTED;
    static final List<String> GRADES = List.of(UNKNOWN, INDICATED, SUPPORTED);
    /** What the stored number means, per vendor: the words of the read model follow it. */
    static final String RETENTION_PERIOD_TOTAL = "RETENTION_PERIOD_TOTAL", MONOTONIC_COUNTER = "MONOTONIC_COUNTER";
    static final List<String> QUANTITIES = List.of(RETENTION_PERIOD_TOTAL, MONOTONIC_COUNTER);
    /** The one sentence a Check Point window carries; it is fixed text, so a masked view may show it unchanged. */
    static final String CP_WORDING = "Hit counts are the management server's retention-period total: a lower count, a later first hit or a missing last hit "
        + "can be older hits ageing out of the management retention window; it does not show that a counter was cleared.";

    /** The window of one rule. {@code windowStart} and {@code newest} are evidence times; {@code windowSeconds} is their distance. */
    record Window(String state, int sampleCount, Instant windowStart, Instant newest, long windowSeconds, int targetsCovered,
            int windowBreakCount, Map<String, Integer> markers) {
        boolean sampled() { return SAMPLES.equals(state); }
    }

    static Window none(String state) { return new Window(state, 0, null, null, 0, 0, 0, Map.of()); }

    /**
     * @param sampled the SAMPLED collections of the policy inside retention, in collection order
     * @param samples the samples of one rule key inside retention (any order; every target)
     */
    static Window window(List<Header> sampled, List<Sample> samples, Duration maxGap) {
        if (samples.isEmpty()) return none(NO_SAMPLES);
        Map<String, List<Sample>> byTarget = new TreeMap<>();
        for (Sample s : samples) byTarget.computeIfAbsent(s.targetRef(), k -> new ArrayList<>()).add(s);
        long latestSampled = sampled.isEmpty() ? Long.MIN_VALUE : sampled.get(sampled.size() - 1).collectionId();
        Map<String, Integer> markers = new LinkedHashMap<>();
        for (String marker : PolicyCounterSampleRepository.MARKERS) markers.put(marker, 0);
        int breaks = 0;
        Instant newest = null;
        long shortest = Long.MAX_VALUE;
        Instant shortestStart = null;
        boolean inLatest = true;
        for (List<Sample> series : byTarget.values()) {
            series.sort(java.util.Comparator.comparing(Sample::evidenceAt));
            int start = 0;
            for (int i = 0; i < series.size(); i++) {
                Sample sample = series.get(i);
                markers.merge(sample.marker(), 1, Integer::sum);
                if (i == 0) continue;
                Sample previous = series.get(i - 1);
                boolean markerBreak = !PolicyCounterSampleRepository.CONTINUES.equals(sample.marker());
                if (markerBreak) breaks++;
                boolean gap = Duration.between(previous.evidenceAt(), sample.evidenceAt()).compareTo(maxGap) > 0;
                if (markerBreak || gap || sampledBetween(sampled, previous.collectionId(), sample.collectionId())) start = i;
            }
            Sample last = series.get(series.size() - 1);
            if (last.collectionId() != latestSampled) inLatest = false;
            long seconds = Duration.between(series.get(start).evidenceAt(), last.evidenceAt()).getSeconds();
            if (seconds < shortest) { shortest = seconds; shortestStart = series.get(start).evidenceAt(); }
            if (newest == null || last.evidenceAt().isAfter(newest)) newest = last.evidenceAt();
        }
        if (!inLatest) return new Window(NOT_IN_LATEST_COLLECTION, samples.size(), null, newest, 0, byTarget.size(), breaks, markers);
        return new Window(SAMPLES, samples.size(), shortestStart, newest, shortest, byTarget.size(), breaks, markers);
    }

    /** True when a SAMPLED collection lies strictly between the two (collection order): the key was absent from it (W1, W4). */
    private static boolean sampledBetween(List<Header> sampled, long from, long to) {
        for (Header h : sampled) if (h.collectionId() > from && h.collectionId() < to) return true;
        return false;
    }

    /**
     * The grade the sample window alone allows (section 3, grade rule Q6). No usable window is UNKNOWN. Check Point is INDICATED
     * whatever its length: its hit value is a bounded retention-period total and cluster and member aggregation is unmeasured (G4).
     * Palo Alto (a later lane) is SUPPORTED only when the window reaches the threshold the hygiene result was computed with (G1),
     * every expected target is inside it (G2) and the hygiene result has an unused and no unknown finding for the rule (G3).
     */
    static String grade(String vendor, Window window, int thresholdDays, boolean everyTargetCovered, boolean unusedFinding, boolean unknownFinding) {
        if (window == null || !window.sampled()) return UNKNOWN;
        if (!"PAN".equals(vendor)) return INDICATED;
        boolean reaches = window.windowSeconds() >= Duration.ofDays(Math.max(1, thresholdDays)).getSeconds();
        return reaches && everyTargetCovered && unusedFinding && !unknownFinding ? SUPPORTED : INDICATED;
    }
}
