package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.*;

import com.securityexpert.nexus.ui2.persistence.policy.PolicyCounterSampleRepository.Header;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyCounterSampleRepository.Sample;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * Counter samples contract section 3 (FROZEN 2026-12-16): the window is the longest suffix without a break, a Check Point sample window
 * never grades above INDICATED, and a missing sample is UNKNOWN. Pure and time-safe: every time is a fixed instant plus an offset in
 * hours, and the gap limit is passed in; nothing reads the clock.
 */
class PolicyCounterSampleWindowsTest {
    static final Instant T0 = Instant.parse("2026-11-01T00:00:00Z");
    static final String MDS = "aa".repeat(32), OTHER = "bb".repeat(32);
    static final Duration GAP = PolicyCounterSampleWindows.MAX_GAP;

    static Instant at(long hours) { return T0.plus(Duration.ofHours(hours)); }
    static Header header(long id, long hours) { return new Header(id, at(hours), at(hours), at(hours), "SAMPLED", null, 2, 1); }
    static Sample sample(String target, long id, long hours, long hits, String marker) {
        return new Sample(target, at(hours), hits, null, null, marker, id);
    }
    /** SAMPLED collections 1..n, six hours apart. */
    static List<Header> collections(int n) {
        var out = new ArrayList<Header>();
        for (int i = 1; i <= n; i++) out.add(header(i, (i - 1) * 6L));
        return out;
    }

    @Test void aContinuingSeriesIsOneWindowFromItsFirstSampleToTheNewest() {
        var samples = List.of(sample(MDS, 1, 0, 5, "FIRST_SAMPLE"), sample(MDS, 2, 6, 5, "CONTINUES"), sample(MDS, 3, 12, 6, "CONTINUES"),
            sample(MDS, 4, 18, 6, "CONTINUES"));
        var window = PolicyCounterSampleWindows.window(collections(4), samples, GAP);
        assertEquals(PolicyCounterSampleWindows.SAMPLES, window.state());
        assertEquals(at(0), window.windowStart());
        assertEquals(at(18), window.newest());
        assertEquals(Duration.ofHours(18).getSeconds(), window.windowSeconds());
        assertEquals(1, window.targetsCovered());
        assertEquals(0, window.windowBreakCount());
        assertEquals(4, window.sampleCount());
        assertEquals(1, window.markers().get("FIRST_SAMPLE"));
        assertEquals(3, window.markers().get("CONTINUES"));
    }

    @Test void aBreakingMarkerStartsTheWindowAtThatSample() {
        for (String marker : List.of("HITS_DECREASED", "LAST_HIT_BACKWARDS", "FIRST_HIT_FORWARD", "REAPPEARED", "LAST_HIT_IN_FUTURE")) {
            var samples = List.of(sample(MDS, 1, 0, 9, "FIRST_SAMPLE"), sample(MDS, 2, 6, 9, "CONTINUES"), sample(MDS, 3, 12, 2, marker),
                sample(MDS, 4, 18, 2, "CONTINUES"));
            var window = PolicyCounterSampleWindows.window(collections(4), samples, GAP);
            assertEquals(at(12), window.windowStart(), marker);
            assertEquals(Duration.ofHours(6).getSeconds(), window.windowSeconds(), marker);
            assertEquals(1, window.windowBreakCount(), marker);
            assertEquals(1, window.markers().get(marker));
        }
    }

    @Test void aGapLongerThanTheLimitEndsTheWindowEvenWithoutAMarker() {
        // Collections 1 and 2 are 100 hours apart: the rule has a sample at both, no collection lies between them, only the gap breaks.
        var sampled = List.of(header(1, 0), header(2, 100), header(3, 106));
        var samples = List.of(sample(MDS, 1, 0, 1, "FIRST_SAMPLE"), sample(MDS, 2, 100, 1, "CONTINUES"), sample(MDS, 3, 106, 1, "CONTINUES"));
        var window = PolicyCounterSampleWindows.window(sampled, samples, GAP);
        assertEquals(at(100), window.windowStart());
        assertEquals(Duration.ofHours(6).getSeconds(), window.windowSeconds());
        assertEquals(0, window.windowBreakCount(), "a gap is not a marker");
        // The same series inside the limit is one window.
        var inside = PolicyCounterSampleWindows.window(sampled, samples, Duration.ofHours(100));
        assertEquals(at(0), inside.windowStart());
    }

    @Test void aSampledCollectionWithoutASampleOfTheRuleEndsTheWindow() {
        // Collection 3 was SAMPLED but the rule has no sample in it (counter unreadable that time): W1 fails there.
        var samples = List.of(sample(MDS, 1, 0, 1, "FIRST_SAMPLE"), sample(MDS, 2, 6, 1, "CONTINUES"), sample(MDS, 4, 18, 1, "CONTINUES"),
            sample(MDS, 5, 24, 1, "CONTINUES"));
        var window = PolicyCounterSampleWindows.window(collections(5), samples, GAP);
        assertEquals(at(18), window.windowStart());
        assertEquals(Duration.ofHours(6).getSeconds(), window.windowSeconds());
    }

    @Test void aNotSampledCollectionBetweenTwoSamplesIsNotAGap() {
        // Collection 2 is NOT_SAMPLED (not in the SAMPLED list): it says nothing about the rule, the pair is adjacent.
        var sampled = List.of(header(1, 0), header(3, 12));
        var samples = List.of(sample(MDS, 1, 0, 1, "FIRST_SAMPLE"), sample(MDS, 3, 12, 1, "CONTINUES"));
        assertEquals(at(0), PolicyCounterSampleWindows.window(sampled, samples, GAP).windowStart());
    }

    @Test void aRuleMissingFromTheLatestSampledCollectionHasNoCurrentWindow() {
        var samples = List.of(sample(MDS, 1, 0, 1, "FIRST_SAMPLE"), sample(MDS, 2, 6, 1, "CONTINUES"));
        var window = PolicyCounterSampleWindows.window(collections(3), samples, GAP);
        assertEquals(PolicyCounterSampleWindows.NOT_IN_LATEST_COLLECTION, window.state());
        assertNull(window.windowStart());
        assertEquals(0, window.windowSeconds());
        assertEquals(at(6), window.newest(), "the evidence age still names the newest sample");
        assertFalse(window.sampled());
    }

    @Test void noSampleIsNoSamplesNeverAWindow() {
        var window = PolicyCounterSampleWindows.window(collections(3), List.of(), GAP);
        assertEquals(PolicyCounterSampleWindows.NO_SAMPLES, window.state());
        assertEquals(0, window.sampleCount());
        assertNull(window.newest());
    }

    @Test void theWindowOfARuleIsTheShortestOfItsTargetsAndAddingATargetRestartsIt() {
        var samples = List.of(sample(MDS, 1, 0, 1, "FIRST_SAMPLE"), sample(MDS, 2, 6, 1, "CONTINUES"), sample(MDS, 3, 12, 1, "CONTINUES"),
            sample(OTHER, 3, 12, 1, "FIRST_SAMPLE"));
        var window = PolicyCounterSampleWindows.window(collections(3), samples, GAP);
        assertEquals(2, window.targetsCovered());
        assertEquals(0, window.windowSeconds(), "the new target has a window of length zero, so the rule's window restarts");
        assertEquals(at(12), window.windowStart());
    }

    @Test void windowsAreComputedFromTheGivenSamplesOnlySoTheCallersRetentionCutIsExact() {
        // The caller passes only samples inside retention; the first of them need not carry FIRST_SAMPLE.
        var samples = List.of(sample(MDS, 7, 36, 4, "CONTINUES"), sample(MDS, 8, 42, 4, "CONTINUES"));
        var sampled = List.of(header(7, 36), header(8, 42));
        var window = PolicyCounterSampleWindows.window(sampled, samples, GAP);
        assertEquals(at(36), window.windowStart());
        assertEquals(Duration.ofHours(6).getSeconds(), window.windowSeconds());
    }

    @Test void aCheckPointWindowNeverGradesAboveIndicatedAndAMissingSampleIsUnknown() {
        var samples = new ArrayList<Sample>();
        var sampled = new ArrayList<Header>();
        for (int i = 1; i <= 100; i++) {
            sampled.add(header(i, i * 6L));
            samples.add(sample(MDS, i, i * 6L, 0, i == 1 ? "FIRST_SAMPLE" : "CONTINUES"));
        }
        var window = PolicyCounterSampleWindows.window(sampled, samples, GAP);
        assertTrue(window.windowSeconds() >= Duration.ofDays(24).getSeconds());
        // Every grade input that would lift a Palo Alto window is met; Check Point still stops at INDICATED (G4 unmet).
        assertEquals("INDICATED", PolicyCounterSampleWindows.grade("CP", window, 1, true, true, false));
        assertEquals("UNKNOWN", PolicyCounterSampleWindows.grade("CP", PolicyCounterSampleWindows.none(PolicyCounterSampleWindows.NO_SAMPLES), 1, true, true, false));
        assertEquals("UNKNOWN", PolicyCounterSampleWindows.grade("CP", PolicyCounterSampleWindows.none(PolicyCounterSampleWindows.NOT_IN_LATEST_COLLECTION), 1, true, true, false));
        assertEquals("UNKNOWN", PolicyCounterSampleWindows.grade("CP", null, 1, true, true, false));
    }

    @Test void aPaloAltoWindowIsSupportedOnlyWhenEveryGradeInputHolds() {
        var samples = List.of(sample(MDS, 1, 0, 0, "FIRST_SAMPLE"), sample(MDS, 2, 48, 0, "CONTINUES"));
        var sampled = List.of(header(1, 0), header(2, 48));
        var window = PolicyCounterSampleWindows.window(sampled, samples, Duration.ofHours(72));
        assertEquals(Duration.ofHours(48).getSeconds(), window.windowSeconds());
        assertEquals("SUPPORTED", PolicyCounterSampleWindows.grade("PAN", window, 2, true, true, false));
        assertEquals("INDICATED", PolicyCounterSampleWindows.grade("PAN", window, 3, true, true, false), "G1: shorter than the threshold");
        assertEquals("INDICATED", PolicyCounterSampleWindows.grade("PAN", window, 2, false, true, false), "G2: a target outside the window");
        assertEquals("INDICATED", PolicyCounterSampleWindows.grade("PAN", window, 2, true, false, false), "G3: no unused finding");
        assertEquals("INDICATED", PolicyCounterSampleWindows.grade("PAN", window, 2, true, true, true), "G3: an unknown finding");
    }
}
