package com.securityexpert.nexus.ui2.service.policy;

import static com.securityexpert.nexus.ui2.service.policy.PolicyChangeInvestigation.*;
import static org.junit.jupiter.api.Assertions.*;

import java.time.Instant;
import java.time.ZoneId;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/** Contract sections 3 and 6 (POLICY_CHANGE_INVESTIGATION_CONTRACT_2026_12_16.md, FROZEN): interval, zone and placement rules. */
class PolicyChangeInvestigationTimeTest {
    private static final List<String> ONE = List.of("policy-synthetic-a");

    private static Request parse(String start, String end, String zone) {
        return PolicyChangeInvestigation.parse(start, end, zone, ONE, List.of(), null, null, null, null, null, false);
    }

    private static String refusal(Runnable call) {
        return assertThrows(InvalidRequest.class, call::run).code();
    }

    @Test void localBoundsAreReadInTheZoneAndTheIntervalIsHalfOpen() {
        Request r = parse("2026-06-01T00:00", "2026-06-02T00:00", "Europe/Berlin");
        assertEquals(Instant.parse("2026-05-31T22:00:00Z"), r.start());
        assertEquals(Instant.parse("2026-06-01T22:00:00Z"), r.end());
        // [start, end): a vendor stamp exactly at start is in, exactly at end is out
        assertTrue(place(r.start(), null, r.start().plusSeconds(60), null, null, false, r.start(), r.end()).included());
        assertFalse(place(r.end(), null, r.end().plusSeconds(60), null, null, false, r.start(), r.end()).included());
        assertTrue(place(r.end().minusMillis(1), null, r.end(), null, null, false, r.start(), r.end()).included());
        assertEquals("2026-06-01T00:00+02:00", local(r.start(), r.zone()));
    }

    @Test void aDstGapIsRefusedNeverShifted() {
        assertEquals(LOCAL_TIME_NOT_IN_ZONE, refusal(() -> parse("2026-03-29T02:30", "2026-03-30T00:00", "Europe/Berlin")));
        // an explicit offset the zone does not use at that local time is refused too
        assertEquals(LOCAL_TIME_NOT_IN_ZONE, refusal(() -> parse("2026-03-29T02:30+05:00", "2026-03-30T00:00", "Europe/Berlin")));
    }

    @Test void aDstOverlapIsRefusedUnlessAnOffsetPicksOneSide() {
        assertEquals(LOCAL_TIME_AMBIGUOUS, refusal(() -> parse("2026-10-25T02:30", "2026-10-26T00:00", "Europe/Berlin")));
        assertEquals(Instant.parse("2026-10-25T00:30:00Z"), parse("2026-10-25T02:30+02:00", "2026-10-26T00:00", "Europe/Berlin").start());
        assertEquals(Instant.parse("2026-10-25T01:30:00Z"), parse("2026-10-25T02:30+01:00", "2026-10-26T00:00", "Europe/Berlin").start());
    }

    @Test void fixedOffsetsAndAbbreviationsAreNotZones() {
        for (String zone : List.of("+03:00", "GMT+3", "CET1", "EST", "", "Mars/Olympus")) {
            assertEquals(INVALID_FILTERS, refusal(() -> parse("2026-06-01T00:00", "2026-06-02T00:00", zone)), zone);
        }
        assertEquals(ZoneId.of("UTC"), parse("2026-06-01T00:00", "2026-06-02T00:00", "UTC").zone());
    }

    @Test void theRunBudgetAndClosedFiltersAreEnforced() {
        assertEquals(RANGE_EXCEEDS_BUDGET, refusal(() -> parse("2026-01-01T00:00", "2026-02-01T00:01", "UTC")));
        parse("2026-01-01T00:00", "2026-02-01T00:00", "UTC"); // exactly 31 days
        assertEquals(INVALID_FILTERS, refusal(() -> parse("2026-01-02T00:00", "2026-01-01T00:00", "UTC")));
        List<String> many = java.util.stream.IntStream.range(0, MAX_POLICIES + 1).mapToObj(i -> "policy-synthetic-" + i).toList();
        assertEquals(POLICY_SCOPE_EXCEEDS_BUDGET, refusal(() -> PolicyChangeInvestigation.parse("2026-01-01T00:00", "2026-01-02T00:00", "UTC",
            many, List.of(), null, null, null, null, null, false)));
        assertEquals(INVALID_FILTERS, refusal(() -> PolicyChangeInvestigation.parse("2026-01-01T00:00", "2026-01-02T00:00", "UTC",
            List.of(), List.of(), null, null, null, null, null, false)));
        assertEquals(INVALID_FILTERS, refusal(() -> PolicyChangeInvestigation.parse("2026-01-01T00:00", "2026-01-02T00:00", "UTC",
            ONE, List.of(), null, null, "GUESSED", null, null, false)));
        assertEquals(INVALID_FILTERS, refusal(() -> PolicyChangeInvestigation.parse("2026-01-01T00:00", "2026-01-02T00:00", "UTC",
            ONE, List.of(), "fortinet", null, null, null, null, false)));
        var actors = PolicyChangeInvestigation.parse("2026-01-01T00:00", "2026-01-02T00:00", "UTC", ONE, List.of("ADMIN-X", "admin-x", "ADMIN-X, ops"),
            null, null, null, null, null, false).actors();
        assertEquals(List.of("ADMIN-X", "admin-x", "ADMIN-X, ops"), actors, "exact values, never case-folded, merged or split");
    }

    @Test void aChangeBeforeMidnightCollectedAfterItStaysOnTheFirstDay() {
        Request day = parse("2026-06-01T00:00", "2026-06-02T00:00", "Europe/Istanbul");
        Instant edited = Instant.parse("2026-06-01T20:50:00Z"); // 23:50 local
        Instant collected = Instant.parse("2026-06-01T21:10:00Z"); // 00:10 local, next day
        Placement p = place(edited, "2026-06-01T23:50:00+03:00", collected, Instant.parse("2026-06-01T09:00:00Z"), null, false, day.start(), day.end());
        assertTrue(p.included());
        assertEquals(VENDOR_STAMP, p.timeBasis());
        assertEquals(OK, p.timeStatus());
        Request nextDay = parse("2026-06-02T00:00", "2026-06-03T00:00", "Europe/Istanbul");
        assertFalse(place(edited, null, collected, null, null, false, nextDay.start(), nextDay.end()).included());
    }

    @Test void aVendorStampLaterThanTheCollectionIsInconsistentAndPlacedByTheObservedWindow() {
        Instant start = Instant.parse("2026-06-01T00:00:00Z"), end = Instant.parse("2026-06-02T00:00:00Z");
        Placement p = place(Instant.parse("2026-06-01T12:00:00Z"), null, Instant.parse("2026-06-01T11:00:00Z"), Instant.parse("2026-06-01T05:00:00Z"),
            null, false, start, end);
        assertEquals(TIME_INCONSISTENT, p.timeStatus());
        assertEquals(OBSERVED_AT_COLLECTION, p.timeBasis());
        assertEquals(Instant.parse("2026-06-01T12:00:00Z"), p.changedAt(), "both times are shown");
        assertEquals(Instant.parse("2026-06-01T05:00:00Z"), p.windowAfter());
        assertTrue(p.included());
    }

    @Test void aStampNotLaterThanThePreviousStampOfTheSameRuleIsStale() {
        Instant start = Instant.parse("2026-06-01T00:00:00Z"), end = Instant.parse("2026-06-02T00:00:00Z");
        Instant stamp = Instant.parse("2026-05-20T08:00:00Z");
        Placement stale = place(stamp, null, Instant.parse("2026-06-01T10:00:00Z"), Instant.parse("2026-06-01T04:00:00Z"), stamp, false, start, end);
        assertEquals(STALE_VENDOR_STAMP, stale.timeStatus());
        assertEquals(OBSERVED_AT_COLLECTION, stale.timeBasis());
        assertTrue(stale.included(), "placed by its observed window, which overlaps the range");
    }

    @Test void aDraftEditedBeforeAnotherRulesBatchKeepsItsStamp() {
        // Draft edited 23:40, published after the 00:05 batch of another rule: the stamp is later than this rule's own previous one.
        Instant start = Instant.parse("2026-06-01T00:00:00Z"), end = Instant.parse("2026-06-02T00:00:00Z");
        Placement p = place(Instant.parse("2026-06-01T23:40:00Z"), null, Instant.parse("2026-06-02T01:00:00Z"),
            Instant.parse("2026-06-02T00:05:00Z"), Instant.parse("2026-05-10T09:00:00Z"), false, start, end);
        assertEquals(OK, p.timeStatus());
        assertEquals(VENDOR_STAMP, p.timeBasis());
        assertTrue(p.included());
    }

    @Test void aZonelessDateIsTextAndPlacedByTheObservedWindow() {
        Instant start = Instant.parse("2026-06-01T00:00:00Z"), end = Instant.parse("2026-06-02T00:00:00Z");
        Placement p = place(null, "2026-06-01", Instant.parse("2026-06-01T10:00:00Z"), Instant.parse("2026-06-01T02:00:00Z"), null, false, start, end);
        assertEquals(VENDOR_DATE_ONLY, p.timeStatus());
        assertEquals("2026-06-01", p.vendorDate());
        assertNull(p.changedAt());
        assertEquals(TIME_UNCERTAIN, place(null, null, Instant.parse("2026-06-01T10:00:00Z"), null, null, false, start, end).timeStatus());
    }

    @Test void theObservedWindowUsesTheConservativeLowerBoundOrTheTwentyFourHourHorizon() {
        Instant start = Instant.parse("2026-06-01T00:00:00Z"), end = Instant.parse("2026-06-02T00:00:00Z");
        // L known: the window (L, collected] overlaps [start, end)
        Placement after = place(null, null, Instant.parse("2026-06-03T06:00:00Z"), Instant.parse("2026-06-01T20:00:00Z"), null, false, start, end);
        assertTrue(after.included());
        assertTrue(after.observedAfterRangeEnd(), "observed after the range end; the change may lie inside it");
        assertEquals(LOWER_BOUND_CONSERVATIVE, after.lowerBoundBasis());
        assertFalse(place(null, null, Instant.parse("2026-06-03T06:00:00Z"), end, null, false, start, end).included(), "L at end: outside");
        assertFalse(place(null, null, start, Instant.parse("2026-05-31T00:00:00Z"), null, false, start, end).included(), "collected at start: outside");
        // L unknown: included only up to end + 24 h, and the row says so
        Placement fallback = place(null, null, end.plus(FALLBACK_HORIZON), null, null, false, start, end);
        assertTrue(fallback.included());
        assertTrue(fallback.fallbackHorizonApplied());
        assertEquals(LOWER_BOUND_UNKNOWN, fallback.lowerBoundBasis());
        assertFalse(place(null, null, end.plus(FALLBACK_HORIZON).plusSeconds(1), null, null, false, start, end).included());
    }

    @Test void theLedgerGivesTheExactLowerBoundAndANullFallsBackToSliceOne() {
        Instant start = Instant.parse("2026-06-01T00:00:00Z"), end = Instant.parse("2026-06-02T00:00:00Z");
        Instant collected = Instant.parse("2026-06-01T10:00:00Z");
        Instant previousBatch = Instant.parse("2026-05-31T10:00:00Z"), baseline = Instant.parse("2026-06-01T04:00:00Z");
        // Slice 2 (section 6.3): the exact previous-baseline time narrows the window to (baseline, collected]
        Placement exact = place(null, null, collected, previousBatch, baseline, null, false, start, end);
        assertEquals(LOWER_BOUND_EXACT, exact.lowerBoundBasis());
        assertEquals(baseline, exact.windowAfter());
        assertEquals(collected, exact.windowNotAfter());
        assertFalse(exact.fallbackHorizonApplied());
        assertTrue(exact.included());
        // No ledger bound: slice 1 unchanged (conservative previous batch, or UNKNOWN with the 24 h horizon)
        Placement conservative = place(null, null, collected, previousBatch, null, null, false, start, end);
        assertEquals(LOWER_BOUND_CONSERVATIVE, conservative.lowerBoundBasis());
        assertEquals(previousBatch, conservative.windowAfter());
        Placement unknown = place(null, null, collected, null, null, null, false, start, end);
        assertEquals(LOWER_BOUND_UNKNOWN, unknown.lowerBoundBasis());
        assertTrue(unknown.fallbackHorizonApplied());
        // A bound that contradicts the stored history (not before the collection, or before the previous batch) is not used
        assertEquals(LOWER_BOUND_CONSERVATIVE, place(null, null, collected, previousBatch, collected, null, false, start, end).lowerBoundBasis());
        assertEquals(LOWER_BOUND_CONSERVATIVE, place(null, null, collected, previousBatch, previousBatch.minusSeconds(1), null, false, start, end)
            .lowerBoundBasis());
        // A trusted vendor stamp is still placed by the stamp, never by the ledger
        Placement stamped = place(Instant.parse("2026-06-01T09:00:00Z"), null, collected, previousBatch, baseline, null, false, start, end);
        assertEquals(VENDOR_STAMP, stamped.timeBasis());
        assertNull(stamped.lowerBoundBasis());
    }

    @Test void aRowCollectedAtOrAfterTheEndIsPlacedByTheExactWindow() {
        Instant start = Instant.parse("2026-06-01T00:00:00Z"), end = Instant.parse("2026-06-02T00:00:00Z");
        Instant collected = Instant.parse("2026-06-02T03:00:00Z");
        // baseline before the end: the change may lie inside the range
        Placement inside = place(null, null, collected, Instant.parse("2026-06-01T08:00:00Z"), Instant.parse("2026-06-01T23:00:00Z"), null, false, start, end);
        assertTrue(inside.included());
        assertTrue(inside.observedAfterRangeEnd());
        assertEquals(LOWER_BOUND_EXACT, inside.lowerBoundBasis());
        // the exact bound at the end excludes a row the conservative bound would have kept
        Instant atEnd = end;
        assertTrue(place(null, null, collected, Instant.parse("2026-06-01T08:00:00Z"), null, null, false, start, end).included());
        assertFalse(place(null, null, collected, Instant.parse("2026-06-01T08:00:00Z"), atEnd, null, false, start, end).included(),
            "L at end: the change happened after the range");
        // exactly at the end with an earlier baseline: observed at the end, still overlapping
        Placement atTheEnd = place(null, null, end, null, Instant.parse("2026-06-01T20:00:00Z"), null, false, start, end);
        assertTrue(atTheEnd.included());
        assertTrue(atTheEnd.observedAfterRangeEnd());
    }

    @Test void anObjectRenameIsAnIndirectDiffAndItsStampIsStale() {
        Map<String, Object> before = Map.of("negated", false, "refs", List.of(Map.of("id", "obj-1", "name", "NET-SYN-10")));
        Map<String, Object> after = Map.of("negated", false, "refs", List.of(Map.of("id", "obj-1", "name", "NET-SYN-11")));
        List<Map<String, Object>> rename = List.of(Map.of("field", "source", "before", before, "after", after));
        assertTrue(indirectDiff("modified", rename));
        Map<String, Object> widened = Map.of("negated", false, "refs", List.of(Map.of("id", "obj-1", "name", "NET-SYN-10"), Map.of("id", "obj-2", "name", "NET-SYN-12")));
        assertFalse(indirectDiff("modified", List.of(Map.of("field", "source", "before", before, "after", widened))));
        assertFalse(indirectDiff("added", rename));
        assertFalse(indirectDiff("modified", Collections.emptyList()));
        Instant start = Instant.parse("2026-06-01T00:00:00Z"), end = Instant.parse("2026-06-02T00:00:00Z");
        assertEquals(STALE_VENDOR_STAMP, place(Instant.parse("2026-06-01T08:00:00Z"), null, Instant.parse("2026-06-01T10:00:00Z"), null, null, true, start, end).timeStatus());
    }

    @Test void theRecordedBeforeStampMakesTheStaleTestExactOnAModifiedRow() {
        // Section 6.2 (b) with section 10.2: the previous stamp is the rule's own before-stamp, not a lookup of an earlier revision.
        Instant start = Instant.parse("2026-06-01T00:00:00Z"), end = Instant.parse("2026-06-02T00:00:00Z");
        Instant collected = Instant.parse("2026-06-01T10:00:00Z"), batch = Instant.parse("2026-06-01T04:00:00Z");
        Instant stamp = Instant.parse("2026-06-01T08:00:00Z");
        assertEquals(STALE_VENDOR_STAMP, place(stamp, null, collected, batch, stamp, false, start, end).timeStatus(), "an unchanged stamp is stale");
        assertEquals(STALE_VENDOR_STAMP, place(stamp, null, collected, batch, stamp.plusSeconds(60), false, start, end).timeStatus(), "an older stamp is stale");
        Placement fresh = place(stamp, null, collected, batch, stamp.minusSeconds(60), false, start, end);
        assertEquals(OK, fresh.timeStatus(), "a stamp later than the rule's own before-stamp describes this change");
        assertEquals(VENDOR_STAMP, fresh.timeBasis());
    }

    @Test void aModifierOlderThanAnotherRulesBatchIsNotStaleAgainstTheRecordedBeforeStamp() {
        // The 23:40 example: the draft was edited at 23:40, another rule's batch was collected at 00:05, this rule's publication was
        // collected at 01:00. Its recorded before-stamp (yesterday 20:00) is older than the 23:40 stamp, so the stamp keeps its grade.
        Instant start = Instant.parse("2026-06-01T00:00:00Z"), end = Instant.parse("2026-06-02T00:00:00Z");
        Placement p = place(Instant.parse("2026-06-01T23:40:00Z"), null, Instant.parse("2026-06-02T01:00:00Z"),
            Instant.parse("2026-06-02T00:05:00Z"), null, Instant.parse("2026-05-31T20:00:00Z"), false, start, end);
        assertEquals(OK, p.timeStatus());
        assertEquals(VENDOR_STAMP, p.timeBasis());
        assertTrue(p.included());
    }

    @Test void aRemovedRuleIsPlacedByItsObservedWindowNeverByItsLastStamp() {
        // The before-stamp of a removed row is not passed to the placement at all: no vendor time, observed window (L, collected_at].
        Instant start = Instant.parse("2026-06-01T00:00:00Z"), end = Instant.parse("2026-06-02T00:00:00Z");
        Placement p = place(null, null, Instant.parse("2026-06-01T12:00:00Z"), Instant.parse("2026-06-01T11:00:00Z"), null, false, start, end);
        assertEquals(OBSERVED_AT_COLLECTION, p.timeBasis());
        assertEquals(TIME_UNCERTAIN, p.timeStatus());
        assertNull(p.changedAt());
        assertEquals(Instant.parse("2026-06-01T11:00:00Z"), p.windowAfter());
        assertEquals(Instant.parse("2026-06-01T12:00:00Z"), p.windowNotAfter());
    }
}
