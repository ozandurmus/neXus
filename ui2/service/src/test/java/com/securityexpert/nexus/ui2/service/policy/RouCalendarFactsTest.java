package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.LocalDate;
import java.util.Map;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.service.policy.RouCalendarFacts.Facts;

/** The calendar facts of a not-seen window (ledger amendment 6.8; Policy Insights design 3.3): fixed dates, no clock. */
class RouCalendarFactsTest {
    private static Facts facts(String from, String to) {
        return RouCalendarFacts.of(LocalDate.parse(from), LocalDate.parse(to)).orElseThrow();
    }

    @Test
    void aWindowEndingTheDayBeforeAMonthEndHasNoFact() {
        assertEquals(new Facts(false, false, false, 28), facts("2026-11-02", "2026-11-29"));
    }

    @Test
    void aWindowEndingOnAMonthEndHasThatMonthEndButNotAQuarterEnd() {
        assertEquals(new Facts(true, false, false, 29), facts("2026-11-02", "2026-11-30"));
    }

    @Test
    void aWindowAcrossTheEndOfSeptemberHasAMonthEndAndAQuarterEnd() {
        assertEquals(new Facts(true, true, false, 31), facts("2026-09-15", "2026-10-15"));
    }

    @Test
    void aWindowAcrossTheTurnOfTheYearHasAllThree() {
        assertEquals(new Facts(true, true, true, 41), facts("2026-12-01", "2027-01-10"));
    }

    @Test
    void aOneDayWindowOnThirtyFirstOfDecemberHasAllThree() {
        assertEquals(new Facts(true, true, true, 1), facts("2026-12-31", "2026-12-31"));
    }

    @Test
    void aOneDayWindowOnAnOrdinaryDayHasNoFact() {
        assertEquals(new Facts(false, false, false, 1), facts("2026-11-14", "2026-11-14"));
    }

    @Test
    void everyQuarterEndCounts() {
        for (String day : new String[] {"2027-03-31", "2027-06-30", "2027-09-30", "2027-12-31"}) {
            assertTrue(facts(day, day).quarterEnd(), day);
        }
        for (String day : new String[] {"2027-01-31", "2027-02-28", "2027-04-30", "2027-05-31", "2027-07-31", "2027-08-31", "2027-10-31", "2027-11-30"}) {
            assertTrue(facts(day, day).monthEnd(), day);
            assertFalse(facts(day, day).quarterEnd(), day);
        }
    }

    @Test
    void aWindowOverAYearHasAYearEndEvenWhenItStartsAfterAMonthEnd() {
        assertEquals(new Facts(true, true, true, 365), facts("2026-01-01", "2026-12-31"));
        assertEquals(new Facts(true, true, false, 365 - 1), facts("2026-01-01", "2026-12-30"));
    }

    @Test
    void leapYearFebruaryTwentyNinthIsAMonthEndAndTwentyEighthIsNot() {
        assertTrue(facts("2028-02-29", "2028-02-29").monthEnd());
        assertFalse(facts("2028-02-28", "2028-02-28").monthEnd());
        assertFalse(facts("2028-02-27", "2028-02-28").monthEnd());
        assertTrue(facts("2028-02-28", "2028-02-29").monthEnd());
        assertTrue(facts("2027-02-28", "2027-02-28").monthEnd(), "in a common year 28 February is the month end");
    }

    @Test
    void aStartAfterTheEndOrAMissingBoundIsNoFactsAtAll() {
        assertTrue(RouCalendarFacts.of(LocalDate.parse("2026-11-30"), LocalDate.parse("2026-11-02")).isEmpty());
        assertTrue(RouCalendarFacts.of(null, LocalDate.parse("2026-11-02")).isEmpty());
        assertTrue(RouCalendarFacts.of(LocalDate.parse("2026-11-02"), null).isEmpty());
        assertTrue(RouCalendarFacts.of(null, null).isEmpty());
    }

    @Test
    void theMapCarriesTheThreeFactsAndTheSpan() {
        assertEquals(Map.of("monthEnd", true, "quarterEnd", true, "yearEnd", false, "spanDays", 92),
            facts("2026-07-01", "2026-09-30").toMap());
    }
}
