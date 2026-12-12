package com.securityexpert.nexus.ui2.service.policy;

import java.time.LocalDate;
import java.time.temporal.ChronoUnit;
import java.time.temporal.TemporalAdjusters;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;

/**
 * The calendar facts of a not-seen window (docs/design/RULE_OBJECT_USAGE_LEDGER_AMENDMENT_DRAFT_2026_11_30.md, FROZEN, 6.8 and 12;
 * docs/design/POLICY_INSIGHTS_DESIGN_2026_11_24.md, FROZEN, 3.3 "Seasonality"): the window is described by calendar facts, not
 * statistics: does it contain a month end, a quarter end, a year end. No probability of unused is derived from them.
 *
 * <p>Pure: no clock, no locale, no time zone. The window bounds are ledger days (UTC days, D8) and both are inclusive. A null
 * bound, or a start after the end, is no window and yields no facts (never "no month end").</p>
 */
public final class RouCalendarFacts {
    /** The facts of one window: three booleans and the calendar span in days (both bounds counted). */
    public record Facts(boolean monthEnd, boolean quarterEnd, boolean yearEnd, int spanDays) {
        /** The facts as the rule detail answers them. */
        public Map<String, Object> toMap() {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("monthEnd", monthEnd);
            out.put("quarterEnd", quarterEnd);
            out.put("yearEnd", yearEnd);
            out.put("spanDays", spanDays);
            return out;
        }
    }

    private RouCalendarFacts() {}

    /** The facts of the window {@code [from, to]}, or empty when a bound is null or {@code from} is after {@code to}. */
    public static Optional<Facts> of(LocalDate from, LocalDate to) {
        if (from == null || to == null || from.isAfter(to)) return Optional.empty();
        // The first month end on or after the window start; it is inside the window when it is not after the window end.
        LocalDate monthEnd = from.with(TemporalAdjusters.lastDayOfMonth());
        // The first quarter end (31 Mar, 30 Jun, 30 Sep, 31 Dec) on or after the window start.
        int quarterMonth = ((from.getMonthValue() - 1) / 3 + 1) * 3;
        LocalDate quarterEnd = LocalDate.of(from.getYear(), quarterMonth, 1).with(TemporalAdjusters.lastDayOfMonth());
        LocalDate yearEnd = LocalDate.of(from.getYear(), 12, 31);
        int span = Math.toIntExact(ChronoUnit.DAYS.between(from, to) + 1);
        return Optional.of(new Facts(!monthEnd.isAfter(to), !quarterEnd.isAfter(to), !yearEnd.isAfter(to), span));
    }
}
