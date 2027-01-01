package com.securityexpert.nexus.ui2.service.policy;

import com.securityexpert.nexus.ui2.persistence.policy.PolicyRuleCleanupRepository.Event;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import java.math.BigDecimal;
import java.math.RoundingMode;
import java.time.Duration;
import java.time.Instant;
import java.util.*;

/** The meaning of the "Rule cleanup" report (RULE_CLEANUP_REPORT_2027_01_01): the net state of each rule over a period. */
final class PolicyRuleCleanup {
    private PolicyRuleCleanup() {}

    static final Duration LONGEST = Duration.ofDays(366);

    enum Kind { DISABLED, DELETED, ENABLED_AGAIN }

    record Period(Instant from, Instant to) {
        /** @throws IllegalArgumentException when a bound is not an ISO time, the order is wrong or it is longer than 366 days */
        static Period parse(String from, String to) {
            try {
                var period = new Period(Instant.parse(from), Instant.parse(to));
                if (!period.from.isBefore(period.to) || Duration.between(period.from, period.to).compareTo(LONGEST) > 0)
                    throw new IllegalArgumentException("Invalid period");
                return period;
            } catch (java.time.format.DateTimeParseException invalid) { throw new IllegalArgumentException("Invalid period"); }
        }
    }

    /**
     * One listed rule. {@code event} is the row that made the end state; {@code disabledEvent} the row that disabled it, where
     * one lies in the period.
     */
    record Entry(Kind kind, Event event, boolean disabledBefore, boolean createdInPeriod, Instant disabledSince) {
        /** Disabled or deleted rules that existed at the start of the period: the numerator of the share. */
        boolean inShare() { return kind == Kind.DISABLED || kind == Kind.DELETED && !createdInPeriod; }
    }

    static boolean security(PolicySnapshot.Metadata metadata, Event event) {
        var section = new PolicySnapshot.Section("", event.section() == null ? "" : event.section(),
            event.container() == null ? "" : event.container(), null, List.of());
        return !PolicySnapshot.outsideSecurityEvaluation(metadata, section);
    }

    /**
     * @param events the security-rule rows of one policy since the start of the period (also those after its end)
     * @return one entry for each rule whose state differs at the end, or that was disabled and enabled again in between
     */
    static List<Entry> classify(List<Event> events, Period period) {
        var byRule = new LinkedHashMap<String, List<Event>>();
        events.stream().filter(e -> e.time().isBefore(period.to()) && !e.time().isBefore(period.from()))
            .sorted(Comparator.comparingLong(Event::revision))
            .forEach(e -> byRule.computeIfAbsent(e.ruleKey(), k -> new ArrayList<>()).add(e));
        var out = new ArrayList<Entry>();
        for (var rows : byRule.values()) {
            Event first = rows.get(0), last = rows.get(rows.size() - 1);
            boolean existedAtStart = !first.changeType().equals("added");
            Event disabledRow = null, enabledRow = null;
            for (Event row : rows) {
                if (Boolean.FALSE.equals(row.enabledAfter())) disabledRow = row;
                if (Boolean.TRUE.equals(row.enabledAfter())) enabledRow = row;
            }
            if (last.changeType().equals("removed")) {
                boolean wasDisabled = Boolean.FALSE.equals(last.enabledBefore());
                out.add(new Entry(Kind.DELETED, last, wasDisabled, !existedAtStart,
                    wasDisabled && disabledRow != null ? disabledRow.time() : null));
                continue;
            }
            if (!existedAtStart) continue; // created in the period: neither disabled nor enabled again
            Boolean start = first.enabledBefore();
            if (Boolean.TRUE.equals(start) && Boolean.FALSE.equals(last.enabledAfter()) && disabledRow != null) {
                out.add(new Entry(Kind.DISABLED, disabledRow, false, false, disabledRow.time()));
            } else if (Boolean.TRUE.equals(last.enabledAfter()) && enabledRow != null
                    && (Boolean.FALSE.equals(start) || disabledRow != null)) {
                out.add(new Entry(Kind.ENABLED_AGAIN, enabledRow, false, false, null));
            }
        }
        return out;
    }

    /**
     * Today's number of security rules, minus those added since the start, plus those removed since the start; null when
     * today's number is not known or the result cannot be right.
     */
    static Integer rulesAtStart(Integer today, List<Event> securityEventsSinceStart) {
        if (today == null) return null;
        int count = today;
        for (Event event : securityEventsSinceStart) {
            if (event.changeType().equals("added")) count--;
            else if (event.changeType().equals("removed")) count++;
        }
        return count < 0 ? null : count;
    }

    /** Percent with one decimal; null (never 0) when the total is not known or is 0. */
    static Double share(long part, Integer total) {
        if (total == null || total == 0) return null;
        return BigDecimal.valueOf(part * 100).divide(BigDecimal.valueOf(total), 1, RoundingMode.HALF_UP).doubleValue();
    }
}
