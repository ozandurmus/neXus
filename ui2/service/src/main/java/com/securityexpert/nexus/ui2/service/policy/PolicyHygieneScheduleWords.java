package com.securityexpert.nexus.ui2.service.policy;

import com.securityexpert.nexus.ui2.policy.PolicySchedule;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

/**
 * The two schedule columns of the hygiene CSV, "Schedule end" and "Schedule state": one word per stored schedule of a rule,
 * joined with "; " in the order of the rule's schedules. Pure words over an already evaluated state ({@link PolicyScheduleState#of}
 * at the request's one instant); nothing here reads a clock and nothing is evaluated again. The state words are the vocabulary of
 * {@link PolicyInsights#scheduleStateWord} ("Ended", "Expiring within N days", "UNKNOWN: ..."), extended only by the three words
 * that vocabulary has no case for (active, not yet active, always). An unreadable schedule is never worded as active or ended.
 */
final class PolicyHygieneScheduleWords {
    private PolicyHygieneScheduleWords() {}
    static final String JOIN = "; ";
    static final String NO_READABLE_END = "UNKNOWN";
    static final String NO_END = "No end date";
    private static final String[] MONTHS = {"Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};

    /** The date of the stored end ("3 Nov 2026", the calendar date as stored, in the schedule's own zone), the zone note when the zone is unknown. */
    static String endWord(PolicySchedule schedule) {
        if (schedule == null || "unknown".equals(schedule.kind())) return NO_READABLE_END;
        if (schedule.end() == null || schedule.end().isBlank()) return NO_END;
        String iso = PolicySchedule.date(schedule.end());
        java.time.LocalDate day;
        try { day = java.time.LocalDate.parse(iso == null ? "" : iso.substring(0, Math.min(10, iso.length()))); } catch (RuntimeException unreadable) { return NO_READABLE_END; }
        String text = day.getDayOfMonth() + " " + MONTHS[day.getMonthValue() - 1] + " " + day.getYear();
        return schedule.timezoneKnown() ? text
            : text + " (time zone unknown, ended only once " + PolicySchedule.UNKNOWN_TIMEZONE_EXPIRY_MARGIN.toHours() + " h have passed)";
    }

    static final String RECURRING_SUFFIX = " · recurring";
    static final String RECURRING_UPCOMING_WORD = "Not active now (outside its window)";

    /**
     * The state of one schedule at the instant it was evaluated at. A missing state is UNKNOWN, never a guessed word. A readable
     * recurring schedule ({@code recurring == true}) carries the suffix " · recurring" and an upcoming one reads "Not active now
     * (outside its window)"; a one-time, unreadable or absent {@code recurring} adds nothing.
     */
    static String stateWord(Map<String, Object> state) {
        if (state == null) return PolicyInsights.SCHEDULE_UNKNOWN_WORD;
        Object status = state.get("status");
        if ("unknown".equals(status))
            return PolicyScheduleState.ZONE_UNKNOWN.equals(state.get("statusBasis")) ? "UNKNOWN: time zone not stored" : PolicyInsights.SCHEDULE_UNKNOWN_WORD;
        boolean recurring = Boolean.TRUE.equals(state.get("recurring"));
        String word = baseWord(state, status, recurring);
        return recurring && !PolicyInsights.SCHEDULE_UNKNOWN_WORD.equals(word) && !"Always".equals(word) ? word + RECURRING_SUFFIX : word;
    }

    private static String baseWord(Map<String, Object> state, Object status, boolean recurring) {
        if ("expired".equals(status)) return PolicyInsights.SCHEDULE_ENDED_WORD;
        if (Boolean.TRUE.equals(state.get("expiring"))) {
            Object days = state.get("expiringHorizonDays");
            return days instanceof Number n && n.longValue() >= 1 && n.longValue() <= 90
                ? PolicyInsights.SCHEDULE_EXPIRING_WORD + " within " + n.longValue() + (n.longValue() == 1 ? " day" : " days") : PolicyInsights.SCHEDULE_EXPIRING_WORD;
        }
        if ("active".equals(status)) return "Active";
        if ("upcoming".equals(status)) return recurring ? RECURRING_UPCOMING_WORD : "Not yet active";
        if ("always".equals(status)) return "Always";
        return PolicyInsights.SCHEDULE_UNKNOWN_WORD;
    }

    static String endCell(List<PolicySchedule> schedules) {
        return schedules.stream().map(PolicyHygieneScheduleWords::endWord).collect(Collectors.joining(JOIN));
    }

    static String stateCell(List<Map<String, Object>> states) {
        return states.stream().map(PolicyHygieneScheduleWords::stateWord).collect(Collectors.joining(JOIN));
    }
}
