package com.securityexpert.nexus.ui2.service.policy;

import com.securityexpert.nexus.ui2.policy.PolicySchedule;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

/**
 * The evaluated state of one stored schedule object, for the object list and the cross-container search. The
 * evaluation is {@link PolicySchedule#status(Instant)} and {@link PolicySchedule#expiring(Instant)} unchanged, at one
 * instant the caller reads from its clock; nothing is stored and nothing is invented for an object without a schedule.
 * The map carries closed status words, booleans, a day count and the instant: no configuration text.
 */
final class PolicyScheduleState {
    private PolicyScheduleState() {}
    /**
     * The closed filter vocabulary of the objects route; empty means no filter. The one source: the controller validates against
     * it, the CLI keeps a copy (it cannot import the service) that {@code PolicyCliParityTest} compares with this line, and the
     * frontend word list is compared the same way in {@code scheduleStateWords.test.ts}.
     */
    static final Set<String> FILTERS = Set.of("", "active", "upcoming", "expired", "expiring", "unknown", "recurring");
    private static final Set<String> STATUSES = Set.of("active", "upcoming", "expired", "always", "unknown");

    static boolean validFilter(String filter) { return filter != null && FILTERS.contains(filter); }

    /** The one closed reason word of {@code statusBasis}: the status is unknown only because the device time zone is not stored. */
    static final String ZONE_UNKNOWN = "ZONE_UNKNOWN";

    /** {status, statusBasis, expiring, daysLeft, recurring, timezoneKnown, asOf, expiringHorizonDays}; null for an object that carries no schedule. */
    static Map<String, Object> of(Object schedule, Instant now) { return of(schedule, now, PolicySchedule.DEFAULT_EXPIRING_HORIZON); }
    /** As {@link #of(Object, Instant)} with the request's expiring horizon; daysLeft is still the whole days to the end. */
    static Map<String, Object> of(Object schedule, Instant now, java.time.Duration horizon) {
        if (!(schedule instanceof PolicySchedule s)) return null;
        String status = s.status(now);
        if (!STATUSES.contains(status)) status = "unknown";
        // An expired or unreadable schedule is never "expiring"; the expiring flag is the horizon's for the others.
        boolean expiring = s.expiring(now, horizon) && !status.equals("expired") && !status.equals("unknown");
        var state = new LinkedHashMap<String, Object>();
        state.put("status", status);
        state.put("statusBasis", status.equals("unknown") && s.zoneOnlyUnknown(now) ? ZONE_UNKNOWN : null);
        state.put("expiring", expiring);
        state.put("daysLeft", expiring ? daysLeft(s, now) : null);
        state.put("recurring", recurring(s, now));
        state.put("timezoneKnown", s.timezoneKnown());
        state.put("asOf", now.toString());
        state.put("expiringHorizonDays", horizon.toDays());
        return state;
    }

    /**
     * Whether the schedule repeats: true for a readable recurring schedule, false for a readable one-time schedule, null (never
     * false) when the kind is unknown or the schedule is unreadable or contradictory (a start after its end, a window that
     * crosses midnight, no window). A status that is unknown only because the device time zone is not stored, or because the end
     * is inside the 26 h margin, does not make the schedule unreadable: it is judged as if the zone were stored, so the answer
     * never depends on a zone the device did not give.
     */
    private static Boolean recurring(PolicySchedule s, Instant now) {
        boolean recurring = "recurring".equals(s.kind());
        if (!recurring && !"one-time".equals(s.kind())) return null;
        // A nominal UTC reading: the question is only whether the schedule itself reads, never which zone it is in.
        var asIfZoneStored = new PolicySchedule(s.kind(), s.start(), s.end(), s.windows(), s.timezoneKnown() ? s.timezone() : "UTC", true);
        return asIfZoneStored.status(now).equals("unknown") ? null : recurring;
    }

    private static Long daysLeft(PolicySchedule s, Instant now) {
        try {
            var end = java.time.OffsetDateTime.parse(s.end()).toInstant();
            return Math.max(0, (long) Math.ceil((end.getEpochSecond() - now.getEpochSecond()) / 86400.0));
        } catch (RuntimeException offsetless) {
            try {
                var end = java.time.LocalDateTime.parse(s.end()).atZone(s.timezoneKnown() ? java.time.ZoneId.of(s.timezone()) : java.time.ZoneOffset.UTC).toInstant();
                return Math.max(0, (long) Math.ceil((end.getEpochSecond() - now.getEpochSecond()) / 86400.0));
            } catch (RuntimeException unreadable) { return null; }
        }
    }

    /** Whether a row with this state passes the filter; a row without a schedule passes only the empty filter. */
    static boolean matches(String filter, Map<String, Object> state) {
        if (filter.isEmpty()) return true;
        if (state == null) return false;
        return switch (filter) {
            case "expiring" -> Boolean.TRUE.equals(state.get("expiring"));
            // Whatever its active / not-active word is; an unreadable schedule (recurring null) never passes.
            case "recurring" -> Boolean.TRUE.equals(state.get("recurring"));
            default -> filter.equals(state.get("status"));
        };
    }

    /** The AIView projection: only the closed status word and basis word, three booleans (one of them null when unknown), a day count and the instant pass. */
    static Map<String, Object> mask(Object value) {
        var out = new LinkedHashMap<String, Object>();
        if (!(value instanceof Map<?, ?> state)) return out;
        out.put("status", state.get("status") instanceof String word && STATUSES.contains(word) ? word : "unknown");
        out.put("statusBasis", ZONE_UNKNOWN.equals(state.get("statusBasis")) ? ZONE_UNKNOWN : null);
        out.put("expiring", Boolean.TRUE.equals(state.get("expiring")));
        out.put("daysLeft", state.get("daysLeft") instanceof Number n ? n.longValue() : null);
        out.put("recurring", state.get("recurring") instanceof Boolean flag ? flag : null);
        out.put("timezoneKnown", Boolean.TRUE.equals(state.get("timezoneKnown")));
        String asOf = null;
        try { asOf = state.get("asOf") instanceof String text ? Instant.parse(text).toString() : null; } catch (RuntimeException invalid) { /* dropped */ }
        out.put("asOf", asOf);
        out.put("expiringHorizonDays", state.get("expiringHorizonDays") instanceof Number n && n.longValue() >= 1 && n.longValue() <= 90 ? n.longValue() : null);
        return out;
    }

    static Instant truncate(Instant now) { return now.truncatedTo(ChronoUnit.SECONDS); }
}
