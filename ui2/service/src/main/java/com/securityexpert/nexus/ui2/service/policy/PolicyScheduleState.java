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
    /** The closed filter vocabulary of the objects route; empty means no filter. */
    static final Set<String> FILTERS = Set.of("", "active", "upcoming", "expired", "expiring", "unknown");
    private static final Set<String> STATUSES = Set.of("active", "upcoming", "expired", "always", "unknown");

    static boolean validFilter(String filter) { return filter != null && FILTERS.contains(filter); }

    /** The one closed reason word of {@code statusBasis}: the status is unknown only because the device time zone is not stored. */
    static final String ZONE_UNKNOWN = "ZONE_UNKNOWN";

    /** {status, statusBasis, expiring, daysLeft, timezoneKnown, asOf}; null for an object that carries no schedule. */
    static Map<String, Object> of(Object schedule, Instant now) {
        if (!(schedule instanceof PolicySchedule s)) return null;
        String status = s.status(now);
        if (!STATUSES.contains(status)) status = "unknown";
        // An expired or unreadable schedule is never "expiring"; the stored 14-day flag is kept for the others.
        boolean expiring = s.expiring(now) && !status.equals("expired") && !status.equals("unknown");
        var state = new LinkedHashMap<String, Object>();
        state.put("status", status);
        state.put("statusBasis", status.equals("unknown") && s.zoneOnlyUnknown(now) ? ZONE_UNKNOWN : null);
        state.put("expiring", expiring);
        state.put("daysLeft", expiring ? daysLeft(s, now) : null);
        state.put("timezoneKnown", s.timezoneKnown());
        state.put("asOf", now.toString());
        return state;
    }

    private static Long daysLeft(PolicySchedule s, Instant now) {
        try {
            var end = java.time.OffsetDateTime.parse(s.end()).toInstant();
            return Math.max(0, (long) Math.ceil((end.getEpochSecond() - now.getEpochSecond()) / 86400.0));
        } catch (RuntimeException offsetless) {
            try {
                var end = java.time.LocalDateTime.parse(s.end()).atZone(java.time.ZoneId.of(s.timezone())).toInstant();
                return Math.max(0, (long) Math.ceil((end.getEpochSecond() - now.getEpochSecond()) / 86400.0));
            } catch (RuntimeException unreadable) { return null; }
        }
    }

    /** Whether a row with this state passes the filter; a row without a schedule passes only the empty filter. */
    static boolean matches(String filter, Map<String, Object> state) {
        if (filter.isEmpty()) return true;
        if (state == null) return false;
        return filter.equals("expiring") ? Boolean.TRUE.equals(state.get("expiring")) : filter.equals(state.get("status"));
    }

    /** The AIView projection: only the closed status word and basis word, two booleans, a day count and the instant pass. */
    static Map<String, Object> mask(Object value) {
        var out = new LinkedHashMap<String, Object>();
        if (!(value instanceof Map<?, ?> state)) return out;
        out.put("status", state.get("status") instanceof String word && STATUSES.contains(word) ? word : "unknown");
        out.put("statusBasis", ZONE_UNKNOWN.equals(state.get("statusBasis")) ? ZONE_UNKNOWN : null);
        out.put("expiring", Boolean.TRUE.equals(state.get("expiring")));
        out.put("daysLeft", state.get("daysLeft") instanceof Number n ? n.longValue() : null);
        out.put("timezoneKnown", Boolean.TRUE.equals(state.get("timezoneKnown")));
        String asOf = null;
        try { asOf = state.get("asOf") instanceof String text ? Instant.parse(text).toString() : null; } catch (RuntimeException invalid) { /* dropped */ }
        out.put("asOf", asOf);
        return out;
    }

    static Instant truncate(Instant now) { return now.truncatedTo(ChronoUnit.SECONDS); }
}
