package com.securityexpert.nexus.ui2.policy;

import java.time.*;
import java.time.format.DateTimeFormatter;
import java.util.*;
import org.w3c.dom.Element;

/**
 * Parsed intent only. Unsupported or incomplete shapes never imply an unrestricted schedule.
 *
 * <p>{@code timezone} is the device's stored configured zone (an IANA region id) when {@code timezoneKnown}; otherwise it is
 * {@link #UNKNOWN_ZONE} (PO 2026-11-30 B10): an unknown zone is never written as "UTC". The wall-clock times of an unknown-zone
 * schedule are read at a nominal UTC offset, and expiry is proven only {@link #UNKNOWN_TIMEZONE_EXPIRY_MARGIN} past the end.</p>
 */
public record PolicySchedule(String kind, String start, String end, List<Window> windows,
        String timezone, boolean timezoneKnown) {
    /**
     * PO decision 2026-12-01 08:25 (Group B item 8, option A): a one-time end with an unknown device timezone is
     * expired only once it is this far in the past (26 h: the widest spread of UTC offsets). Shared by Hygiene
     * ({@link #status}) and Zone Matrix; the only copy of the value.
     */
    public static final Duration UNKNOWN_TIMEZONE_EXPIRY_MARGIN = Duration.ofHours(26);
    /** The zone text of a schedule whose device timezone is not stored; never an offset guess. */
    public static final String UNKNOWN_ZONE = "UNKNOWN";
    public record Window(List<Integer> days, List<Integer> monthDays, String start, String end, List<Integer> months) {
        public Window(List<Integer> days, List<Integer> monthDays, String start, String end) { this(days, monthDays, start, end, List.of()); }
        public Window { days = List.copyOf(days); monthDays = List.copyOf(monthDays); months = months == null ? List.of() : List.copyOf(months); }
    }
    public PolicySchedule {
        windows = List.copyOf(windows);
        // One canonical form for "no zone": the "UTC" placeholder older stored snapshots carry with timezoneKnown=false reads as
        // UNKNOWN. A zone claimed as known but unreadable is kept as it is and fails closed (every reading is "unknown").
        if (!timezoneKnown) timezone = UNKNOWN_ZONE;
    }
    public static PolicySchedule unknown() { return new PolicySchedule("unknown", null, null, List.of(), UNKNOWN_ZONE, false); }
    /**
     * The same schedule read in the device's stored configured zone; a null zone leaves it as it is. A schedule that did not
     * parse (kind unknown) carries no times, so it stays unknown whatever the zone.
     */
    public PolicySchedule withConfiguredZone(ZoneId zone) {
        if (zone == null || kind.equals("unknown")) return this;
        return new PolicySchedule(kind, start, end, windows, zone.getId(), true);
    }
    /** The zone the wall-clock times are read in: the configured zone, else a nominal UTC reading bounded by the margin. */
    private ZoneId zone() { return timezoneKnown ? ZoneId.of(timezone) : ZoneOffset.UTC; }
    public static String date(String value) {
        if (value == null || value.isBlank()) return null;
        // Check Point writes ISO offsets without the colon (+0300); the value is otherwise the same ISO text.
        String iso = value.replaceFirst("([+-][0-9]{2})([0-9]{2})$", "$1:$2");
        try { return OffsetDateTime.parse(iso).toString(); } catch (RuntimeException ignored) {}
        for (String format : List.of("uuuu-MM-dd'T'HH:mm", "uuuu-MM-dd'T'HH:mm:ss", "uuuu/MM/dd@HH:mm", "d-MMM-uuuu H:mm", "d-MMM-uuuu H:mm:ss")) {
            try { return LocalDateTime.parse(value, DateTimeFormatter.ofPattern(format, Locale.ENGLISH).withResolverStyle(java.time.format.ResolverStyle.STRICT)).toString(); }
            catch (RuntimeException ignored) {}
        }
        throw new IllegalArgumentException("Unsupported schedule date");
    }
    public static String hour(String value) { return LocalTime.parse(value).toString(); }
    private ZonedDateTime at(String value) {
        try { return OffsetDateTime.parse(value).atZoneSameInstant(zone()); }
        catch (RuntimeException ignored) { return LocalDateTime.parse(value).atZone(zone()); }
    }
    public String status(Instant instant) {
        try {
            if (!Set.of("one-time", "recurring").contains(kind)) return "unknown";
            var now = instant.atZone(zone());
            if (start != null && end != null && at(start).isAfter(at(end))) return "unknown";
            if (start != null && now.isBefore(at(start))) return "upcoming";
            if (end != null && now.isAfter(at(end))) {
                // Without a known timezone the end is a wall-clock time of unknown offset (offsets span 26 h): expiry is
                // proven only 26 h (the widest offset spread, above the 24 h floor) past the end, so no offset can turn a still-open schedule into "expired".
                return timezoneKnown || now.toInstant().isAfter(at(end).toInstant().plus(UNKNOWN_TIMEZONE_EXPIRY_MARGIN)) ? "expired" : "unknown";
            }
            if (kind.equals("one-time")) {
                if (!windows.isEmpty()) {
                    // Every window is read first: one that does not read, or that starts after it ends, makes the shape unknown
                    // whatever the probe instant or any other window says (a probe before a window never reached its end text).
                    for (Window w : windows) if (at(w.start()).isAfter(at(w.end()))) return "unknown";
                    return windows.stream().anyMatch(w -> !now.isBefore(at(w.start())) && !now.isAfter(at(w.end()))) ? "active" : "upcoming";
                }
                return start == null && end == null ? "always" : "active";
            }
            if (windows.isEmpty()) return "unknown";
            // Same rule as one-time: a window that does not read or crosses midnight (from after to) is checked before any window decides.
            for (Window w : windows) if (LocalTime.parse(w.start()).isAfter(LocalTime.parse(w.end()))) return "unknown";
            for (Window w : windows) {
                var from = LocalTime.parse(w.start()); var to = LocalTime.parse(w.end());
                if ((w.days().isEmpty() || w.days().contains(now.getDayOfWeek().getValue()))
                        && (w.months().isEmpty() || w.months().contains(now.getMonthValue()))
                        && (w.monthDays().isEmpty() || w.monthDays().contains(now.getDayOfMonth()))
                        && !now.toLocalTime().isBefore(from) && !now.toLocalTime().isAfter(to)) return "active";
            }
            return "upcoming";
        } catch (RuntimeException invalid) { return "unknown"; }
    }
    public boolean expiring(Instant now) {
        try {
            // An unsupported kind, an unreadable start or a start after the end leaves the stored bounds contradictory: no expiry is claimed.
            if (end == null || !Set.of("one-time", "recurring").contains(kind)) return false;
            Instant closes = at(end).toInstant();
            if (start != null && at(start).toInstant().isAfter(closes)) return false;
            return !closes.isBefore(now) && !closes.isAfter(now.plus(Duration.ofDays(14)));
        }
        catch (RuntimeException invalid) { return false; }
    }
    public static PolicySchedule panorama(Element entry) {
        try {
            List<Window> windows = new ArrayList<>();
            var nonRecurring = PolicyXml.selectRelative(entry, "schedule-type/non-recurring/member");
            if (!nonRecurring.isEmpty()) {
                if (!PolicyXml.selectRelative(entry, "schedule-type/recurring").isEmpty()) return unknown();
                // Multiple one-time ranges retain every interval; no min/max approximation across gaps.
                for (Element range : nonRecurring) {
                    String[] parts = range.getTextContent().trim().split("-", 2);
                    if (parts.length != 2) return unknown();
                    String from = date(parts[0]), to = date(parts[1]);
                    if (from.compareTo(to) > 0) return unknown();
                    windows.add(new Window(List.of(), List.of(), from, to));
                }
                return new PolicySchedule("one-time", windows.stream().map(Window::start).min(String::compareTo).orElse(null),
                        windows.stream().map(Window::end).max(String::compareTo).orElse(null), windows, UNKNOWN_ZONE, false);
            }
            for (Element range : PolicyXml.selectRelative(entry, "schedule-type/recurring/daily/member"))
                windows.add(range(range.getTextContent(), List.of()));
            for (DayOfWeek day : DayOfWeek.values()) for (Element range : PolicyXml.selectRelative(entry,
                    "schedule-type/recurring/weekly/" + day.name().toLowerCase(Locale.ROOT) + "/member"))
                windows.add(range(range.getTextContent(), List.of(day.getValue())));
            return windows.isEmpty() ? unknown() : new PolicySchedule("recurring", null, null, windows, UNKNOWN_ZONE, false);
        } catch (RuntimeException invalid) { return unknown(); }
    }
    private static Window range(String value, List<Integer> days) {
        String[] parts = value.trim().split("-", 2);
        if (parts.length != 2) throw new IllegalArgumentException("Unsupported time window");
        return new Window(days, List.of(), hour(parts[0]), hour(parts[1]));
    }
}
