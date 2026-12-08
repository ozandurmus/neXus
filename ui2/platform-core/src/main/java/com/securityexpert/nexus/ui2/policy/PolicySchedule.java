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
    private ZonedDateTime at(String value) { return at(value, zone()); }
    private static ZonedDateTime at(String value, ZoneId zone) {
        try { return OffsetDateTime.parse(value).atZoneSameInstant(zone); }
        catch (RuntimeException ignored) { return LocalDateTime.parse(value).atZone(zone); }
    }
    /**
     * The stored end as an instant, read exactly as {@link #status} and {@link #expiring} read it (an offset text is that
     * instant, a zone-local text is read in the schedule's zone, UTC when none is known); {@code null} when there is no end or
     * it does not read. Pure: no clock, and it says nothing about the schedule's state.
     */
    public Instant endInstant() {
        if (end == null) return null;
        try { return at(end).toInstant(); }
        catch (RuntimeException unreadable) { return null; }
    }
    /**
     * Every device offset a wall-clock text without an offset could stand for, UTC-12:00 to UTC+14:00 in 15-minute steps (105),
     * the two extremes first so an offset-dependent answer is found after two or three evaluations.
     */
    private static final List<ZoneOffset> CANDIDATE_OFFSETS = candidateOffsets();
    private static List<ZoneOffset> candidateOffsets() {
        List<ZoneOffset> all = new ArrayList<>();
        for (int seconds = -12 * 3600; seconds <= 14 * 3600; seconds += 15 * 60) all.add(ZoneOffset.ofTotalSeconds(seconds));
        List<ZoneOffset> ordered = new ArrayList<>(List.of(all.get(0), all.get(all.size() - 1)));
        ordered.addAll(all.subList(1, all.size() - 1));
        return List.copyOf(ordered);
    }
    /**
     * The status now. With a known timezone the wall-clock texts are read in it. With no timezone evidence "expired", "always" and
     * "unknown" are those of {@link #statusIn} (the 26 hour expiry margin included), and "active" or "upcoming" is claimed only
     * when every device offset that could stand for the zone gives that same word; otherwise the answer is "unknown" (AGENTS.md
     * UNKNOWN / fail-closed law; PO decisions 2026-12-01 items 8 and 10; reading sheet R-02, R-03, Q19 option A).
     */
    public String status(Instant instant) { return resolve(instant).word(); }
    /** True exactly when the zone alone is why {@link #status} is "unknown": a known zone would give a definite word, the candidates disagree. */
    public boolean zoneOnlyUnknown(Instant instant) { return resolve(instant).disagreed(); }
    private record Resolved(String word, boolean disagreed) {}
    private Resolved resolve(Instant instant) {
        String base;
        try { base = statusIn(zone(), instant, timezoneKnown); }
        catch (RuntimeException invalid) { base = "unknown"; }
        if (timezoneKnown || !(base.equals("active") || base.equals("upcoming")) || !zoneDependent()) return new Resolved(base, false);
        // Without windows a one-time (or bounds-only) schedule is monotone in the offset: the two extremes decide it.
        int candidates = windows.isEmpty() ? 2 : CANDIDATE_OFFSETS.size();
        try {
            for (int i = 0; i < candidates; i++)
                if (!statusIn(CANDIDATE_OFFSETS.get(i), instant, false).equals(base)) return new Resolved("unknown", true);
        } catch (RuntimeException invalid) { return new Resolved("unknown", true); }
        return new Resolved(base, false);
    }
    /** Whether any wall-clock text of the schedule is read in the device zone: a recurring window always is, a bound only without an offset. */
    private boolean zoneDependent() {
        if (kind != null && kind.equals("recurring") && !windows.isEmpty()) return true;
        if (offsetless(start) || offsetless(end)) return true;
        if ("one-time".equals(kind)) for (Window w : windows) if (offsetless(w.start()) || offsetless(w.end())) return true;
        return false;
    }
    private static boolean offsetless(String value) {
        if (value == null) return false;
        try { OffsetDateTime.parse(value); return false; } catch (RuntimeException wallClock) { return true; }
    }
    private String statusIn(ZoneId zone, Instant instant, boolean zoneProven) {
        try {
            if (!Set.of("one-time", "recurring").contains(kind)) return "unknown";
            var now = instant.atZone(zone);
            if (start != null && end != null && at(start, zone).isAfter(at(end, zone))) return "unknown";
            if (start != null && now.isBefore(at(start, zone))) return "upcoming";
            if (end != null && now.isAfter(at(end, zone))) {
                // Without a known timezone the end is a wall-clock time of unknown offset (offsets span 26 h): expiry is
                // proven only UNKNOWN_TIMEZONE_EXPIRY_MARGIN past the end, so no offset can turn a still-open schedule into "expired".
                return zoneProven || now.toInstant().isAfter(at(end, zone).toInstant().plus(UNKNOWN_TIMEZONE_EXPIRY_MARGIN)) ? "expired" : "unknown";
            }
            if (kind.equals("one-time")) {
                if (!windows.isEmpty()) {
                    // Every window is read first: one that does not read, or that starts after it ends, makes the shape unknown
                    // whatever the probe instant or any other window says (a probe before a window never reached its end text).
                    for (Window w : windows) if (at(w.start(), zone).isAfter(at(w.end(), zone))) return "unknown";
                    return windows.stream().anyMatch(w -> !now.isBefore(at(w.start(), zone)) && !now.isAfter(at(w.end(), zone))) ? "active" : "upcoming";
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
    /** The default look-ahead of {@link #expiring(Instant)}: 14 days (the stored setting overrides it per request). */
    public static final Duration DEFAULT_EXPIRING_HORIZON = Duration.ofDays(14);
    public boolean expiring(Instant now) { return expiring(now, DEFAULT_EXPIRING_HORIZON); }
    /**
     * Whether the schedule's end lies within {@code horizon} after {@code now} (inclusive at both edges). Both are
     * parameters, never read from a clock or a setting here; a schedule whose end has already passed is never expiring.
     */
    public boolean expiring(Instant now, Duration horizon) {
        try {
            // An unsupported kind, an unreadable start or a start after the end leaves the stored bounds contradictory: no expiry is claimed.
            if (end == null || !Set.of("one-time", "recurring").contains(kind)) return false;
            Instant closes = at(end).toInstant();
            if (start != null && at(start).toInstant().isAfter(closes)) return false;
            return !closes.isBefore(now) && !closes.isAfter(now.plus(horizon));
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
