package com.securityexpert.nexus.ui2.service.eventtrigger;

import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventIntakeCounterStore;
import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventIntakeCounterStore.HourRow;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.DirectSyslogReceiver.ReceiveOutcome;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;

import java.math.BigDecimal;
import java.math.RoundingMode;
import java.time.Clock;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeMap;
import java.util.function.IntSupplier;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * The 14-day pilot measurement table of the event trigger's direct syslog receiver
 * ({@code POLICY_CHANGE_EVENT_TRIGGER_DESIGN_2026_11_26.md} section 8 step 2): per UTC day, the frames the receiver counted by
 * closed outcome word (accepted, duplicate, oversize, not allowlisted, unparsable, rate-dropped, ...), per enrolled source and for
 * senders that are not enrolled.
 *
 * <p>Evidence rules: the {@code FLUSH_TICK} heartbeat of an hour is what makes the hour recorded. A day with no recorded hour is
 * {@code NOT_RECORDED} with {@code null} counts (UNKNOWN, never 0); a day with some recorded hours missing is {@code INCOMPLETE}
 * and says how many hours are missing; its counts are what the recorded hours counted, a lower bound. The share of accepted
 * frames is given only for a day whose every expected hour is recorded and that counted at least one frame. Today is
 * {@code partial}: it expects the hours that have started. Source references are opaque ids ({@code EVSRC-} tokens for the
 * {@code aiview} persona); no address, label or frame text exists in the table or the answer. A store that cannot be read is
 * {@link CountersUnreadableException}, never an empty table.</p>
 */
public final class EventIntakePilotMeasurementService {

    private static final Logger LOG = Logger.getLogger(EventIntakePilotMeasurementService.class.getName());

    public static final int DEFAULT_DAYS = 14;
    public static final int MAX_DAYS = 14;
    /** Most source rows per day; the rest is a count ({@code sources_omitted}). */
    public static final int MAX_SOURCE_ROWS = 50;

    private static final String SOURCE_TOKEN_KIND = "EVSRC";

    /** The store could not be read: the answer is 503, never an empty table. */
    public static final class CountersUnreadableException extends RuntimeException {
        public CountersUnreadableException() {
            super("COUNTERS_UNREADABLE");
        }
    }

    private final EventIntakeCounterStore store;
    private final TopologyNamePseudonymizer pseudonymizer;
    private final Clock clock;
    private final IntSupplier retentionDays;

    /** @param retentionDays the days the counters are kept now (the stored setting); printed as {@code retention_days} */
    public EventIntakePilotMeasurementService(EventIntakeCounterStore store, TopologyNamePseudonymizer pseudonymizer, Clock clock,
            IntSupplier retentionDays) {
        this.retentionDays = Objects.requireNonNull(retentionDays, "retentionDays");
        this.store = Objects.requireNonNull(store, "store");
        this.pseudonymizer = Objects.requireNonNull(pseudonymizer, "pseudonymizer");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    /** @param days 1 to {@value #MAX_DAYS}: the window ends today (UTC) */
    public EventIntakePilotResponse measure(int days, boolean masked) {
        if (days < 1 || days > MAX_DAYS) {
            throw new IllegalArgumentException("days");
        }
        Instant now = clock.instant();
        ZonedDateTime utcNow = now.atZone(ZoneOffset.UTC);
        LocalDate today = utcNow.toLocalDate();
        LocalDate firstDay = today.minusDays(days - 1L);
        Instant from = firstDay.atStartOfDay(ZoneOffset.UTC).toInstant();
        Instant to = today.plusDays(1).atStartOfDay(ZoneOffset.UTC).toInstant();

        List<HourRow> rows;
        try {
            rows = store.readRange(from, to);
        } catch (RuntimeException e) {
            LOG.log(Level.WARNING, "[EVENT_INTAKE_PILOT] the hourly counters could not be read ({0})", e.getClass().getSimpleName());
            throw new CountersUnreadableException();
        }

        Map<LocalDate, DayAccumulator> byDay = new TreeMap<>();
        for (int i = 0; i < days; i++) {
            byDay.put(firstDay.plusDays(i), new DayAccumulator());
        }
        for (HourRow row : rows) {
            DayAccumulator day = byDay.get(row.hourBucket().atZone(ZoneOffset.UTC).toLocalDate());
            if (day != null) {
                day.add(row);
            }
        }

        List<Object> dayList = new ArrayList<>();
        for (Map.Entry<LocalDate, DayAccumulator> entry : byDay.entrySet()) {
            boolean isToday = entry.getKey().equals(today);
            int expected = isToday ? utcNow.getHour() + 1 : 24;
            dayList.add(dayAnswer(entry.getKey(), entry.getValue(), isToday, expected, masked));
        }

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("generated_at", now.truncatedTo(ChronoUnit.SECONDS).toString());
        body.put("window_days", days);
        body.put("window_first_date", firstDay.toString());
        body.put("window_last_date", today.toString());
        body.put("time_basis", "UTC_DAY_OF_THE_HOUR_THE_COUNTS_WERE_STORED");
        body.put("retention_days", retentionDays.getAsInt());
        body.put("frames_by_outcome_note", "Frames the direct syslog receiver counted, by closed outcome word, for all senders "
                + "(enrolled sources and senders that are not enrolled). An hour counts as recorded only when its heartbeat "
                + "(FLUSH_TICK) was stored; a day without one has null counts, which is unknown, never zero.");
        body.put("days", dayList);
        return new EventIntakePilotResponse(masked, body);
    }

    private Map<String, Object> dayAnswer(LocalDate date, DayAccumulator day, boolean isToday, int expected, boolean masked) {
        int recorded = (int) day.tickHours.stream().filter(h -> h < expected).count();
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("date", date.toString());
        out.put("partial", isToday);
        out.put("hours_recorded", recorded);
        out.put("hours_expected", expected);
        out.put("hours_missing", Math.max(0, expected - recorded));
        if (recorded == 0) {
            out.put("state", "NOT_RECORDED");
            out.put("frames_by_outcome", null);
            out.put("accepted_share_percent", null);
            out.put("source_frames_by_outcome", null);
            out.put("sources_omitted", null);
            out.put("unenrolled_frames_by_outcome", null);
            return out;
        }
        out.put("state", recorded == expected ? "COMPLETE" : "INCOMPLETE");
        EnumMap<ReceiveOutcome, Long> fleet = zeroed();
        day.bySource.values().forEach(counts -> counts.forEach((k, v) -> fleet.merge(k, v, Long::sum)));
        day.unenrolled.forEach((k, v) -> fleet.merge(k, v, Long::sum));
        out.put("frames_by_outcome", words(fleet));
        long total = fleet.values().stream().mapToLong(Long::longValue).sum();
        out.put("accepted_share_percent", recorded == expected && total > 0
                ? BigDecimal.valueOf(fleet.get(ReceiveOutcome.ACCEPTED) * 100L).divide(BigDecimal.valueOf(total), 2, RoundingMode.HALF_UP)
                : null);

        List<Map.Entry<String, EnumMap<ReceiveOutcome, Long>>> sources = new ArrayList<>(day.bySource.entrySet());
        sources.sort(Comparator.<Map.Entry<String, EnumMap<ReceiveOutcome, Long>>>comparingLong(
                e -> -e.getValue().values().stream().mapToLong(Long::longValue).sum()).thenComparing(Map.Entry::getKey));
        List<Object> sourceRows = new ArrayList<>();
        for (Map.Entry<String, EnumMap<ReceiveOutcome, Long>> entry : sources) {
            if (sourceRows.size() >= MAX_SOURCE_ROWS) {
                break;
            }
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("source_ref", masked ? pseudonymizer.maskPayloadToken(SOURCE_TOKEN_KIND, entry.getKey()) : entry.getKey());
            row.put("frames_by_outcome", words(withZeros(entry.getValue())));
            sourceRows.add(row);
        }
        out.put("source_frames_by_outcome", sourceRows);
        out.put("sources_omitted", sources.size() - sourceRows.size());
        out.put("unenrolled_frames_by_outcome", words(withZeros(day.unenrolled)));
        return out;
    }

    private static EnumMap<ReceiveOutcome, Long> zeroed() {
        EnumMap<ReceiveOutcome, Long> map = new EnumMap<>(ReceiveOutcome.class);
        for (ReceiveOutcome outcome : ReceiveOutcome.values()) {
            map.put(outcome, 0L);
        }
        return map;
    }

    private static EnumMap<ReceiveOutcome, Long> withZeros(Map<ReceiveOutcome, Long> counts) {
        EnumMap<ReceiveOutcome, Long> map = zeroed();
        map.putAll(counts);
        return map;
    }

    private static Map<String, Object> words(Map<ReceiveOutcome, Long> counts) {
        Map<String, Object> out = new LinkedHashMap<>();
        counts.forEach((outcome, count) -> out.put(outcome.name(), count));
        return out;
    }

    /** The rows of one UTC day: the hours that have a heartbeat and the counts by source and outcome. */
    private static final class DayAccumulator {
        private final Set<Integer> tickHours = new HashSet<>();
        private final Map<String, EnumMap<ReceiveOutcome, Long>> bySource = new HashMap<>();
        private final EnumMap<ReceiveOutcome, Long> unenrolled = new EnumMap<>(ReceiveOutcome.class);

        void add(HourRow row) {
            if (EventIntakeCounterStore.FLUSH_TICK.equals(row.outcome())) {
                tickHours.add(row.hourBucket().atZone(ZoneOffset.UTC).getHour());
                return;
            }
            ReceiveOutcome outcome;
            try {
                outcome = ReceiveOutcome.valueOf(row.outcome());
            } catch (IllegalArgumentException unknownWord) {
                return;
            }
            if (EventIntakeCounterStore.UNENROLLED_SOURCE_ID.equals(row.sourceId())) {
                unenrolled.merge(outcome, row.count(), Long::sum);
            } else {
                bySource.computeIfAbsent(row.sourceId(), k -> new EnumMap<>(ReceiveOutcome.class)).merge(outcome, row.count(), Long::sum);
            }
        }
    }
}
