package com.securityexpert.nexus.ui2.service.logdetect;

import java.time.LocalDate;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.BiFunction;
import java.util.function.Supplier;

import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.FindingRow;

/**
 * Layer C in the backtest replay (LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md section 6.2 item 2, amendment 2026-12-13): the
 * scenario cards the stored layer A input findings of the window raise, counted per vendor, device-day and device-week. Layer A
 * is stored per day, so nothing is replayed and nothing looks ahead; the cards are derived exactly as the shipped card volume
 * does ({@link LogCardVolume#derive}: no reboot or peer lookup, the card suppressions applied, RAISED and not SUPPRESSED,
 * ATTENTION or CRITICAL only). Cards are not findings: none of this enters the alert budget counters.
 *
 * <p>A read that hit the page bound is {@link LogCardVolume#PARTIAL} (every figure is "at least"); a read that failed is
 * {@link LogCardVolume#UNKNOWN} and carries no hit, never a 0. No clock is read here.
 */
final class LogBacktestLayerC {
    static final String LABEL = "layer C, derived from stored layer A rows, not replayed";
    static final String TOP_LEVEL = "derived from the stored layer A input findings; cards are not findings and are not part of the alert"
            + " budget counters";

    /** One counted card: the vendor of its input rows, its device, its day, its id and severity. No device name, no finding text. */
    record Hit(String vendor, String device, LocalDate day, String cardId, String severity) {
        String cellKey() {
            return key(vendor, device, day);
        }
    }

    /** {@code hits} is empty and meaningless when {@code state} is UNKNOWN. */
    record Read(String state, List<Hit> hits) {
        static final Read NOT_READ = new Read(LogCardVolume.UNKNOWN, List.of());

        boolean unknown() {
            return LogCardVolume.UNKNOWN.equals(state);
        }

        Map<String, List<Hit>> byCell() {
            Map<String, List<Hit>> m = new HashMap<>();
            for (Hit h : hits) m.computeIfAbsent(h.cellKey(), k -> new ArrayList<>()).add(h);
            return m;
        }
    }

    private LogBacktestLayerC() {
    }

    static String key(String vendor, String device, LocalDate day) {
        return vendor + "|" + device + "|" + day;
    }

    /** The counted cards of {@code from..newest}; any failure (the rows, the tuning, the suppressions) is UNKNOWN, never 0. */
    static Read read(LogDetectionRepository repository, LocalDate from, LocalDate newest, Supplier<LogScenarioCards.Thresholds> thresholds,
            BiFunction<List<LogScenarioCards.Card>, List<FindingRow>, List<LogScenarioCards.Card>> suppress, int maxPages) {
        try {
            LogCardVolume.Derived derived = LogCardVolume.derive(repository, from, newest, thresholds.get(), suppress, maxPages);
            Map<String, FindingRow> byId = new HashMap<>();
            for (FindingRow r : derived.rows()) byId.put(r.findingId(), r);
            List<Hit> hits = new ArrayList<>();
            for (LogScenarioCards.Card c : derived.counted()) {
                hits.add(new Hit(vendorOfCard(c, byId), c.deviceId(), c.windowDay(), c.cardId(), c.severity()));
            }
            return new Read(derived.complete() ? LogCardVolume.COUNTED : LogCardVolume.PARTIAL, hits);
        } catch (RuntimeException e) {
            return Read.NOT_READ;
        }
    }

    /** The vendor of the source of the card's input rows; rows of two vendors (not seen today) or none readable count as OTHER. */
    private static String vendorOfCard(LogScenarioCards.Card card, Map<String, FindingRow> byId) {
        Set<String> vendors = new HashSet<>();
        for (String id : card.raisedBy()) {
            FindingRow r = byId.get(id);
            if (r != null) vendors.add(LogBacktestService.vendorOf(r.sourceKey()));
        }
        return vendors.size() == 1 ? vendors.iterator().next() : LogBacktestService.VENDOR_OTHER;
    }

    /**
     * The vendor's layer C block. {@code perDay} are the card counts of the evaluated device-days whose layer A coverage is known,
     * {@code perWeek} those of the fully evaluated device-weeks without an unknown day, {@code unknownDays} the device-days left
     * out for an unknown layer A coverage, {@code counted} the hits of the counted device-days. UNKNOWN has no figure at all.
     */
    static Map<String, Object> block(String state, List<Integer> perDay, List<Integer> perWeek, int unknownDays, List<Hit> counted) {
        Map<String, Object> c = new LinkedHashMap<>();
        c.put("label", LABEL);
        c.put("state", state);
        if (LogCardVolume.UNKNOWN.equals(state)) {
            c.put("device_days_counted", null);
            c.put("device_days_unknown", null);
            c.put("per_device_day", null);
            c.put("per_device_week", null);
            c.put("by_card", null);
            return c;
        }
        c.put("counts", "scenario cards of ATTENTION or CRITICAL, not suppressed, derived from the stored layer A rows; only device-days"
                + " whose layer A coverage is known are counted" + (LogCardVolume.PARTIAL.equals(state)
                        ? "; the stored rows read reached the bound, so every figure is at least the count shown" : ""));
        c.put("device_days_counted", perDay.size());
        c.put("device_days_unknown", unknownDays);
        c.put("per_device_day", LogBacktestStats.of(perDay).toMap());
        c.put("per_device_week", LogBacktestStats.of(perWeek).toMap());
        Map<String, Integer> counts = new java.util.TreeMap<>();
        for (Hit h : counted) counts.merge(h.cardId() + "\n" + h.severity(), 1, Integer::sum);
        List<Map<String, Object>> byCard = new ArrayList<>();
        for (var e : counts.entrySet()) {
            int cut = e.getKey().indexOf('\n');
            byCard.add(new LogCardVolume.Entry(e.getKey().substring(0, cut), e.getKey().substring(cut + 1), e.getValue()).toMap());
        }
        c.put("by_card", byCard);
        return c;
    }
}
