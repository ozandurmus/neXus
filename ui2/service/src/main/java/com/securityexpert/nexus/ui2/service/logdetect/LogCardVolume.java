package com.securityexpert.nexus.ui2.service.logdetect;

import java.time.LocalDate;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.function.BiFunction;

import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.FindingRow;

/**
 * How many derived scenario cards (layer C, design section 6.2 item 2 and section 10 row P3) the stored layer A findings of a
 * window would raise, per card id and severity. It reads the stored input findings in pages of {@link #PAGE} up to a fixed page
 * bound (the pattern of the critical-finding notifier), derives the cards from them without a reboot or peer lookup
 * ({@link LogScenarioCards.Lookups#NONE}, as the notifier does), applies the card suppressions it is handed and counts the cards
 * that are RAISED, ATTENTION or CRITICAL and not SUPPRESSED. The time is a parameter; no clock is read here.
 *
 * <p>A count that could not be read is {@link #UNKNOWN}, never 0; a count read up to the page bound is {@link #PARTIAL} and is
 * worded "at least".
 */
final class LogCardVolume {
    static final int PAGE = 1000;
    static final int MAX_PAGES = 5;

    static final String COUNTED = "COUNTED";
    static final String PARTIAL = "PARTIAL";
    static final String UNKNOWN = "UNKNOWN";

    /** The cards of one id and severity. */
    record Entry(String cardId, String severity, int cards) {
        Map<String, Object> toMap() {
            Map<String, Object> m = new java.util.LinkedHashMap<>();
            m.put("card_id", cardId);
            m.put("name", LogScenarioCards.cardName(cardId));
            m.put("severity", severity);
            m.put("cards", cards);
            return m;
        }
    }

    /** {@code cards} is null when {@code state} is UNKNOWN; {@code byCard} is empty then and is not a count. */
    record Result(String state, Integer cards, List<Entry> byCard) {
        static Result unknown() {
            return new Result(UNKNOWN, null, List.of());
        }
    }

    private LogCardVolume() {
    }

    static Result read(LogDetectionRepository repository, LocalDate since, LocalDate today, LogScenarioCards.Thresholds thresholds,
            BiFunction<List<LogScenarioCards.Card>, List<FindingRow>, List<LogScenarioCards.Card>> suppress) {
        return read(repository, since, today, thresholds, suppress, MAX_PAGES);
    }

    /**
     * The counted cards themselves: the RAISED, ATTENTION or CRITICAL, not SUPPRESSED cards of the window, with the stored rows
     * they were derived from (a card names its findings by id) and whether the bounded read reached the end. Throws on a failed read.
     */
    record Derived(boolean complete, List<FindingRow> rows, List<LogScenarioCards.Card> counted) {
    }

    static Derived derive(LogDetectionRepository repository, LocalDate since, LocalDate today, LogScenarioCards.Thresholds thresholds,
            BiFunction<List<LogScenarioCards.Card>, List<FindingRow>, List<LogScenarioCards.Card>> suppress, int maxPages) {
        List<FindingRow> rows = new ArrayList<>();
        boolean complete = false;
        for (int page = 0; page < maxPages; page++) {
            List<FindingRow> part = repository.findingsOfMarkers(LogScenarioCards.INPUT_MARKERS, since, PAGE, page * PAGE);
            for (FindingRow r : part) {
                if (!r.windowDay().isBefore(since) && !r.windowDay().isAfter(today)) rows.add(r);
            }
            if (part.size() < PAGE) {
                complete = true;
                break;
            }
        }
        List<LogScenarioCards.Card> cards = LogScenarioCards.derive(rows, LogScenarioCards.Lookups.NONE, thresholds);
        cards = suppress.apply(cards, rows);
        List<LogScenarioCards.Card> counted = new ArrayList<>();
        for (LogScenarioCards.Card c : cards) {
            if (!LogScenarioCards.RAISED.equals(c.state()) || "SUPPRESSED".equals(c.reviewState())) continue;
            if (!"ATTENTION".equals(c.severity()) && !"CRITICAL".equals(c.severity())) continue;
            counted.add(c);
        }
        return new Derived(complete, rows, counted);
    }

    static Result read(LogDetectionRepository repository, LocalDate since, LocalDate today, LogScenarioCards.Thresholds thresholds,
            BiFunction<List<LogScenarioCards.Card>, List<FindingRow>, List<LogScenarioCards.Card>> suppress, int maxPages) {
        try {
            Derived derived = derive(repository, since, today, thresholds, suppress, maxPages);
            return new Result(derived.complete() ? COUNTED : PARTIAL, derived.counted().size(), byCard(derived.counted()));
        } catch (RuntimeException e) {
            return Result.unknown();
        }
    }

    /** The counted cards per card id and severity, in card id then severity order. */
    static List<Entry> byCard(List<LogScenarioCards.Card> counted) {
        Map<String, Integer> counts = new TreeMap<>();
        for (LogScenarioCards.Card c : counted) counts.merge(c.cardId() + "\n" + c.severity(), 1, Integer::sum);
        List<Entry> byCard = new ArrayList<>();
        for (var e : counts.entrySet()) {
            int cut = e.getKey().indexOf('\n');
            byCard.add(new Entry(e.getKey().substring(0, cut), e.getKey().substring(cut + 1), e.getValue()));
        }
        byCard.sort(Comparator.comparing(Entry::cardId).thenComparing(Entry::severity));
        return byCard;
    }
}
