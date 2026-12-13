package com.securityexpert.nexus.ui2.service.logdetect;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.LocalDate;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.List;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.FindingRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.Pointer;

/**
 * The layer C card volume: the page bound, the state words and which cards are counted. No clock: the window is passed in;
 * synthetic devices only.
 */
class LogCardVolumeTest {
    private static final LocalDate TODAY = LocalDate.of(2026, 12, 10);
    private static final LocalDate SINCE = TODAY.minusDays(6);
    private static final String TANGO = "FW-TANGO-04";
    private static final LogScenarioCards.Thresholds T = LogScenarioCards.Thresholds.DEFAULTS;
    private static final java.util.function.BiFunction<List<LogScenarioCards.Card>, List<FindingRow>, List<LogScenarioCards.Card>> NO_SUPPRESSION =
            (cards, rows) -> cards;
    private int seq;

    /** A repository that answers every page from {@code pages} (index = page), and records the offsets it was asked for. */
    private static final class Paged extends InMemoryLogDetectionRepository {
        final List<List<FindingRow>> pages;
        final List<Integer> asked = new ArrayList<>();

        Paged(List<List<FindingRow>> pages) {
            this.pages = pages;
        }

        @Override
        public List<FindingRow> findingsOfMarkers(Collection<String> markerIds, LocalDate sinceDay, int limit, int offset) {
            asked.add(offset);
            int page = offset / LogCardVolume.PAGE;
            return page < pages.size() ? pages.get(page) : List.of();
        }
    }

    private FindingRow disk(String device, LocalDate day) {
        String id = String.format("%032x", ++seq);
        return new FindingRow(id, device, "cp_messages", "layer-a-severity", "p1-1", "MARKER", "io.error", "sda", day, day.atTime(1, 0),
                day.atTime(3, 0), "ATTENTION", "WEIGHT_AT_LEAST_0_5", 0.8, "PROVISIONAL", 4, 3, 30, 0, 0, 0, 0, false, false, List.of(),
                "0123456789abcdef", "EVALUATED", List.of(new Pointer("c1", 1, 2)), "logmask-v8", "markers-p1-1", "p1-config-1", "OPEN", null,
                null, Instant.EPOCH, Instant.EPOCH, null);
    }

    private LogScenarioCards.Card card(String id, String severity, String state, String review, int n) {
        return new LogScenarioCards.Card(id, "n", "FW-SYN-" + n, TODAY, severity, "R", "PROVISIONAL", List.of(), List.of(), "a", List.of(), state,
                null, review);
    }

    private static List<FindingRow> filler(int n, FindingRow row) {
        return new ArrayList<>(Collections.nCopies(n, row));
    }

    @Test
    void aShortFirstPageIsCountedAndStopsReading() {
        Paged repo = new Paged(List.of(List.of(disk(TANGO, TODAY))));
        var r = LogCardVolume.read(repo, SINCE, TODAY, T, NO_SUPPRESSION);
        assertEquals(LogCardVolume.COUNTED, r.state());
        assertEquals(1, r.cards());
        assertEquals(List.of(0), repo.asked, "a page shorter than the page size is the last page");
        assertEquals(List.of(new LogCardVolume.Entry("card.disk", "ATTENTION", 1)), r.byCard());
    }

    @Test
    void theLastPageOfTheBoundBeingFullIsPartialAndNeverReadsPastTheBound() {
        FindingRow row = disk(TANGO, TODAY);
        Paged repo = new Paged(List.of(filler(LogCardVolume.PAGE, row), filler(LogCardVolume.PAGE, row)));
        var r = LogCardVolume.read(repo, SINCE, TODAY, T, NO_SUPPRESSION, 2);
        assertEquals(LogCardVolume.PARTIAL, r.state());
        assertEquals(1, r.cards());
        assertEquals(List.of(0, LogCardVolume.PAGE), repo.asked, "two pages, no third");
        // the default bound is the notifier's five pages
        Paged many = new Paged(Collections.nCopies(10, filler(LogCardVolume.PAGE, row)));
        assertEquals(LogCardVolume.PARTIAL, LogCardVolume.read(many, SINCE, TODAY, T, NO_SUPPRESSION).state());
        assertEquals(5, many.asked.size());
    }

    @Test
    void aFullPageFollowedByAShortOneIsCounted() {
        FindingRow row = disk(TANGO, TODAY);
        Paged repo = new Paged(List.of(filler(LogCardVolume.PAGE, row), List.of(disk("FW-JULIET-06", TODAY))));
        var r = LogCardVolume.read(repo, SINCE, TODAY, T, NO_SUPPRESSION, 2);
        assertEquals(LogCardVolume.COUNTED, r.state());
        assertEquals(2, r.cards());
    }

    @Test
    void aReadOrDeriveFailureIsUnknownNeverZero() {
        Paged repo = new Paged(List.of(List.of(disk(TANGO, TODAY))));
        var derive = LogCardVolume.read(repo, SINCE, TODAY, T, (cards, rows) -> {
            throw new IllegalStateException("synthetic");
        });
        assertEquals(LogCardVolume.UNKNOWN, derive.state());
        assertNull(derive.cards());
        assertTrue(derive.byCard().isEmpty());
        InMemoryLogDetectionRepository broken = new InMemoryLogDetectionRepository() {
            @Override
            public List<FindingRow> findingsOfMarkers(Collection<String> markerIds, LocalDate sinceDay, int limit, int offset) {
                throw new IllegalStateException("synthetic");
            }
        };
        var read = LogCardVolume.read(broken, SINCE, TODAY, T, NO_SUPPRESSION);
        assertEquals(LogCardVolume.UNKNOWN, read.state());
        assertNull(read.cards());
    }

    @Test
    void rowsOutsideTheWindowAreNotDerived() {
        Paged repo = new Paged(List.of(List.of(disk(TANGO, SINCE.minusDays(1)), disk(TANGO, TODAY.plusDays(1)))));
        var r = LogCardVolume.read(repo, SINCE, TODAY, T, NO_SUPPRESSION);
        assertEquals(LogCardVolume.COUNTED, r.state());
        assertEquals(0, r.cards());
        assertTrue(r.byCard().isEmpty());
    }

    @Test
    void onlyRaisedAttentionOrCriticalCardsThatAreNotSuppressedAreCountedPerIdAndSeverity() {
        Paged repo = new Paged(List.of(List.of()));
        var r = LogCardVolume.read(repo, SINCE, TODAY, T, (cards, rows) -> List.of(
                card("card.memory.dimm", "CRITICAL", LogScenarioCards.RAISED, "OPEN", 1),
                card("card.memory.dimm", "ATTENTION", LogScenarioCards.RAISED, "OPEN", 2),
                card("card.memory.dimm", "ATTENTION", LogScenarioCards.RAISED, "ACKNOWLEDGED", 3),
                card("card.memory.dimm", "ATTENTION", LogScenarioCards.RAISED, "SUPPRESSED", 4),
                card("card.memory.dimm", null, LogScenarioCards.NOT_EVALUATED, "OPEN", 5),
                card("card.disk", "INFO", LogScenarioCards.RAISED, "OPEN", 6),
                card("card.disk", "ATTENTION", LogScenarioCards.RAISED, "OPEN", 7)));
        assertEquals(LogCardVolume.COUNTED, r.state());
        assertEquals(4, r.cards());
        assertEquals(List.of(new LogCardVolume.Entry("card.disk", "ATTENTION", 1), new LogCardVolume.Entry("card.memory.dimm", "ATTENTION", 2),
                new LogCardVolume.Entry("card.memory.dimm", "CRITICAL", 1)), r.byCard());
    }

    @Test
    void anEntryNamesTheCardAndCarriesNoDeviceOrDay() {
        var m = new LogCardVolume.Entry("card.disk", "ATTENTION", 2).toMap();
        assertEquals(List.of("card_id", "name", "severity", "cards"), new ArrayList<>(m.keySet()));
        assertEquals("Disk I/O errors or read-only filesystem", m.get("name"));
    }
}
