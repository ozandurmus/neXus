package com.securityexpert.nexus.ui2.service.report;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.securityexpert.nexus.ui2.persistence.report.ReportRunStore.RunRow;

/**
 * Reports history filters ({@code reports_r1__history_filters}): the template and state filters, the clamped limit,
 * the keyset cursor over a seeded history with timestamp ties, and the visibility rule applied inside the query.
 */
class ReportHistoryFiltersTest {

    private static final String RAW_VIEWER_ACTOR = "synthetic-secadmin";
    private static final String MASKED_ACTOR = "synthetic-aiview";
    private static final List<String> TEMPLATES = List.of("RPT-01", "RPT-03", "ZM-01");
    private static final List<String> STATES = ReportService.RUN_STATES;

    @TempDir Path root;
    InMemoryReportRunStore runs;
    ReportService service;
    Instant base = Instant.parse("2026-11-01T00:00:00Z");

    @BeforeEach
    void setUp() {
        runs = new InMemoryReportRunStore();
        service = ReportServiceTest.service(runs, ReportServiceTest.store(root), ReportServiceTest.direct());
    }

    /** 250 synthetic runs: five rows share each timestamp; template, state and projection rotate independently. */
    private void seed250() {
        for (int i = 0; i < 250; i++) {
            Instant at = base.plus(Duration.ofMinutes(i / 5));
            UUID id = UUID.randomUUID();
            runs.rows.put(id, new RunRow(id, TEMPLATES.get(i % TEMPLATES.size()), STATES.get(i % STATES.size()),
                    i % 7 == 0 ? "RAW" : "MASKED", "CSV", "{}", "{}", null, null, null, "synthetic-viewer", at, null,
                    at.plus(Duration.ofDays(30))));
        }
    }

    private long visibleTo(boolean raw, String template, String state) {
        return runs.rows.values().stream().filter(r -> (raw || "MASKED".equals(r.projectionMode()))
                && (template == null || template.equals(r.templateId())) && (state == null || state.equals(r.state()))).count();
    }

    @Test
    void filtersByTemplateByStateAndByBoth() {
        seed250();
        var byTemplate = service.history(RAW_VIEWER_ACTOR, false, "RPT-03", null, null, 200);
        assertEquals(visibleTo(true, "RPT-03", null), byTemplate.totalMatching());
        assertTrue(byTemplate.rows().stream().allMatch(r -> r.templateId().equals("RPT-03")));
        var byState = service.history(RAW_VIEWER_ACTOR, false, null, "FAILED", null, 200);
        assertEquals(visibleTo(true, null, "FAILED"), byState.totalMatching());
        assertTrue(byState.rows().stream().allMatch(r -> r.state().equals("FAILED")));
        var both = service.history(RAW_VIEWER_ACTOR, false, "ZM-01", "SUCCEEDED", null, 200);
        assertEquals(visibleTo(true, "ZM-01", "SUCCEEDED"), both.totalMatching());
        assertFalse(both.rows().isEmpty());
        assertTrue(both.rows().stream().allMatch(r -> r.templateId().equals("ZM-01") && r.state().equals("SUCCEEDED")));
        assertNull(both.nextCursor(), "every matching row fits one page");
    }

    @Test
    void anUnknownTemplateOrStateOrCursorIsRefusedWith400() {
        assertEquals("INVALID_TEMPLATE", refusal(() -> service.history(RAW_VIEWER_ACTOR, false, "RPT-99", null, null, 10)).code());
        assertEquals("INVALID_STATE", refusal(() -> service.history(RAW_VIEWER_ACTOR, false, null, "DONE", null, 10)).code());
        assertEquals("INVALID_STATE", refusal(() -> service.history(RAW_VIEWER_ACTOR, false, null, "failed", null, 10)).code());
        for (String cursor : List.of("not a cursor", "bm9waXBl", cursor("2026-11-01T00:00:00Z", "not-a-uuid"),
                cursor("yesterday", UUID.randomUUID().toString()))) {
            var e = refusal(() -> service.history(RAW_VIEWER_ACTOR, false, null, null, cursor, 10));
            assertEquals("INVALID_CURSOR", e.code());
            assertEquals(400, e.status());
        }
        assertEquals(400, refusal(() -> service.history(RAW_VIEWER_ACTOR, false, "RPT-99", null, null, 10)).status());
    }

    private static String cursor(String at, String id) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString((at + "|" + id).getBytes(StandardCharsets.UTF_8));
    }

    private static ReportService.Refusal refusal(org.junit.jupiter.api.function.Executable call) {
        return assertThrows(ReportService.Refusal.class, call);
    }

    @Test
    void aLimitAboveTheMaximumIsClampedNotRefused() {
        seed250();
        var page = service.history(RAW_VIEWER_ACTOR, false, null, null, null, 5000);
        assertEquals(ReportService.HISTORY_MAX_LIMIT, page.rows().size());
        assertNotNull(page.nextCursor());
        assertEquals(250, page.totalMatching());
        assertEquals(1, service.history(RAW_VIEWER_ACTOR, false, null, null, null, 0).rows().size());
    }

    @Test
    void theCursorWalksTwoHundredFiftyRunsWithoutAGapOrARepeat() {
        seed250();
        List<UUID> seen = new ArrayList<>();
        Set<UUID> unique = new HashSet<>();
        String cursor = null;
        int pages = 0;
        do {
            var page = service.history(RAW_VIEWER_ACTOR, false, null, null, cursor, 37);
            assertEquals(250, page.totalMatching(), "the total ignores the cursor");
            for (RunRow r : page.rows()) {
                assertTrue(unique.add(r.runId()), "repeated run " + r.runId());
                seen.add(r.runId());
            }
            cursor = page.nextCursor();
            pages++;
        } while (cursor != null);
        assertEquals(250, seen.size());
        assertEquals(7, pages);
        assertEquals(runs.rows.keySet(), unique);
        // the order is requested_at newest first, ties by ascending run id, across every page boundary
        for (int i = 1; i < seen.size(); i++) {
            RunRow a = runs.rows.get(seen.get(i - 1));
            RunRow b = runs.rows.get(seen.get(i));
            int c = b.requestedAt().compareTo(a.requestedAt());
            assertTrue(c < 0 || (c == 0 && a.runId().toString().compareTo(b.runId().toString()) < 0), "order broken at " + i);
        }
    }

    @Test
    void aPageBoundaryInsideATimestampTieLosesAndRepeatsNothing() {
        seed250();
        // pages of 3 over groups of 5 equal timestamps: every boundary but one falls inside a tie
        Set<UUID> unique = new HashSet<>();
        String cursor = null;
        do {
            var page = service.history(RAW_VIEWER_ACTOR, false, null, "FAILED", cursor, 3);
            page.rows().forEach(r -> assertTrue(unique.add(r.runId())));
            cursor = page.nextCursor();
        } while (cursor != null);
        assertEquals(visibleTo(true, null, "FAILED"), unique.size());
    }

    @Test
    void theLastFullPageHasNoNextCursor() {
        seed250();
        var page = service.history(RAW_VIEWER_ACTOR, false, null, null, null, 200);
        var rest = service.history(RAW_VIEWER_ACTOR, false, null, null, page.nextCursor(), 200);
        assertEquals(50, rest.rows().size());
        assertNull(rest.nextCursor());
    }

    @Test
    void aMaskedCallerNeverSeesARawRunThroughAnyFilterCombination() {
        seed250();
        long maskedTotal = visibleTo(false, null, null);
        assertTrue(maskedTotal < 250);
        List<String> templates = new ArrayList<>(TEMPLATES);
        templates.add(null);
        List<String> states = new ArrayList<>(STATES);
        states.add(null);
        for (String actor : List.of(MASKED_ACTOR, "synthetic-viewer")) {
            boolean replay = actor.equals(MASKED_ACTOR);
            for (String t : templates) {
                for (String s : states) {
                    String cursor = null;
                    long count = 0;
                    do {
                        var page = service.history(actor, replay, t, s, cursor, 11);
                        assertEquals(visibleTo(false, t, s), page.totalMatching(), "total counts only visible rows");
                        assertTrue(page.rows().stream().allMatch(r -> "MASKED".equals(r.projectionMode())), "RAW run leaked");
                        count += page.rows().size();
                        cursor = page.nextCursor();
                    } while (cursor != null);
                    assertEquals(visibleTo(false, t, s), count);
                }
            }
        }
        // a page is full even when RAW rows sit between the masked ones (visibility is applied before the limit)
        assertEquals(10, service.history(MASKED_ACTOR, true, null, null, null, 10).rows().size());
    }
}
