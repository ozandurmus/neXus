package com.securityexpert.nexus.ui2.service.logdetect;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;

import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.securityexpert.nexus.ui2.persistence.logdetect.LogSuppressionRepository.SuppressionRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogTemplateRepository.CatalogRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogTemplateRepository.DeviceStatRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogTemplateRepository.TemplateRow;

/**
 * The template catalog rows carry lines per day, chronic share and active suppressions (LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md
 * section 9): measured numbers or NOT_MEASURED / NO_BASELINE, never a silent zero; counts only, no log text; the clock is injected.
 * Synthetic ids and devices only.
 */
class LogCatalogTemplateStatsTest {
    private static final Instant NOW = Instant.parse("2026-12-01T09:00:00Z");
    private static final String SRC = "cp_messages";
    private static final String V = "cat-1";
    private static final String T_BG = "t" + "0".repeat(30) + "1";
    private static final String T_RARE = "t" + "0".repeat(30) + "2";
    private static final String T_MARKER = "t" + "0".repeat(30) + "3";
    private static final String T_NONE = "t" + "0".repeat(30) + "4";
    private static final LocalDate DAY = LocalDate.of(2026, 11, 20);

    private final AtomicReference<Instant> clockNow = new AtomicReference<>(NOW);
    private LayerBG1GoldenTest.Rig rig;
    private InMemoryLogSuppressionRepository suppressions;
    private LogCatalogAdmin admin;

    private static TemplateRow row(String id, String text, String marker) {
        return new TemplateRow(V, id, SRC, text, text, 4, marker, marker == null ? 0.3 : 1.0, marker == null ? "UNCLASSED" : "MARKER",
                "MEASURED", 100, 3, 10, null);
    }

    private static DeviceStatRow stat(String device, String template, long lines, int presenceDays, int usableDays, double share) {
        return new DeviceStatRow(V, device, SRC, template, "ALL", DAY, DAY, lines, presenceDays, usableDays, share, 0.1, 5, 1, 24);
    }

    private static SuppressionRow dev(String id, String kind, String key, Instant expires, Instant revoked) {
        return new SuppressionRow(id, kind, key, List.of("dev-1"), "synthetic reason", "actor-synthetic", NOW.minusSeconds(3600), expires,
                revoked, revoked == null ? null : "actor-synthetic", revoked == null ? null : "synthetic revoke");
    }

    @BeforeEach
    void setUp(@TempDir Path dir) throws Exception {
        rig = new LayerBG1GoldenTest.Rig(dir);
        suppressions = new InMemoryLogSuppressionRepository();
        suppressions.now = clockNow::get;
        admin = new LogCatalogAdmin(rig.catalogs(), rig.repo, suppressions, Runnable::run, new Clock() {
            @Override public ZoneOffset getZone() { return ZoneOffset.UTC; }
            @Override public Clock withZone(java.time.ZoneId z) { return this; }
            @Override public Instant instant() { return clockNow.get(); }
        });
        List<TemplateRow> rows = List.of(row(T_BG, "kernel: <*> link is down", null), row(T_RARE, "sshd: login failed for <*>", null),
                row(T_MARKER, "kernel: DIMM <*> uncorrectable error", "hw.dimm.uce"), row(T_NONE, "service <*> restarted", null));
        rig.repo.catalogs.put(V, new CatalogRow(V, "FROZEN", null, "{}", LogCatalogBuilder.digest(rows), 4, "{}", NOW, NOW));
        rig.repo.templates.put(V, rows);
        rig.repo.stats.put(V, List.of(
                // background: chronic on two of three devices; 600 + 400 + 30 lines over 10 + 10 + 10 usable days
                stat("dev-1", T_BG, 600, 10, 10, 1.0), stat("dev-2", T_BG, 400, 9, 10, 0.9), stat("dev-3", T_BG, 30, 2, 10, 0.2),
                // rare: one device, seen on 1 of 10 days; another device has too few usable days to be chronic although present daily
                stat("dev-1", T_RARE, 3, 1, 10, 0.1), stat("dev-2", T_RARE, 6, 6, 6, 1.0),
                // a marker template of one device
                stat("dev-1", T_MARKER, 7, 5, 10, 0.5)));
    }

    @SuppressWarnings("unchecked")
    private Map<String, Map<String, Object>> byId() {
        var answer = admin.templates(V, null, null, null);
        assertNull(answer.refusal());
        Map<String, Map<String, Object>> out = new java.util.LinkedHashMap<>();
        for (Map<String, Object> m : (List<Map<String, Object>>) answer.body().get("templates")) out.put((String) m.get("template_id"), m);
        return out;
    }

    @Test
    void linesPerDayIsTheSumOfLinesOverTheSumOfUsableDays() {
        Map<String, Object> bg = byId().get(T_BG);
        assertEquals(34.3, bg.get("lines_per_day"), "1030 lines over 30 device-days, one decimal");
        assertEquals("OK", bg.get("lines_per_day_state"));
        Map<String, Object> rare = byId().get(T_RARE);
        assertEquals(0.6, rare.get("lines_per_day"), "9 lines over 16 device-days");
    }

    @Test
    void chronicShareCountsPresenceOnTheSevenDayRuleAndZeroOfZeroIsNull() {
        Map<String, Object> bg = byId().get(T_BG);
        assertEquals(3, bg.get("stat_devices"));
        assertEquals(2, bg.get("chronic_devices"));
        assertEquals(2.0 / 3.0, (double) bg.get("chronic_share"), 1e-9);
        assertEquals("OK", bg.get("chronic_state"));
        Map<String, Object> rare = byId().get(T_RARE);
        assertEquals(2, rare.get("stat_devices"));
        assertEquals(0, rare.get("chronic_devices"), "6 usable days is under the 7-day minimum; 1 of 10 days is under 80 %");
        assertEquals(0.0, (double) rare.get("chronic_share"));
        Map<String, Object> none = byId().get(T_NONE);
        assertEquals(0, none.get("stat_devices"));
        assertEquals(0, none.get("chronic_devices"));
        assertNull(none.get("chronic_share"), "0 of 0 is not 0 %");
        assertEquals("NO_BASELINE", none.get("chronic_state"));
        assertNull(none.get("lines_per_day"));
        assertEquals("NOT_MEASURED", none.get("lines_per_day_state"));
    }

    @Test
    void onlyActiveSuppressionsOfTheTemplateOrItsMarkerCount() {
        Instant later = NOW.plusSeconds(86400);
        suppressions.rows.add(dev("s1", "TEMPLATE", T_BG, later, null));
        suppressions.rows.add(dev("s2", "TEMPLATE", T_BG, later, null));
        suppressions.rows.add(SuppressionRow.cohort("s3", "TEMPLATE", T_BG, "checkpoint", SRC, "synthetic reason", "actor-synthetic",
                NOW.minusSeconds(60), later, null, null, null));
        suppressions.rows.add(dev("s4", "TEMPLATE", T_BG, NOW.minusSeconds(1), null));
        suppressions.rows.add(dev("s5", "TEMPLATE", T_BG, later, NOW.minusSeconds(30)));
        suppressions.rows.add(dev("s6", "MARKER", "hw.dimm.uce", later, null));
        suppressions.rows.add(dev("s7", "MARKER", "hw.other", later, null));
        suppressions.rows.add(dev("s8", "TEMPLATE", T_RARE, later, null));
        Map<String, Map<String, Object>> rows = byId();
        assertEquals(3, rows.get(T_BG).get("active_suppressions"), "two device rules and one cohort rule; expired and revoked do not count");
        assertEquals(1, rows.get(T_MARKER).get("active_suppressions"), "a marker rule counts through marker_id");
        assertEquals(1, rows.get(T_RARE).get("active_suppressions"));
        assertEquals(0, rows.get(T_NONE).get("active_suppressions"), "measured zero");
        assertEquals("OK", rows.get(T_NONE).get("suppressions_state"));
    }

    @Test
    void theClockDecidesTheExpiryEdge() {
        suppressions.rows.add(dev("s1", "TEMPLATE", T_BG, NOW.plusSeconds(1), null));
        assertEquals(1, byId().get(T_BG).get("active_suppressions"), "one second before expiry");
        clockNow.set(NOW.plusSeconds(1));
        assertEquals(0, byId().get(T_BG).get("active_suppressions"), "at the expiry instant it is expired");
        clockNow.set(NOW.plusSeconds(2));
        assertEquals(0, byId().get(T_BG).get("active_suppressions"), "one second after");
    }

    @Test
    void aFailingStatReadIsNotMeasuredNeverZero() {
        rig.repo.failStatAggregates = true;
        Map<String, Object> bg = byId().get(T_BG);
        assertNull(bg.get("lines_per_day"));
        assertEquals("NOT_MEASURED", bg.get("lines_per_day_state"));
        assertNull(bg.get("stat_devices"));
        assertNull(bg.get("chronic_devices"));
        assertNull(bg.get("chronic_share"));
        assertEquals("NOT_MEASURED", bg.get("chronic_state"));
        assertEquals("OK", bg.get("suppressions_state"), "the suppression read is independent");
    }

    @Test
    void aFailingSuppressionReadIsNotMeasuredNeverZero() {
        var failing = new InMemoryLogSuppressionRepository() {
            @Override
            public List<SuppressionRow> list(boolean includeInactive, Instant at) {
                throw new IllegalStateException("suppression read failed");
            }
        };
        admin = new LogCatalogAdmin(rig.catalogs(), rig.repo, failing, Runnable::run, Clock.fixed(NOW, ZoneOffset.UTC));
        Map<String, Object> bg = byId().get(T_BG);
        assertNull(bg.get("active_suppressions"));
        assertEquals("NOT_MEASURED", bg.get("suppressions_state"));
        assertEquals("OK", bg.get("lines_per_day_state"));
    }

    @Test
    void theAnswerCarriesCountsAndWordsOfTheStoredFormOnlyAndTheSentenceSaysWhatIsCounted() {
        var answer = admin.templates(V, null, null, null);
        String note = (String) answer.body().get("note");
        assertEquals(true, note.contains("device-days") && note.contains("80 %") && note.contains("7 usable days"), note);
        for (Map<String, Object> m : byId().values()) {
            assertFalse(m.containsKey("line"), "no log line");
            assertFalse(m.containsKey("lines"), "no log lines");
            for (String key : m.keySet()) assertFalse(key.contains("text") && !key.equals("template_text"), key);
        }
        // the paging and filters are untouched
        assertEquals(1, ((Collection<?>) admin.templates(V, SRC, "link is down", 5).body().get("templates")).size());
        assertEquals(3, admin.templates(V, null, null, 1).body().get("more"));
    }
}
