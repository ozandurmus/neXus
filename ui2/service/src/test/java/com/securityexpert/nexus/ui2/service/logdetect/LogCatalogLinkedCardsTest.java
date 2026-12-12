package com.securityexpert.nexus.ui2.service.logdetect;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeSet;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.FindingRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.Pointer;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogTemplateRepository.CatalogRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogTemplateRepository.TemplateRow;
import com.securityexpert.nexus.ui2.service.logdetect.LogScenarioCards.Card;
import com.securityexpert.nexus.ui2.service.logdetect.LogScenarioCards.Lookups;
import com.securityexpert.nexus.ui2.service.privacy.PrivacyMaskingResponseBodyAdvice;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;

/**
 * Catalog templates name the scenario cards their marker feeds (LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md section 9, linked
 * cards). The marker-to-card pairs are asserted against the derivation itself, so a change to either side fails here.
 * Synthetic ids and devices only.
 */
class LogCatalogLinkedCardsTest {
    private static final Instant NOW = Instant.parse("2026-12-01T09:00:00Z");
    private static final LocalDate DAY = LocalDate.of(2026, 11, 24);
    private static final String SRC = "cp_messages";
    private static final String V = "cat-1";

    private LayerBG1GoldenTest.Rig rig;
    private LogCatalogAdmin admin;

    private int seq;

    private FindingRow row(String id, String marker, String token, long lines, int peak) {
        return new FindingRow(id, "FW-TANGO-04", SRC, "layer-a-severity", "p1-1", "MARKER", marker, token, DAY, DAY.atTime(1, 0),
                DAY.atTime(3, 0), "ATTENTION", "WEIGHT_AT_LEAST_0_5", 0.8, "PROVISIONAL", lines, peak, 30, 0, 0, 0, 0, false, false, List.of(),
                "0123456789abcdef", "EVALUATED", List.of(new Pointer("c1", 1, 2)), "logmask-v8", "markers-p1-1", "p1-config-1", "OPEN", null,
                null, Instant.EPOCH, Instant.EPOCH);
    }

    private static TemplateRow template(int n, String marker) {
        return new TemplateRow(V, "t" + "0".repeat(30) + n, SRC, "kernel: synthetic line " + n, "m", 4, marker, marker == null ? 0.3 : 1.0,
                marker == null ? "UNCLASSED" : "MARKER", "MEASURED", 100, 3, 10, null);
    }

    @BeforeEach
    void setUp(@TempDir Path dir) throws Exception {
        rig = new LayerBG1GoldenTest.Rig(dir);
        admin = new LogCatalogAdmin(rig.catalogs(), rig.repo, new InMemoryLogSuppressionRepository(), Runnable::run,
                Clock.fixed(NOW, ZoneOffset.UTC));
        List<TemplateRow> rows = new ArrayList<>();
        int n = 1;
        for (String marker : LogScenarioCards.INPUT_MARKERS) rows.add(template(n++, marker));
        rows.add(template(n++, "hw.dimm.uce")); // a marker no derived card reads
        rows.add(template(n, null)); // an unclassed template
        rig.repo.catalogs.put(V, new CatalogRow(V, "FROZEN", null, "{}", LogCatalogBuilder.digest(rows), 4, "{}", NOW, NOW));
        rig.repo.templates.put(V, rows);
    }

    @Test
    void everyInputMarkerMapsToTheCardsItsDerivationReads() {
        // A raised card of each kind (a UE row; a read-only filesystem row) plus one probe row of the marker under test:
        // the cards whose finding ids hold the probe are exactly the cards derive reads that marker for.
        for (String marker : LogScenarioCards.INPUT_MARKERS) {
            String probe = String.format("%032x", ++seq);
            List<FindingRow> rows = List.of(row(String.format("%032x", ++seq), "hw.edac.ue", "DIMM_A1", 1, 1),
                    row(String.format("%032x", ++seq), "fs.readonly", "sda", 1, 1), row(probe, marker, "DIMM_B2", 1, 1));
            List<String> derived = new ArrayList<>();
            for (Card c : LogScenarioCards.derive(rows, Lookups.NONE)) if (c.findingIds().contains(probe)) derived.add(c.cardId());
            assertEquals(derived, LogScenarioCards.cardsForMarker(marker), "marker " + marker);
            assertTrue(LogScenarioCards.cardsForMarker(marker).size() >= 1, "marker " + marker + " feeds at least one card");
        }
        assertEquals(List.of("card.memory.dimm"), LogScenarioCards.cardsForMarker("hw.mce"));
        assertEquals(List.of("card.disk"), LogScenarioCards.cardsForMarker("io.error"));
    }

    @Test
    void anUnreadOrMissingMarkerMapsToNothingAndTheRebootCardIsNeverListed() {
        assertEquals(List.of(), LogScenarioCards.cardsForMarker("hw.dimm.uce"));
        assertEquals(List.of(), LogScenarioCards.cardsForMarker("kern.boot"));
        assertEquals(List.of(), LogScenarioCards.cardsForMarker(""));
        assertEquals(List.of(), LogScenarioCards.cardsForMarker(null));
        for (String marker : LogScenarioCards.INPUT_MARKERS) {
            assertTrue(!LogScenarioCards.cardsForMarker(marker).contains(LogScenarioCards.CARD_REBOOT_UNEXPECTED_ID));
        }
        assertNull(LogScenarioCards.cardName(LogScenarioCards.CARD_REBOOT_UNEXPECTED_ID));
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
    @SuppressWarnings("unchecked")
    void theTemplatesAnswerCarriesLinkedCardsAnExplicitEmptyListWhenNoneAreFed() {
        Map<String, Map<String, Object>> byId = byId();
        Map<String, Object> ue = byId.get("t" + "0".repeat(30) + (LogScenarioCards.INPUT_MARKERS.indexOf("hw.edac.ue") + 1));
        assertEquals("hw.edac.ue", ue.get("marker_id"));
        assertEquals(List.of(Map.of("card_id", "card.memory.dimm", "name", "DIMM memory errors")), ue.get("linked_cards"));
        Map<String, Object> io = byId.get("t" + "0".repeat(30) + (LogScenarioCards.INPUT_MARKERS.indexOf("io.error") + 1));
        assertEquals(List.of(Map.of("card_id", "card.disk", "name", "Disk I/O errors or read-only filesystem")), io.get("linked_cards"));
        int n = LogScenarioCards.INPUT_MARKERS.size();
        assertEquals(List.of(), byId.get("t" + "0".repeat(30) + (n + 1)).get("linked_cards"), "a marker no card reads");
        Map<String, Object> unclassed = byId.get("t" + "0".repeat(30) + (n + 2));
        assertTrue(unclassed.containsKey("linked_cards"), "the key is never absent");
        assertEquals(List.of(), unclassed.get("linked_cards"));
        for (Map<String, Object> m : byId.values()) {
            for (Map<String, Object> c : (List<Map<String, Object>>) m.get("linked_cards")) {
                assertEquals(new TreeSet<>(List.of("card_id", "name")), new TreeSet<>(c.keySet()));
            }
        }
    }

    @Test
    @SuppressWarnings("unchecked")
    void theAiviewMaskedAnswerShowsTheSameCardWords() {
        byte[] key = new byte[32];
        byte[] seed = String.join("-", "synth", "card", "mask", "key").getBytes(StandardCharsets.UTF_8);
        System.arraycopy(seed, 0, key, 0, seed.length);
        var advice = new PrivacyMaskingResponseBodyAdvice(new SubnetPreservingIpMasker(key), new TopologyNamePseudonymizer(key));
        Map<String, Object> raw = admin.templates(V, null, null, null).body();
        Map<String, Object> masked = (Map<String, Object>) advice.maskObject(raw, null);
        List<Map<String, Object>> a = (List<Map<String, Object>>) raw.get("templates");
        List<Map<String, Object>> b = (List<Map<String, Object>>) masked.get("templates");
        assertEquals(a.size(), b.size());
        for (int i = 0; i < a.size(); i++) assertEquals(a.get(i).get("linked_cards"), b.get(i).get("linked_cards"));
    }
}
