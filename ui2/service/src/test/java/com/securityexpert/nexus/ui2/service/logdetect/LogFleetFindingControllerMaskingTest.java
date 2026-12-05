package com.securityexpert.nexus.ui2.service.logdetect;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.Pointer;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.Settings;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogTemplateRepository.CatalogRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogTemplateRepository.CountRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogTemplateRepository.TemplateIndexState;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogTemplateRepository.TemplateRow;
import com.securityexpert.nexus.ui2.service.logdetect.LogFleetFindingController;
import com.securityexpert.nexus.ui2.service.logdetect.LogTemplateController;
import com.securityexpert.nexus.ui2.service.privacy.PrivacyMaskingResponseBodyAdvice;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;

/**
 * The controller of the fleet log findings view: the literal path wins over {@code /{templateId}}, the refusal body is a closed
 * code, and for the aiview persona the device names are pseudonyms while the opaque ids, the counts and the vocabulary form
 * stay (no device name and no line text in the masked body).
 */
class LogFleetFindingControllerMaskingTest {
    private static final Instant NOW = Instant.parse("2026-11-20T09:00:00Z");
    private static final LocalDate TODAY = LocalDate.of(2026, 11, 20);
    private static final String SRC = LogEvidenceExtractor.SOURCE_MESSAGES;
    private static final String TID = "t" + "0".repeat(30) + "1";
    private static final String FORM = "update service <*> failed";
    private static final String RAW_NAME = "synth-gw-payments-01";

    private final InMemoryLogDetectionRepository p1 = new InMemoryLogDetectionRepository();
    private final InMemoryLogTemplateRepository repo = new InMemoryLogTemplateRepository(p1);
    private final Clock clock = Clock.fixed(NOW, ZoneOffset.UTC);
    private final LogFleetFindingController controller = new LogFleetFindingController(new LogFleetFindingReadService(p1, repo,
            ids -> Map.of("dev-1", RAW_NAME, "dev-2", RAW_NAME + "-b", "dev-3", RAW_NAME + "-c"),
            ids -> Map.of("dev-1", new LogFleetFindingReadService.DeviceFact("check_point", "model-A"),
                    "dev-2", new LogFleetFindingReadService.DeviceFact("check_point", "model-A"),
                    "dev-3", new LogFleetFindingReadService.DeviceFact("check_point", "model-A")), clock));

    private void fixture() {
        p1.settings = new Settings(true, null, null, null, true);
        repo.catalogs.put("cat-1", new CatalogRow("cat-1", "FROZEN", null, "{}", "a".repeat(64), 1, "{}", NOW, NOW));
        repo.templates.put("cat-1", List.of(new TemplateRow("cat-1", TID, SRC, FORM, "m", 4, null, 0.3, "UNCLASSED",
                "PROVISIONAL", 10, 1, 10, null)));
        for (int d = 1; d <= 10; d++) {
            for (int i = 1; i <= 19; i++) {
                LocalDate day = TODAY.minusDays(i);
                repo.states.put("c-" + d + "-" + day, new TemplateIndexState("c-" + d + "-" + day, "cat-1", "logmask-v8", "norm-v1",
                        "dev-" + d, SRC, "job", day, "INDEXED", 10, 10, 0, 0));
            }
        }
        LocalDate day = TODAY.minusDays(1);
        for (int d = 1; d <= 3; d++) {
            repo.counts.add(new CountRow("cnt-" + d, "c-" + d + "-" + day, "cat-1", "dev-" + d, SRC, TID, false, day.atTime(2, 0), 0.3,
                    null, 3, day.atTime(2, 0), day.atTime(2, 5), List.of(new Pointer("c", 1, 2))));
        }
    }

    private static PrivacyMaskingResponseBodyAdvice advice() {
        byte[] key = new byte[32];
        byte[] seed = String.join("-", "synth", "fleet", "mask", "key").getBytes(StandardCharsets.UTF_8);
        System.arraycopy(seed, 0, key, 0, seed.length);
        return new PrivacyMaskingResponseBodyAdvice(new SubnetPreservingIpMasker(key), new TopologyNamePseudonymizer(key));
    }

    @Test
    @SuppressWarnings("unchecked")
    void aiviewSeesPseudonymsForTheDeviceNamesAndTheSameClosedFields() {
        fixture();
        var response = controller.fleetFindings(null, null);
        assertEquals(HttpStatus.OK, response.getStatusCode());
        Map<String, Object> raw = response.getBody();
        List<Map<String, Object>> rows = (List<Map<String, Object>>) raw.get("fleet_findings");
        assertEquals(1, rows.size());
        List<Map<String, Object>> devices = (List<Map<String, Object>>) rows.get(0).get("device_list");
        assertEquals(3, devices.size());
        assertEquals(RAW_NAME, devices.get(0).get("hostname"));

        Map<String, Object> masked = (Map<String, Object>) advice().maskObject(raw, null);
        List<Map<String, Object>> maskedRows = (List<Map<String, Object>>) masked.get("fleet_findings");
        assertEquals(rows.get(0).keySet(), maskedRows.get(0).keySet(), "aiview gets the same closed fields");
        List<Map<String, Object>> maskedDevices = (List<Map<String, Object>>) maskedRows.get(0).get("device_list");
        assertEquals("dev-1", maskedDevices.get(0).get("device_id"), "opaque ids are unchanged");
        assertNotEquals(RAW_NAME, maskedDevices.get(0).get("hostname"));
        assertTrue(String.valueOf(maskedDevices.get(0).get("hostname")).startsWith("FW-"), String.valueOf(maskedDevices.get(0).get("hostname")));
        assertFalse(masked.toString().contains(RAW_NAME), "the raw device name appears nowhere in the masked body");
        assertEquals(FORM, maskedRows.get(0).get("template_text"), "the vocabulary form is kept");
        assertEquals(rows.get(0).get("devices"), maskedRows.get(0).get("devices"), "counts are untouched");
        assertEquals("PROVISIONAL", masked.get("thresholdState"));
    }

    @Test
    void aRefusalIsAClosedCodeThatEchoesNothing() {
        fixture();
        var bad = controller.fleetFindings("<script>", null);
        assertEquals(HttpStatus.BAD_REQUEST, bad.getStatusCode());
        assertEquals(java.util.Set.of("code", "error", "message"), bad.getBody().keySet());
        assertEquals("SOURCE_INVALID", bad.getBody().get("code"));
        assertFalse(bad.getBody().toString().contains("script"), "the input is not echoed");
        assertEquals("LIMIT_INVALID", controller.fleetFindings(null, 0).getBody().get("code"));
    }

    @Test
    void theLiteralPathWinsOverTheTemplateIdPathVariable() throws Exception {
        fixture();
        var rare = new LogTemplateController(new LogRareTemplateReadService(p1, repo, ids -> Map.of(), clock));
        MockMvc mvc = MockMvcBuilders.standaloneSetup(rare, controller).build();
        mvc.perform(get("/api/v2/log-templates/fleet-findings")).andExpect(status().isOk())
                .andExpect(jsonPath("$.thresholdState").value("PROVISIONAL"))
                .andExpect(jsonPath("$.fleet_findings[0].template_id").value(TID));
        // the template route still serves a template id (a closed 404 for an unknown one proves it was routed there)
        mvc.perform(get("/api/v2/log-templates/" + "t" + "9".repeat(31))).andExpect(status().isNotFound())
                .andExpect(jsonPath("$.code").value("TEMPLATE_NOT_FOUND"));
        mvc.perform(get("/api/v2/log-templates/fleet-findings").param("limit", "0")).andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("LIMIT_INVALID"));
    }
}
