package com.securityexpert.nexus.ui2.service.logdetect;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;

import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.Pointer;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.Settings;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogTemplateRepository.CatalogRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogTemplateRepository.CountRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogTemplateRepository.TemplateIndexState;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogTemplateRepository.TemplateRow;
import com.securityexpert.nexus.ui2.service.logdetect.LogTemplateController;
import com.securityexpert.nexus.ui2.service.privacy.PrivacyMaskingResponseBodyAdvice;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;

/**
 * The controller of the fleet rare-events view and its masking: the same closed fields for every caller, a closed refusal
 * body, and, for the aiview persona, the device names of the detail answer replaced by pseudonyms (opaque ids unchanged).
 */
class LogTemplateControllerMaskingTest {
    private static final Instant NOW = Instant.parse("2026-11-20T09:00:00Z");
    private static final LocalDate TODAY = LocalDate.of(2026, 11, 20);
    private static final String SRC = "cp_messages";
    private static final String TID = "t" + "0".repeat(30) + "1";
    private static final String RAW_NAME = "synth-gw-payments-01";

    private final InMemoryLogDetectionRepository p1 = new InMemoryLogDetectionRepository();
    private final InMemoryLogTemplateRepository repo = new InMemoryLogTemplateRepository(p1);
    private final LogTemplateController controller = new LogTemplateController(new LogRareTemplateReadService(p1, repo,
            ids -> Map.of("dev-1", RAW_NAME), Clock.fixed(NOW, ZoneOffset.UTC)));

    private void fixture() {
        p1.settings = new Settings(true, null, null, null, true);
        repo.catalogs.put("cat-1", new CatalogRow("cat-1", "FROZEN", null, "{}", "a".repeat(64), 1, "{}", NOW, NOW));
        repo.templates.put("cat-1", List.of(new TemplateRow("cat-1", TID, SRC, "kernel: <*> link is down", "m", 4, null, 0.3, "UNCLASSED",
                "PROVISIONAL", 10, 1, 10, null)));
        for (int d = 1; d <= 10; d++) {
            for (int i = 1; i <= 19; i++) {
                LocalDate day = TODAY.minusDays(i);
                repo.states.put("c-" + d + "-" + day, new TemplateIndexState("c-" + d + "-" + day, "cat-1", "logmask-v8", "norm-v1",
                        "dev-" + d, SRC, "job", day, "INDEXED", 10, 10, 0, 0));
            }
        }
        for (int i = 1; i <= 5; i++) {
            LocalDate day = TODAY.minusDays(i);
            repo.counts.add(new CountRow("cnt-" + i, "c-1-" + day, "cat-1", "dev-1", SRC, TID, false, day.atTime(2, 0), 0.3, null, 3,
                    day.atTime(2, 0), day.atTime(2, 5), List.of(new Pointer("c", 1, 2))));
        }
    }

    private static PrivacyMaskingResponseBodyAdvice advice() {
        byte[] key = new byte[32];
        byte[] seed = String.join("-", "synth", "rare", "mask", "key").getBytes(StandardCharsets.UTF_8);
        System.arraycopy(seed, 0, key, 0, seed.length);
        return new PrivacyMaskingResponseBodyAdvice(new SubnetPreservingIpMasker(key), new TopologyNamePseudonymizer(key));
    }

    @Test
    @SuppressWarnings("unchecked")
    void theDetailAnswerIsTheSameClosedShapeAndAiviewSeesPseudonymsForTheDeviceNames() {
        fixture();
        var response = controller.one(TID, 7);
        assertEquals(HttpStatus.OK, response.getStatusCode());
        Map<String, Object> raw = response.getBody();
        Map<String, Object> template = (Map<String, Object>) raw.get("template");
        List<Map<String, Object>> devices = (List<Map<String, Object>>) template.get("device_list");
        assertEquals(RAW_NAME, devices.get(0).get("hostname"));
        assertEquals("dev-1", devices.get(0).get("device_id"));

        Map<String, Object> masked = (Map<String, Object>) advice().maskObject(raw, null);
        Map<String, Object> maskedTemplate = (Map<String, Object>) masked.get("template");
        assertEquals(template.keySet(), maskedTemplate.keySet(), "aiview gets the same closed fields");
        List<Map<String, Object>> maskedDevices = (List<Map<String, Object>>) maskedTemplate.get("device_list");
        assertEquals("dev-1", maskedDevices.get(0).get("device_id"), "opaque ids are unchanged");
        assertNotEquals(RAW_NAME, maskedDevices.get(0).get("hostname"));
        assertTrue(String.valueOf(maskedDevices.get(0).get("hostname")).startsWith("FW-"), String.valueOf(maskedDevices.get(0).get("hostname")));
        assertFalse(masked.toString().contains(RAW_NAME), "the raw device name appears nowhere in the masked body");
        List<Map<String, Object>> examples = (List<Map<String, Object>>) template.get("examples");
        List<Map<String, Object>> maskedExamples = (List<Map<String, Object>>) maskedTemplate.get("examples");
        assertEquals(1, examples.size());
        assertEquals(RAW_NAME, examples.get(0).get("device"));
        assertNotEquals(RAW_NAME, maskedExamples.get(0).get("device"), "the example's device is a pseudonym for aiview");
        assertTrue(String.valueOf(maskedExamples.get(0).get("device")).startsWith("FW-"));
        assertEquals(examples.get(0).get("chunk_id"), maskedExamples.get(0).get("chunk_id"), "the pointer is untouched");
        assertEquals(template.get("examples_state"), maskedTemplate.get("examples_state"));
        assertEquals(raw.get("state"), masked.get("state"));
        assertEquals(template.get("devices"), maskedTemplate.get("devices"), "counts are untouched");
    }

    @Test
    void theListAnswersAndARefusalIsAClosedCodeThatEchoesNothing() {
        fixture();
        var ok = controller.rare(null, null, null, null);
        assertEquals(HttpStatus.OK, ok.getStatusCode());
        assertEquals("OK", ok.getBody().get("state"));
        var refused = controller.rare(true, 99, "<script>", null);
        assertEquals(HttpStatus.BAD_REQUEST, refused.getStatusCode());
        assertEquals(java.util.Set.of("code", "error", "message"), refused.getBody().keySet());
        assertEquals("DAYS_INVALID", refused.getBody().get("code"));
        var badSource = controller.rare(true, 7, "<script>", null);
        assertEquals("SOURCE_INVALID", badSource.getBody().get("code"));
        assertFalse(badSource.getBody().toString().contains("script"), "the input is not echoed");
        var missing = controller.one("t" + "9".repeat(31), 7);
        assertEquals(HttpStatus.NOT_FOUND, missing.getStatusCode());
        assertEquals("TEMPLATE_NOT_FOUND", missing.getBody().get("code"));
    }

    @Test
    @SuppressWarnings("unchecked")
    void theDeviceRouteListsOneDevicesTemplatesMaskedForAiviewAndTheRouteWithoutItIsUnchanged() {
        fixture();
        var response = controller.list(null, 7, null, null, "dev-1");
        assertEquals(HttpStatus.OK, response.getStatusCode());
        Map<String, Object> raw = response.getBody();
        assertEquals("OK", raw.get("device_state"));
        List<Map<String, Object>> rows = (List<Map<String, Object>>) raw.get("templates");
        assertEquals(1, rows.size());
        assertEquals(TID, rows.get(0).get("template_id"));
        assertEquals(15L, rows.get(0).get("lines"));
        assertEquals(RAW_NAME, ((Map<String, Object>) raw.get("device")).get("hostname"));

        Map<String, Object> masked = (Map<String, Object>) advice().maskObject(raw, null);
        Map<String, Object> maskedDevice = (Map<String, Object>) masked.get("device");
        assertEquals("dev-1", maskedDevice.get("device_id"), "opaque ids are unchanged");
        assertTrue(String.valueOf(maskedDevice.get("hostname")).startsWith("FW-"), String.valueOf(maskedDevice.get("hostname")));
        assertFalse(masked.toString().contains(RAW_NAME), "the raw device name appears nowhere in the masked body");
        List<Map<String, Object>> maskedRows = (List<Map<String, Object>>) masked.get("templates");
        assertEquals(TID, maskedRows.get(0).get("template_id"));
        assertEquals(15L, maskedRows.get(0).get("lines"), "counts are untouched");

        var fleet = controller.list(true, 7, null, null, null);
        assertEquals("OK", fleet.getBody().get("state"));
        assertFalse(fleet.getBody().containsKey("device_state"), "without device_id the answer is the fleet view");
        assertEquals(controller.rare(true, 7, null, null).getBody(), fleet.getBody());

        var refused = controller.list(null, 7, null, null, "../x");
        assertEquals(HttpStatus.BAD_REQUEST, refused.getStatusCode());
        assertEquals("DEVICE_ID_INVALID", refused.getBody().get("code"));
        assertFalse(refused.getBody().toString().contains("../x"), "the input is not echoed");
    }
}
