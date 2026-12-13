package com.securityexpert.nexus.ui2.service.logdetect;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Clock;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.springframework.http.ResponseEntity;

import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.CoverageRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.FindingRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.Pointer;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogTemplateRepository.CatalogRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogTemplateRepository.CountRow;

/**
 * The backtest route's input rules: {@code days} above 30 or below 1, a value that is not a whole number, a bad
 * {@code budget_seconds}, {@code max_devices} or {@code device_id} are refused 400 with a named code (never clamped); no frozen
 * catalog is a 200 with the named reason NO_FROZEN_CATALOG, not an error.
 */
class LogBacktestControllerTest {
    private final InMemoryLogDetectionRepository p1 = new InMemoryLogDetectionRepository();
    private final InMemoryLogTemplateRepository repo = new InMemoryLogTemplateRepository(p1);
    private final LogBacktestController controller = new LogBacktestController(new LogBacktestService(p1, repo,
            (version, device, source, day) -> List.of(), Clock.fixed(Instant.parse("2026-12-06T10:00:00Z"), ZoneOffset.UTC), System::nanoTime));

    private static String code(ResponseEntity<Map<String, Object>> response) {
        return String.valueOf(response.getBody().get("code"));
    }

    @Test
    void defaultsAnswerOkWithTheNamedReasonWhenNoCatalogIsFrozen() {
        ResponseEntity<Map<String, Object>> response = controller.backtest(null, null, null, null);
        assertEquals(200, response.getStatusCode().value());
        assertEquals("NOT_EVALUABLE", response.getBody().get("status"));
        assertEquals("NO_FROZEN_CATALOG", response.getBody().get("reason"));
        assertEquals(30, response.getBody().get("days_requested"));
        assertTrue(response.getHeaders().getCacheControl().contains("no-store"));
    }

    @Test
    void daysOutsideOneToThirtyAreRefusedNotClamped() {
        for (String days : new String[] {"31", "0", "-1", "365"}) {
            ResponseEntity<Map<String, Object>> response = controller.backtest(days, null, null, null);
            assertEquals(400, response.getStatusCode().value(), days);
            assertEquals("DAYS_OUT_OF_RANGE", code(response), days);
        }
        assertEquals(200, controller.backtest("30", null, null, null).getStatusCode().value());
        assertEquals(200, controller.backtest("1", null, null, null).getStatusCode().value());
    }

    @Test
    void aMalformedValueIs400() {
        assertEquals("DAYS_INVALID", code(controller.backtest("seven", null, null, null)));
        assertEquals("DAYS_INVALID", code(controller.backtest("7.5", null, null, null)));
        assertEquals("BUDGET_SECONDS_INVALID", code(controller.backtest("7", "soon", null, null)));
        assertEquals("MAX_DEVICES_INVALID", code(controller.backtest("7", null, "many", null)));
        assertEquals("DEVICE_ID_INVALID", code(controller.backtest("7", null, null, "bad id; drop")));
        assertEquals(400, controller.backtest("seven", null, null, null).getStatusCode().value());
    }

    @Test
    void aBudgetOrDeviceCapOutsideTheRangeIsRefused() {
        assertEquals("BUDGET_SECONDS_OUT_OF_RANGE", code(controller.backtest("7", "61", null, null)));
        assertEquals("BUDGET_SECONDS_OUT_OF_RANGE", code(controller.backtest("7", "0", null, null)));
        assertEquals("MAX_DEVICES_OUT_OF_RANGE", code(controller.backtest("7", null, "2001", null)));
        assertEquals(200, controller.backtest("7", "60", "2000", "dev-01").getStatusCode().value());
    }

    @Test
    @SuppressWarnings("unchecked")
    void theBodyCarriesTheLayerCBlockPerVendorWhenThereIsEvidence() {
        Instant now = Instant.parse("2026-12-06T10:00:00Z");
        LocalDate day = LocalDate.of(2026, 12, 5);
        repo.catalogs.put("cat-1", new CatalogRow("cat-1", "FROZEN", null, "{}", "a".repeat(64), 1, "{}", now, now));
        repo.counts.add(new CountRow("c-1", "chunk", "cat-1", "FW-TANGO-04", "cp_messages", "t1", false, day.atTime(3, 0), 0.3, null, 5,
                day.atTime(3, 0), day.atTime(3, 5), List.of(new Pointer("chunk", 1, 2))));
        p1.coverage.put("FW-TANGO-04|" + day, new CoverageRow("FW-TANGO-04", "cp_messages", "job", day, "EVALUATED", "ALL_LAYERS", 40));
        String id = "b".repeat(32);
        p1.findings.put(id, new FindingRow(id, "FW-TANGO-04", "cp_messages", "layer-a-severity", "p1-1", "MARKER", "hw.edac.ce", "DIMM_A1", day,
                day.atTime(1, 0), day.atTime(3, 0), "ATTENTION", "WEIGHT_AT_LEAST_0_5", 0.8, "PROVISIONAL", 10, 1, 30, 0, 0, 0, 0, false, false,
                List.of(), "0123456789abcdef", "EVALUATED", List.of(new Pointer("c", 1, 2)), "logmask-v8", "markers-p1-1", "p1-config-1", "OPEN",
                null, null, null, null, null));
        Map<String, Object> body = controller.backtest("1", null, null, null).getBody();
        assertEquals("OK", body.get("status"));
        assertEquals("COUNTED", body.get("layer_c_state"));
        for (Object o : (List<Object>) body.get("vendors")) {
            Map<String, Object> vendor = (Map<String, Object>) o;
            assertTrue(vendor.containsKey("layer_c"), String.valueOf(vendor.get("vendor")));
            if ("CHECK_POINT".equals(vendor.get("vendor"))) {
                Map<String, Object> c = (Map<String, Object>) vendor.get("layer_c");
                assertEquals("COUNTED", c.get("state"));
                assertEquals(1, c.get("device_days_counted"));
                assertEquals(1, ((Map<String, Object>) c.get("per_device_day")).get("max"));
            } else {
                assertEquals(null, vendor.get("layer_c"), "a vendor with no evaluated device-day has no layer C block");
            }
        }
    }
}
