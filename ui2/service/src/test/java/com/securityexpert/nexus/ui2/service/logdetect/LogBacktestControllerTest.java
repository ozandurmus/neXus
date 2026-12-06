package com.securityexpert.nexus.ui2.service.logdetect;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.springframework.http.ResponseEntity;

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
}
