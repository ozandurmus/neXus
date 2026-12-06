package com.securityexpert.nexus.ui2.service.logdetect;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Pattern;

import org.springframework.http.CacheControl;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * {@code GET /api/v2/log-findings/backtest?days=N&budget_seconds=S[&max_devices=M][&device_id=D]}: the dry replay of layer B over
 * the last {@code days} complete days, compared with the stored findings and the PROVISIONAL alert budget
 * (LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md sections 6.2 and 6.3). Action {@code log_backtest_read}: operation_admin and
 * security_admin only, never aiview or viewer (a heavy read). It stores nothing. {@code days} is 1 to 30 (default 30),
 * {@code budget_seconds} 1 to 60 (default 20), {@code max_devices} 1 to 2000 (default 500); a value outside the range or not a
 * whole number is refused 400, never clamped. Never cached.
 */
@RestController
public final class LogBacktestController {
    private static final Pattern DEVICE_ID = Pattern.compile("[A-Za-z0-9_.:-]{1,128}");
    private final LogBacktestService service;

    public LogBacktestController(LogBacktestService service) {
        this.service = service;
    }

    @GetMapping("/api/v2/log-findings/backtest")
    public ResponseEntity<Map<String, Object>> backtest(@RequestParam(value = "days", required = false) String days,
            @RequestParam(value = "budget_seconds", required = false) String budgetSeconds,
            @RequestParam(value = "max_devices", required = false) String maxDevices,
            @RequestParam(value = "device_id", required = false) String deviceId) {
        Integer d = whole(days, LogBacktestService.DEFAULT_DAYS);
        Integer b = whole(budgetSeconds, LogBacktestService.DEFAULT_BUDGET_SECONDS);
        Integer m = whole(maxDevices, LogBacktestService.DEFAULT_MAX_DEVICES);
        if (d == null) return error(400, "DAYS_INVALID", "days is a whole number from 1 to " + LogBacktestService.MAX_DAYS + ".");
        if (b == null) return error(400, "BUDGET_SECONDS_INVALID", "budget_seconds is a whole number from 1 to " + LogBacktestService.MAX_BUDGET_SECONDS + ".");
        if (m == null) return error(400, "MAX_DEVICES_INVALID", "max_devices is a whole number from 1 to " + LogBacktestService.MAX_MAX_DEVICES + ".");
        if (deviceId != null && !DEVICE_ID.matcher(deviceId).matches()) {
            return error(400, "DEVICE_ID_INVALID", "device_id is not a valid opaque identifier.");
        }
        LogFindingReadService.Answer answer = service.run(d, deviceId, m, b);
        if (!answer.isOk()) return error(answer.refusal().status(), answer.refusal().code(), answer.refusal().message());
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(answer.body());
    }

    /** The value as a whole number, the default when absent, null when it is not a whole number. */
    private static Integer whole(String value, int fallback) {
        if (value == null) return fallback;
        try {
            return Integer.parseInt(value.strip());
        } catch (NumberFormatException e) {
            return null;
        }
    }

    private static ResponseEntity<Map<String, Object>> error(int status, String code, String message) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("code", code);
        body.put("error", code);
        body.put("message", message);
        return ResponseEntity.status(HttpStatus.valueOf(status)).cacheControl(CacheControl.noStore())
                .contentType(MediaType.APPLICATION_JSON).body(body);
    }
}
