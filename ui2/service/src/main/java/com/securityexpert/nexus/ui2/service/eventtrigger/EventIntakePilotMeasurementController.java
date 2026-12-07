package com.securityexpert.nexus.ui2.service.eventtrigger;

import com.securityexpert.nexus.ui2.service.privacy.PrivacyMaskingResponseBodyAdvice;
import jakarta.servlet.http.HttpServletRequest;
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
 * Operations &gt; Event trigger: the 14-day pilot measurement table of the direct syslog receiver
 * ({@code GET /api/v2/event-trigger/pilot-measurement?days=N}, N 1 to 14, default 14). Same read action as the status route
 * ({@code system_log_read}: operator and above, aiview masked). It writes and starts nothing. A store that cannot be read is
 * {@code 503 COUNTERS_UNREADABLE}, never an empty table.
 */
@RestController
public final class EventIntakePilotMeasurementController {

    private static final Pattern DAYS = Pattern.compile("[0-9]{1,3}");

    private final EventIntakePilotMeasurementService service;

    public EventIntakePilotMeasurementController(EventIntakePilotMeasurementService service) {
        this.service = service;
    }

    @GetMapping("/api/v2/event-trigger/pilot-measurement")
    public ResponseEntity<?> pilotMeasurement(@RequestParam(name = "days", required = false) String days, HttpServletRequest request) {
        int window = EventIntakePilotMeasurementService.DEFAULT_DAYS;
        if (days != null) {
            if (!DAYS.matcher(days).matches()) {
                return error(HttpStatus.BAD_REQUEST, "INVALID_DAYS", "days must be a whole number from 1 to " + EventIntakePilotMeasurementService.MAX_DAYS + ".");
            }
            window = Integer.parseInt(days);
            if (window < 1 || window > EventIntakePilotMeasurementService.MAX_DAYS) {
                return error(HttpStatus.BAD_REQUEST, "INVALID_DAYS", "days must be a whole number from 1 to " + EventIntakePilotMeasurementService.MAX_DAYS + ".");
            }
        }
        try {
            EventIntakePilotResponse answer = service.measure(window, PrivacyMaskingResponseBodyAdvice.isReplayViewer(request));
            return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(answer);
        } catch (EventIntakePilotMeasurementService.CountersUnreadableException unreadable) {
            return error(HttpStatus.SERVICE_UNAVAILABLE, "COUNTERS_UNREADABLE",
                    "The stored receiver counters cannot be read now; the measurement table is unknown, not empty.");
        }
    }

    private static ResponseEntity<Map<String, Object>> error(HttpStatus status, String code, String message) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("code", code);
        body.put("message", message);
        return ResponseEntity.status(status).cacheControl(CacheControl.noStore()).contentType(MediaType.APPLICATION_JSON).body(body);
    }
}
