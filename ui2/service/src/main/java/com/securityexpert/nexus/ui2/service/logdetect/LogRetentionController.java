package com.securityexpert.nexus.ui2.service.logdetect;

import java.util.Map;

import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import com.securityexpert.nexus.ui2.service.logdetect.LogRetentionService;

/**
 * Log detection retention, counts only (LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md sections 8.5 and 9): per managed table its row
 * count, the oldest device-local day it holds, the last pass time and the rows the last pass removed. The route is read with the
 * other log finding reads ({@code system_log_read}, aiview included); the answer holds no device name, token or log line, so the
 * masked and the unmasked reading are the same body. There is no write route: the pass is the daily scheduled job.
 */
@RestController
public final class LogRetentionController {
    private final LogRetentionService service;

    public LogRetentionController(LogRetentionService service) {
        this.service = service;
    }

    @GetMapping("/api/v2/log-findings/retention")
    public ResponseEntity<Map<String, Object>> retention() {
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(service.read().body());
    }
}
