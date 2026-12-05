package com.securityexpert.nexus.ui2.service.logdetect;

import java.util.Map;

import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import com.securityexpert.nexus.ui2.service.logdetect.LogPipelineStatusService;

/**
 * {@code GET /api/v2/log-findings/pipeline}: how far the log detection indexer is and what it could not read
 * (LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md section 7.4). Action {@code system_log_read} (aiview included, masked); a read with
 * counts and closed words only: no device id, no log line. Never cached.
 */
@RestController
public final class LogPipelineStatusController {
    private final LogPipelineStatusService service;

    public LogPipelineStatusController(LogPipelineStatusService service) {
        this.service = service;
    }

    @GetMapping("/api/v2/log-findings/pipeline")
    public ResponseEntity<Map<String, Object>> pipeline() {
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(service.status());
    }
}
