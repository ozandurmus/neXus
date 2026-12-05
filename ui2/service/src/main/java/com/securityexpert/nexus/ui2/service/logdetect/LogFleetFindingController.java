package com.securityexpert.nexus.ui2.service.logdetect;

import java.util.LinkedHashMap;
import java.util.Map;

import org.springframework.http.CacheControl;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import com.securityexpert.nexus.ui2.service.logdetect.LogFindingReadService;
import com.securityexpert.nexus.ui2.service.logdetect.LogFleetFindingReadService;

/**
 * The "Fleet log findings" read of the log detection engine (LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md sections 3.4 and 9): the same
 * new template on several devices of one vendor in one window, as one finding. One GET of the existing action
 * {@code system_log_read} (the literal segment sits under the {@code /api/v2/log-templates/*} mapping; Spring prefers it over
 * {@code /{templateId}}), aiview included and masked by the response advice. There is no write route; answers carry template
 * ids, vocabulary-form templates, counts and closed words, never a log line.
 */
@RestController
public final class LogFleetFindingController {
    private final LogFleetFindingReadService service;

    public LogFleetFindingController(LogFleetFindingReadService service) {
        this.service = service;
    }

    @GetMapping("/api/v2/log-templates/fleet-findings")
    public ResponseEntity<Map<String, Object>> fleetFindings(@RequestParam(value = "source", required = false) String source,
            @RequestParam(value = "limit", required = false) Integer limit) {
        LogFindingReadService.Answer answer = service.findings(source, limit);
        if (!answer.isOk()) {
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("code", answer.refusal().code());
            body.put("error", answer.refusal().code());
            body.put("message", answer.refusal().message());
            return ResponseEntity.status(HttpStatus.valueOf(answer.refusal().status())).cacheControl(CacheControl.noStore())
                    .contentType(MediaType.APPLICATION_JSON).body(body);
        }
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(answer.body());
    }
}
