package com.securityexpert.nexus.ui2.service.logdetect;

import java.util.LinkedHashMap;
import java.util.Map;

import org.springframework.http.CacheControl;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import com.securityexpert.nexus.ui2.service.logdetect.LogFindingReadService;
import com.securityexpert.nexus.ui2.service.logdetect.LogRareTemplateReadService;

/**
 * The fleet "rare events" view of the log detection engine (LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md section 9, CLI parity
 * {@code log-templates [--rare]} and {@code log-template <id>}): two reads, both {@code system_log_read} (aiview included, masked
 * by the response advice). There is no write route. Answers carry template ids, vocabulary-form templates, counts and closed
 * words, never a log line. With the optional {@code device_id} the list route answers the templates ONE device produced
 * ({@code log-templates device=<id>}, "Templates seen"); every answer without it is unchanged.
 */
@RestController
public final class LogTemplateController {
    private final LogRareTemplateReadService service;

    public LogTemplateController(LogRareTemplateReadService service) {
        this.service = service;
    }

    @GetMapping("/api/v2/log-templates")
    public ResponseEntity<Map<String, Object>> list(@RequestParam(value = "rare", required = false) Boolean rare,
            @RequestParam(value = "days", required = false) Integer days,
            @RequestParam(value = "source", required = false) String source,
            @RequestParam(value = "limit", required = false) Integer limit,
            @RequestParam(value = "device_id", required = false) String deviceId) {
        if (deviceId != null) return json(service.deviceTemplates(deviceId, days, source, limit));
        return json(service.rare(rare, days, source, limit));
    }

    /** The fleet rare view (no device): the route without {@code device_id}. */
    public ResponseEntity<Map<String, Object>> rare(Boolean rare, Integer days, String source, Integer limit) {
        return list(rare, days, source, limit, null);
    }

    @GetMapping("/api/v2/log-templates/{templateId}")
    public ResponseEntity<Map<String, Object>> one(@PathVariable String templateId,
            @RequestParam(value = "days", required = false) Integer days) {
        return json(service.template(templateId, days));
    }

    private static ResponseEntity<Map<String, Object>> json(LogFindingReadService.Answer answer) {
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
