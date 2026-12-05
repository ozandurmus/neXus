package com.securityexpert.nexus.ui2.service.logdetect;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;

import jakarta.servlet.http.HttpServletRequest;

import org.springframework.http.CacheControl;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import com.securityexpert.nexus.ui2.platform.AuthzOutcome;
import com.securityexpert.nexus.ui2.service.logdetect.LogFindingReadService;
import com.securityexpert.nexus.ui2.service.logdetect.LogSuppressionService;
import com.securityexpert.nexus.ui2.service.privacy.PrivacyMaskingResponseBodyAdvice;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;
import com.securityexpert.nexus.ui2.service.security.RbacEvaluator;

/**
 * Suppression of a finding rule on chosen devices or on a cohort of one vendor and one log source (LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md sections 7.3 and 9). The list is
 * {@code system_log_read} (aiview included, masked like every other read: its free text passes both text maskers); creating
 * and revoking are {@code log_finding_suppress} and {@code log_finding_unsuppress}: security_admin only, never aiview, never a
 * machine session, audited. The list also answers, for {@code cohort_device_id} and {@code cohort_source_key}, the cohort a
 * suppression of that device's finding would name (the stored vendor words and the device count; never a device name).
 * Errors carry a closed code and a fixed sentence, never the input.
 */
@RestController
public final class LogSuppressionController {
    private final LogSuppressionService service;
    private final ActionRegistry actions;
    private final RbacEvaluator rbac;

    public LogSuppressionController(LogSuppressionService service, ActionRegistry actions, RbacEvaluator rbac) {
        this.service = service;
        this.actions = actions;
        this.rbac = rbac;
    }

    @GetMapping("/api/v2/log-suppressions")
    public ResponseEntity<Map<String, Object>> list(@RequestParam(value = "include", required = false) String include,
            @RequestParam(value = "cohort_device_id", required = false) String cohortDeviceId,
            @RequestParam(value = "cohort_source_key", required = false) String cohortSourceKey, HttpServletRequest request) {
        if (include != null && !include.equals("expired")) {
            return error(new LogFindingReadService.Refusal(400, "SUPPRESSION_INCLUDE_INVALID", "include is expired or absent."));
        }
        var answer = service.list(include != null, cohortDeviceId, cohortSourceKey);
        if (answer.isOk()) {
            // Whether this session may create and revoke, decided here by the same check the writes make, so a client offers the
            // action only to a session that holds it and never has to read a role token.
            String actor = (String) request.getAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE);
            answer.body().put("may_write", actor != null && mayWrite(request, actor, ActionRegistry.LOG_FINDING_SUPPRESS));
        }
        return json(answer);
    }

    @PostMapping("/api/v2/log-suppressions")
    public ResponseEntity<Map<String, Object>> create(@RequestBody(required = false) Map<String, Object> body,
            HttpServletRequest request) {
        String actor = (String) request.getAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE);
        if (actor == null || !mayWrite(request, actor, ActionRegistry.LOG_FINDING_SUPPRESS)) {
            return error(new LogFindingReadService.Refusal(403, "SUPPRESSION_NOT_PERMITTED",
                    "Suppressing a finding rule needs the Security Admin role; the aiview persona never suppresses."));
        }
        return json(service.create(actor, body));
    }

    @PostMapping("/api/v2/log-suppressions/{suppressionId}/revoke")
    public ResponseEntity<Map<String, Object>> revoke(@PathVariable String suppressionId,
            @RequestBody(required = false) Map<String, Object> body, HttpServletRequest request) {
        String actor = (String) request.getAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE);
        if (actor == null || !mayWrite(request, actor, ActionRegistry.LOG_FINDING_UNSUPPRESS)) {
            return error(new LogFindingReadService.Refusal(403, "SUPPRESSION_NOT_PERMITTED",
                    "Revoking a suppression needs the Security Admin role; the aiview persona never revokes."));
        }
        return json(service.revoke(actor, suppressionId, body == null ? null : body.get("reason")));
    }

    private boolean mayWrite(HttpServletRequest request, String actor, String actionId) {
        if (PrivacyMaskingResponseBodyAdvice.isReplayViewer(request)) return false;
        return rbac.evaluateAny(actor, actions.find(actionId).orElseThrow().requiredRoleTokens(), Instant.now()).outcome()
                == AuthzOutcome.PERMITTED;
    }

    private static ResponseEntity<Map<String, Object>> json(LogFindingReadService.Answer answer) {
        if (!answer.isOk()) return error(answer.refusal());
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(answer.body());
    }

    private static ResponseEntity<Map<String, Object>> error(LogFindingReadService.Refusal refusal) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("code", refusal.code());
        body.put("error", refusal.code());
        body.put("message", refusal.message());
        return ResponseEntity.status(HttpStatus.valueOf(refusal.status())).cacheControl(CacheControl.noStore())
                .contentType(MediaType.APPLICATION_JSON).body(body);
    }
}
