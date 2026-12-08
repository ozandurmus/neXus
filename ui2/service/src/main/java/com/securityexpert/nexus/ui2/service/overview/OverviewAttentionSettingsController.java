package com.securityexpert.nexus.ui2.service.overview;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;

import jakarta.servlet.http.HttpServletRequest;

import org.springframework.http.CacheControl;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

import com.securityexpert.nexus.ui2.platform.AuthzOutcome;
import com.securityexpert.nexus.ui2.service.privacy.PrivacyMaskingResponseBodyAdvice;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;
import com.securityexpert.nexus.ui2.service.security.RbacEvaluator;

/**
 * Administration › Home attention thresholds (CLI {@code overview-attention-settings}, {@code overview-attention-settings-set}).
 * The read uses the right that reads {@code /api/v2/overview} ({@code system_status_read}), so nobody who could not read the
 * Home screen reads this; the write is {@code overview_attention_settings_write}, {@code role:security_admin}, never the aiview
 * persona. The read answers {@code can_write} (the caller's own write permission, decided here, never in the browser); the
 * write checks the same permission again before anything is stored. A change is audited by the V362 trigger.
 */
@RestController
public final class OverviewAttentionSettingsController {
    private final OverviewAttentionSettingsService service;
    private final ActionRegistry actions;
    private final RbacEvaluator rbac;

    public OverviewAttentionSettingsController(OverviewAttentionSettingsService service, ActionRegistry actions, RbacEvaluator rbac) {
        this.service = service;
        this.actions = actions;
        this.rbac = rbac;
    }

    @GetMapping("/api/v2/overview/attention-settings")
    public ResponseEntity<Map<String, Object>> read(HttpServletRequest request) {
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(service.view(mayWrite(request)));
    }

    @PutMapping("/api/v2/overview/attention-settings")
    public ResponseEntity<Map<String, Object>> write(@RequestBody(required = false) Map<String, Object> body, HttpServletRequest request) {
        String actor = (String) request.getAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE);
        if (actor == null || !mayWrite(request)) {
            return error(new OverviewAttentionSettingsService.Refusal(403, OverviewAttentionSettingsService.NOT_PERMITTED,
                    "Changing the Home attention thresholds needs the Security Admin role.", java.util.List.of()));
        }
        var result = service.update(actor, body);
        if (!result.isOk()) return error(result.refusal());
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(result.body());
    }

    /** The caller may change the settings: holds overview_attention_settings_write and is not the aiview persona. */
    boolean mayWrite(HttpServletRequest request) {
        String actor = (String) request.getAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE);
        if (actor == null || PrivacyMaskingResponseBodyAdvice.isReplayViewer(request)) return false;
        return rbac.evaluateAny(actor, actions.find(ActionRegistry.OVERVIEW_ATTENTION_SETTINGS_WRITE).orElseThrow().requiredRoleTokens(),
                Instant.now()).outcome() == AuthzOutcome.PERMITTED;
    }

    private static ResponseEntity<Map<String, Object>> error(OverviewAttentionSettingsService.Refusal refusal) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("code", refusal.code());
        body.put("error", refusal.code());
        body.put("message", refusal.message());
        body.put("problems", refusal.problems());
        return ResponseEntity.status(HttpStatus.valueOf(refusal.status())).cacheControl(CacheControl.noStore())
                .contentType(MediaType.APPLICATION_JSON).body(body);
    }
}
