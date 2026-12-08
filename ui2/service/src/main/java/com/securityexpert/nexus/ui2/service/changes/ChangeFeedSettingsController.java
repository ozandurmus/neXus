package com.securityexpert.nexus.ui2.service.changes;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;

import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

import com.securityexpert.nexus.ui2.platform.AuthzOutcome;
import com.securityexpert.nexus.ui2.service.privacy.PrivacyMaskingResponseBodyAdvice;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;
import com.securityexpert.nexus.ui2.service.security.RbacEvaluator;

import jakarta.servlet.http.HttpServletRequest;

/**
 * The Changes screen's settings (stale-read window, default and longest range, failed-read look-back). {@code GET /api/v2/changes/settings} is read with the feed's own action
 * ({@code policy_read}); {@code PUT /api/v2/changes/settings} is {@code change_feed_settings_write}
 * (security_admin; the aiview persona never writes). The read says {@code can_write}, decided here; the write checks
 * the same permission again before anything is stored.
 */
@RestController
public final class ChangeFeedSettingsController {
    private final ChangeFeedSettingsService settings;
    private final ActionRegistry actions;
    private final RbacEvaluator rbac;

    public ChangeFeedSettingsController(ChangeFeedSettingsService settings, ActionRegistry actions, RbacEvaluator rbac) {
        this.settings = settings;
        this.actions = actions;
        this.rbac = rbac;
    }

    @GetMapping("/api/v2/changes/settings")
    public ResponseEntity<Map<String, Object>> read(HttpServletRequest request) {
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(settings.view(mayWrite(request)));
    }

    @PutMapping("/api/v2/changes/settings")
    public ResponseEntity<Map<String, Object>> write(@RequestBody(required = false) Map<String, Object> body,
            HttpServletRequest request) {
        String actor = (String) request.getAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE);
        if (actor == null || !mayWrite(request)) {
            return failure(403, "CHANGE_FEED_SETTINGS_NOT_PERMITTED", "Changing the Changes settings needs the Security Admin role.");
        }
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(settings.update(actor, body));
    }

    /** The caller holds change_feed_settings_write and is not the aiview persona. */
    boolean mayWrite(HttpServletRequest request) {
        String actor = (String) request.getAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE);
        if (actor == null || PrivacyMaskingResponseBodyAdvice.isReplayViewer(request)) return false;
        return rbac.evaluateAny(actor, actions.find(ActionRegistry.CHANGE_FEED_SETTINGS_WRITE).orElseThrow().requiredRoleTokens(),
                Instant.now()).outcome() == AuthzOutcome.PERMITTED;
    }

    @ExceptionHandler(ChangeFeedService.RefusedException.class)
    public ResponseEntity<Map<String, Object>> refused(ChangeFeedService.RefusedException refused) {
        return failure(refused.refusal.status(), refused.refusal.code(), refused.refusal.message());
    }

    private static ResponseEntity<Map<String, Object>> failure(int status, String code, String message) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("code", code);
        body.put("error", code);
        body.put("message", message);
        return ResponseEntity.status(status).cacheControl(CacheControl.noStore()).body(body);
    }
}
