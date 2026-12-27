package com.securityexpert.nexus.ui2.service.splunk;

import java.time.Instant;
import java.util.Arrays;
import java.util.Map;
import java.util.function.Function;

import jakarta.servlet.http.HttpServletRequest;

import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

import com.securityexpert.nexus.ui2.service.privacy.PrivacyMaskingResponseBodyAdvice;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;
import com.securityexpert.nexus.ui2.service.security.RbacEvaluator;

/**
 * The Splunk integration settings. Reading, saving and accepting a certificate are {@code splunk_settings}, the test is
 * {@code splunk_settings_test}; both are {@code security_admin}, and aiview is refused whatever its role tokens say.
 */
@RestController
public final class SplunkConnectionController {

    public record SettingsRequest(String url, String userName, char[] token, String index, String sourceType, Boolean enabled) {
        /** Never prints the request. */
        @Override public String toString() {
            return "SettingsRequest[redacted]";
        }
    }

    public record CertificateRequest(String certificateId) {
    }

    private final SplunkConnectionService service;
    private final ActionRegistry actions;
    private final RbacEvaluator rbac;

    public SplunkConnectionController(SplunkConnectionService service, ActionRegistry actions, RbacEvaluator rbac) {
        this.service = service;
        this.actions = actions;
        this.rbac = rbac;
    }

    @GetMapping("/api/v2/config/splunk")
    public ResponseEntity<Map<String, Object>> settings(HttpServletRequest request) {
        return permitted(request, ActionRegistry.SPLUNK_SETTINGS, actor -> service.view());
    }

    @PutMapping("/api/v2/config/splunk")
    public ResponseEntity<Map<String, Object>> save(@RequestBody SettingsRequest body, HttpServletRequest request) {
        try {
            return permitted(request, ActionRegistry.SPLUNK_SETTINGS, actor -> service.save(actor, body.url(),
                    body.userName(), body.token(), body.index(), body.sourceType(), Boolean.TRUE.equals(body.enabled())));
        } finally {
            if (body.token() != null) Arrays.fill(body.token(), '\0');
        }
    }

    @PostMapping("/api/v2/config/splunk/test")
    public ResponseEntity<Map<String, Object>> test(HttpServletRequest request) {
        return permitted(request, ActionRegistry.SPLUNK_SETTINGS_TEST, service::test);
    }

    @PostMapping("/api/v2/config/splunk/certificate")
    public ResponseEntity<Map<String, Object>> accept(@RequestBody CertificateRequest body, HttpServletRequest request) {
        return permitted(request, ActionRegistry.SPLUNK_SETTINGS, actor -> service.accept(actor, body.certificateId()));
    }

    private ResponseEntity<Map<String, Object>> permitted(HttpServletRequest request, String actionId,
            Function<String, Map<String, Object>> work) {
        String actor = (String) request.getAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE);
        if (actor == null || PrivacyMaskingResponseBodyAdvice.isReplayViewer(request)
                || !rbac.evaluateAny(actor, actions.find(actionId).orElseThrow().requiredRoleTokens(), Instant.now())
                        .outcome().proceeds()) {
            return answer(403, Map.of("error", "NOT_PERMITTED", "message", "Your role does not permit this."));
        }
        try {
            return answer(200, work.apply(actor));
        } catch (SplunkConnectionService.Refusal refusal) {
            return answer(refusal.status(), refusal.body());
        }
    }

    private static ResponseEntity<Map<String, Object>> answer(int status, Map<String, Object> body) {
        return ResponseEntity.status(status).cacheControl(CacheControl.noStore()).body(body);
    }
}
