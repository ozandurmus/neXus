package com.securityexpert.nexus.ui2.service.accesspath;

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
 * The Tufin integration settings. Reading, saving and accepting a certificate are {@code access_path_settings}, the test is
 * {@code access_path_settings_test}; both are {@code security_admin}, and aiview is refused whatever its role tokens say.
 */
@RestController
public final class TufinConnectionController {

    public record SettingsRequest(String url, String username, char[] password, Boolean enabled) {
        /** Never prints the request. */
        @Override public String toString() {
            return "SettingsRequest[redacted]";
        }
    }

    public record CertificateRequest(String certificateId) {
    }

    private final TufinConnectionService service;
    private final ActionRegistry actions;
    private final RbacEvaluator rbac;

    public TufinConnectionController(TufinConnectionService service, ActionRegistry actions, RbacEvaluator rbac) {
        this.service = service;
        this.actions = actions;
        this.rbac = rbac;
    }

    @GetMapping("/api/v2/access-path-reports/settings")
    public ResponseEntity<AccessPathResponse> settings(HttpServletRequest request) {
        return permitted(request, ActionRegistry.ACCESS_PATH_SETTINGS, actor -> service.view());
    }

    @PutMapping("/api/v2/access-path-reports/settings")
    public ResponseEntity<AccessPathResponse> save(@RequestBody SettingsRequest body, HttpServletRequest request) {
        try {
            return permitted(request, ActionRegistry.ACCESS_PATH_SETTINGS, actor -> service.save(actor, body.url(),
                    body.username(), body.password(), Boolean.TRUE.equals(body.enabled())));
        } finally {
            if (body.password() != null) Arrays.fill(body.password(), '\0');
        }
    }

    @PostMapping("/api/v2/access-path-reports/settings/test")
    public ResponseEntity<AccessPathResponse> test(HttpServletRequest request) {
        return permitted(request, ActionRegistry.ACCESS_PATH_SETTINGS_TEST, service::test);
    }

    @PostMapping("/api/v2/access-path-reports/settings/certificate")
    public ResponseEntity<AccessPathResponse> accept(@RequestBody CertificateRequest body, HttpServletRequest request) {
        return permitted(request, ActionRegistry.ACCESS_PATH_SETTINGS,
                actor -> service.accept(actor, body.certificateId()));
    }

    private ResponseEntity<AccessPathResponse> permitted(HttpServletRequest request, String actionId,
            Function<String, Map<String, Object>> work) {
        String actor = (String) request.getAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE);
        boolean masked = PrivacyMaskingResponseBodyAdvice.isReplayViewer(request);
        if (actor == null || masked || !rbac.evaluateAny(actor, actions.find(actionId).orElseThrow().requiredRoleTokens(),
                Instant.now()).outcome().proceeds()) {
            return answer(403, Map.of("error", "NOT_PERMITTED", "message", "Your role does not permit this.",
                    "source", AccessPathService.SOURCE), masked);
        }
        try {
            return answer(200, work.apply(actor), false);
        } catch (AccessPathService.Refusal refusal) {
            return answer(refusal.status(), refusal.body(), false);
        }
    }

    private static ResponseEntity<AccessPathResponse> answer(int status, Map<String, Object> body, boolean masked) {
        return ResponseEntity.status(status).cacheControl(CacheControl.noStore()).body(new AccessPathResponse(body, masked));
    }
}
