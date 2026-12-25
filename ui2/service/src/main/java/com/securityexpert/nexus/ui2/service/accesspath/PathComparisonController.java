package com.securityexpert.nexus.ui2.service.accesspath;

import java.time.Instant;
import java.util.Map;
import java.util.function.Supplier;

import jakarta.servlet.http.HttpServletRequest;

import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;

import com.securityexpert.nexus.ui2.service.privacy.PrivacyMaskingResponseBodyAdvice;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;
import com.securityexpert.nexus.ui2.service.security.RbacEvaluator;

/**
 * The path check's API. Reading is {@code access_path_report_read}; starting a comparison stores its outcomes and is
 * {@code access_path_comparison_run}. aiview may do both and gets masked answers. Neither asks Tufin nor contacts a device.
 */
@RestController
public final class PathComparisonController {

    private final PathComparisonService service;
    private final ActionRegistry actions;
    private final RbacEvaluator rbac;

    public PathComparisonController(PathComparisonService service, ActionRegistry actions, RbacEvaluator rbac) {
        this.service = service;
        this.actions = actions;
        this.rbac = rbac;
    }

    @GetMapping("/api/v2/access-path-reports/comparisons")
    public ResponseEntity<AccessPathResponse> list(HttpServletRequest request) {
        boolean masked = PrivacyMaskingResponseBodyAdvice.isReplayViewer(request);
        return answer(masked, () -> service.list(masked));
    }

    @PostMapping("/api/v2/access-path-reports/runs/{runId}/comparisons")
    public ResponseEntity<AccessPathResponse> compare(@PathVariable String runId, HttpServletRequest request) {
        String actor = (String) request.getAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE);
        boolean masked = PrivacyMaskingResponseBodyAdvice.isReplayViewer(request);
        if (actor == null || !rbac.evaluateAny(actor,
                actions.find(ActionRegistry.ACCESS_PATH_COMPARISON_RUN).orElseThrow().requiredRoleTokens(), Instant.now())
                .outcome().proceeds()) {
            return response(403, Map.of("error", "NOT_PERMITTED", "message", "Your role does not permit this."), masked);
        }
        return answer(masked, () -> service.compare(actor, runId, masked));
    }

    @GetMapping("/api/v2/access-path-reports/comparisons/{id}")
    public ResponseEntity<AccessPathResponse> comparison(@PathVariable String id, HttpServletRequest request) {
        boolean masked = PrivacyMaskingResponseBodyAdvice.isReplayViewer(request);
        return answer(masked, () -> service.comparison(id, masked));
    }

    private static ResponseEntity<AccessPathResponse> answer(boolean masked, Supplier<Map<String, Object>> work) {
        try {
            return response(200, work.get(), masked);
        } catch (AccessPathService.Refusal refusal) {
            return response(refusal.status(), refusal.body(), masked);
        }
    }

    private static ResponseEntity<AccessPathResponse> response(int status, Map<String, Object> body, boolean masked) {
        return ResponseEntity.status(status).cacheControl(CacheControl.noStore()).body(new AccessPathResponse(body, masked));
    }
}
