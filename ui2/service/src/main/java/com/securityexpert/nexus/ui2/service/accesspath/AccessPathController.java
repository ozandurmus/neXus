package com.securityexpert.nexus.ui2.service.accesspath;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import java.util.function.Supplier;

import jakarta.servlet.http.HttpServletRequest;

import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import com.securityexpert.nexus.ui2.service.privacy.PrivacyMaskingResponseBodyAdvice;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;
import com.securityexpert.nexus.ui2.service.security.RbacEvaluator;

/**
 * The access path report's API (PO_DECISION_RECORD_2026_12_23). Reading is {@code access_path_report_read} (the roles that
 * read both policy and path analysis, aiview masked); saving, running and cancelling are {@code access_path_report_run};
 * the Tufin connection is {@code access_path_settings}. aiview never writes and never sees the connection.
 */
@RestController
public final class AccessPathController {

    public record QueryRequest(String name, List<String> sources, List<String> destinations, String service) {
    }

    public record RunRequest(String resumeRunId) {
    }

    public record SettingsRequest(String host, Integer port, Boolean enabled, String credentialReferenceId,
            String acceptCertificateId) {
    }

    private final AccessPathService service;
    private final ActionRegistry actions;
    private final RbacEvaluator rbac;

    public AccessPathController(AccessPathService service, ActionRegistry actions, RbacEvaluator rbac) {
        this.service = service;
        this.actions = actions;
        this.rbac = rbac;
    }

    @GetMapping("/api/v2/access-path-reports")
    public ResponseEntity<AccessPathResponse> list(HttpServletRequest request) {
        boolean masked = masked(request);
        return read(masked, () -> service.list(masked, may(request, ActionRegistry.ACCESS_PATH_REPORT_RUN)));
    }

    @PostMapping("/api/v2/access-path-reports")
    public ResponseEntity<AccessPathResponse> create(@RequestBody QueryRequest body, HttpServletRequest request) {
        return write(request, ActionRegistry.ACCESS_PATH_REPORT_RUN,
                actor -> service.create(actor, body.name(), body.sources(), body.destinations(), body.service()));
    }

    @PutMapping("/api/v2/access-path-reports/queries/{id}")
    public ResponseEntity<AccessPathResponse> update(@PathVariable String id, @RequestBody QueryRequest body,
            HttpServletRequest request) {
        return write(request, ActionRegistry.ACCESS_PATH_REPORT_RUN,
                actor -> service.update(actor, id, body.name(), body.sources(), body.destinations(), body.service()));
    }

    @PostMapping("/api/v2/access-path-reports/queries/{id}/retire")
    public ResponseEntity<AccessPathResponse> retire(@PathVariable String id, HttpServletRequest request) {
        return write(request, ActionRegistry.ACCESS_PATH_REPORT_RUN, actor -> service.retire(actor, id));
    }

    @PostMapping("/api/v2/access-path-reports/queries/{id}/runs")
    public ResponseEntity<AccessPathResponse> start(@PathVariable String id, @RequestBody(required = false) RunRequest body,
            HttpServletRequest request) {
        return write(request, ActionRegistry.ACCESS_PATH_REPORT_RUN,
                actor -> service.start(actor, id, body == null ? null : body.resumeRunId()));
    }

    @GetMapping("/api/v2/access-path-reports/queries/{id}/runs")
    public ResponseEntity<AccessPathResponse> runs(@PathVariable String id, HttpServletRequest request) {
        boolean masked = masked(request);
        return read(masked, () -> service.runs(id, masked));
    }

    @GetMapping("/api/v2/access-path-reports/runs/{runId}")
    public ResponseEntity<AccessPathResponse> run(@PathVariable String runId, HttpServletRequest request) {
        boolean masked = masked(request);
        return read(masked, () -> service.run(runId, masked));
    }

    @GetMapping("/api/v2/access-path-reports/runs/{runId}/pairs")
    public ResponseEntity<AccessPathResponse> pairs(@PathVariable String runId,
            @RequestParam(name = "page", defaultValue = "0") int page, HttpServletRequest request) {
        boolean masked = masked(request);
        return read(masked, () -> service.pairs(runId, page, masked));
    }

    @PostMapping("/api/v2/access-path-reports/runs/{runId}/cancel")
    public ResponseEntity<AccessPathResponse> cancel(@PathVariable String runId, HttpServletRequest request) {
        return write(request, ActionRegistry.ACCESS_PATH_REPORT_RUN, actor -> service.cancel(actor, runId));
    }

    @GetMapping("/api/v2/access-path-reports/settings")
    public ResponseEntity<AccessPathResponse> settings(HttpServletRequest request) {
        return write(request, ActionRegistry.ACCESS_PATH_SETTINGS, actor -> service.settings());
    }

    @PutMapping("/api/v2/access-path-reports/settings")
    public ResponseEntity<AccessPathResponse> saveSettings(@RequestBody SettingsRequest body, HttpServletRequest request) {
        return write(request, ActionRegistry.ACCESS_PATH_SETTINGS, actor -> service.saveSettings(actor, body.host(), body.port(),
                body.enabled(), body.credentialReferenceId(), body.acceptCertificateId()));
    }

    private static ResponseEntity<AccessPathResponse> read(boolean masked, Supplier<Map<String, Object>> work) {
        try {
            return answer(200, work.get(), masked);
        } catch (AccessPathService.Refusal refusal) {
            return answer(refusal.status(), refusal.body(), masked);
        }
    }

    /** For writes and the connection row: aiview is refused here too, whatever its role tokens say. */
    private ResponseEntity<AccessPathResponse> write(HttpServletRequest request, String actionId,
            Function<String, Map<String, Object>> work) {
        String actor = actor(request);
        boolean masked = masked(request);
        if (actor == null || masked || !may(request, actionId)) {
            return answer(403, Map.of("error", "NOT_PERMITTED", "message", "Your role does not permit this.",
                    "source", AccessPathService.SOURCE), masked);
        }
        return read(false, () -> work.apply(actor));
    }

    private boolean may(HttpServletRequest request, String actionId) {
        String actor = actor(request);
        return actor != null && rbac.evaluateAny(actor, actions.find(actionId).orElseThrow().requiredRoleTokens(), Instant.now())
                .outcome().proceeds();
    }

    private static String actor(HttpServletRequest request) {
        return (String) request.getAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE);
    }

    private static boolean masked(HttpServletRequest request) {
        return PrivacyMaskingResponseBodyAdvice.isReplayViewer(request);
    }

    private static ResponseEntity<AccessPathResponse> answer(int status, Map<String, Object> body, boolean masked) {
        return ResponseEntity.status(status).cacheControl(CacheControl.noStore()).body(new AccessPathResponse(body, masked));
    }
}
