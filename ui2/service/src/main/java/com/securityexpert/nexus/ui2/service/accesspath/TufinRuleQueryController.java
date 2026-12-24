package com.securityexpert.nexus.ui2.service.accesspath;

import java.time.Instant;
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
 * The API of the Tufin rule queries. Reading is {@code access_path_report_read} (aiview masked); running and cancelling are
 * {@code access_path_report_run}, never aiview.
 */
@RestController
public final class TufinRuleQueryController {

    private static final String BASE = "/api/v2/access-path-reports/rule-queries";

    private final TufinRuleQueryService service;
    private final ActionRegistry actions;
    private final RbacEvaluator rbac;

    public TufinRuleQueryController(TufinRuleQueryService service, ActionRegistry actions, RbacEvaluator rbac) {
        this.service = service;
        this.actions = actions;
        this.rbac = rbac;
    }

    @GetMapping(BASE)
    public ResponseEntity<AccessPathResponse> list(HttpServletRequest request) {
        boolean masked = masked(request);
        return read(masked, () -> service.list(masked, may(request)));
    }

    @PostMapping(BASE)
    public ResponseEntity<AccessPathResponse> start(@RequestBody TufinRuleQueryService.Request body, HttpServletRequest request) {
        return write(request, actor -> service.start(actor, body));
    }

    /** A query and the name it is kept under. */
    public record SaveRequest(String name, TufinRuleQueryService.Request query) {
    }

    @PostMapping(BASE + "/saved")
    public ResponseEntity<AccessPathResponse> save(@RequestBody SaveRequest body, HttpServletRequest request) {
        return write(request, actor -> service.save(actor, null, body.name(), body.query()));
    }

    @PutMapping(BASE + "/saved/{queryId}")
    public ResponseEntity<AccessPathResponse> update(@PathVariable String queryId, @RequestBody SaveRequest body,
            HttpServletRequest request) {
        return write(request, actor -> service.save(actor, queryId, body.name(), body.query()));
    }

    @PostMapping(BASE + "/saved/{queryId}/retire")
    public ResponseEntity<AccessPathResponse> retire(@PathVariable String queryId, HttpServletRequest request) {
        return write(request, actor -> service.retire(actor, queryId));
    }

    @GetMapping(BASE + "/{runId}")
    public ResponseEntity<AccessPathResponse> run(@PathVariable String runId, HttpServletRequest request) {
        boolean masked = masked(request);
        return read(masked, () -> service.run(runId, masked));
    }

    @GetMapping(BASE + "/{runId}/rows")
    public ResponseEntity<AccessPathResponse> rows(@PathVariable String runId, @RequestParam(name = "firewall") int firewall,
            @RequestParam(name = "section", defaultValue = "HIT") String section,
            @RequestParam(name = "group", required = false) String group,
            @RequestParam(name = "nonWeb", defaultValue = "false") boolean nonWeb,
            @RequestParam(name = "page", defaultValue = "0") int page, HttpServletRequest request) {
        boolean masked = masked(request);
        return read(masked, () -> service.rows(runId, firewall, section, group, nonWeb, page, masked));
    }

    @PostMapping(BASE + "/{runId}/cancel")
    public ResponseEntity<AccessPathResponse> cancel(@PathVariable String runId, HttpServletRequest request) {
        return write(request, actor -> service.cancel(actor, runId));
    }

    private static ResponseEntity<AccessPathResponse> read(boolean masked, Supplier<Map<String, Object>> work) {
        try {
            return answer(200, work.get(), masked);
        } catch (AccessPathService.Refusal refusal) {
            return answer(refusal.status(), refusal.body(), masked);
        }
    }

    /** For writes: aiview is refused here too, whatever its role tokens say. */
    private ResponseEntity<AccessPathResponse> write(HttpServletRequest request, Function<String, Map<String, Object>> work) {
        String actor = actor(request);
        boolean masked = masked(request);
        if (actor == null || masked || !may(request)) {
            return answer(403, Map.of("error", "NOT_PERMITTED", "message", "Your role does not permit this.",
                    "source", AccessPathService.SOURCE), masked);
        }
        return read(false, () -> work.apply(actor));
    }

    private boolean may(HttpServletRequest request) {
        String actor = actor(request);
        return actor != null && rbac.evaluateAny(actor,
                actions.find(ActionRegistry.ACCESS_PATH_REPORT_RUN).orElseThrow().requiredRoleTokens(), Instant.now())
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
