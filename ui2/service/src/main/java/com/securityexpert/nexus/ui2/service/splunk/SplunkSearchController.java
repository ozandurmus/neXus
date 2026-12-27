package com.securityexpert.nexus.ui2.service.splunk;

import java.io.OutputStreamWriter;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Map;
import java.util.function.Function;

import jakarta.servlet.http.HttpServletRequest;

import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.servlet.mvc.method.annotation.StreamingResponseBody;

import com.securityexpert.nexus.ui2.service.privacy.PrivacyMaskingResponseBodyAdvice;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;
import com.securityexpert.nexus.ui2.service.security.RbacEvaluator;

/** The free Splunk search of Reports: every route is {@code splunk_search}, {@code security_admin} only, never aiview. */
@RestController
public final class SplunkSearchController {

    static final String BASE = "/api/v2/splunk-search";

    public record StartRequest(String search, String period, String from, String to) {
        /** Never prints the search: it may hold addresses. */
        @Override public String toString() {
            return "StartRequest[redacted]";
        }
    }

    private final SplunkSearchService service;
    private final ActionRegistry actions;
    private final RbacEvaluator rbac;

    public SplunkSearchController(SplunkSearchService service, ActionRegistry actions, RbacEvaluator rbac) {
        this.service = service;
        this.actions = actions;
        this.rbac = rbac;
    }

    @GetMapping(BASE)
    public ResponseEntity<Map<String, Object>> current(HttpServletRequest request) {
        return permitted(request, service::current);
    }

    @PostMapping(BASE)
    public ResponseEntity<Map<String, Object>> start(@RequestBody StartRequest body, HttpServletRequest request) {
        return permitted(request, actor -> service.start(actor, body.search(), body.period(), body.from(), body.to()));
    }

    @GetMapping(BASE + "/{id}")
    public ResponseEntity<Map<String, Object>> read(@PathVariable String id,
            @RequestParam(required = false) Integer sort, @RequestParam(required = false) String dir,
            HttpServletRequest request) {
        return permitted(request, actor -> service.read(actor, id, sort, "desc".equals(dir)));
    }

    @PostMapping(BASE + "/{id}/cancel")
    public ResponseEntity<Map<String, Object>> cancel(@PathVariable String id, HttpServletRequest request) {
        return permitted(request, actor -> service.cancel(actor, id));
    }

    @GetMapping(BASE + "/{id}/results.csv")
    public ResponseEntity<StreamingResponseBody> download(@PathVariable String id, HttpServletRequest request) {
        String actor = actor(request);
        if (actor == null) return ResponseEntity.status(403).cacheControl(CacheControl.noStore()).build();
        SplunkSearchService.Download download;
        try {
            download = service.download(actor, id);
        } catch (SplunkSearchService.Refusal refusal) {
            return ResponseEntity.status(refusal.status()).cacheControl(CacheControl.noStore()).build();
        }
        StreamingResponseBody body = out -> {
            Writer writer = new OutputStreamWriter(out, StandardCharsets.UTF_8);
            download.write(writer);
            writer.flush();
        };
        return ResponseEntity.ok().header("Content-Type", "text/csv;charset=UTF-8")
                .header("Content-Disposition", "attachment; filename=\"splunk-search.csv\"")
                .cacheControl(CacheControl.noStore()).body(body);
    }

    /** The caller who may use the search, or null. */
    private String actor(HttpServletRequest request) {
        String actor = (String) request.getAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE);
        if (actor == null || PrivacyMaskingResponseBodyAdvice.isReplayViewer(request)
                || !rbac.evaluateAny(actor,
                        actions.find(ActionRegistry.SPLUNK_SEARCH).orElseThrow().requiredRoleTokens(), Instant.now())
                        .outcome().proceeds()) {
            return null;
        }
        return actor;
    }

    private ResponseEntity<Map<String, Object>> permitted(HttpServletRequest request,
            Function<String, Map<String, Object>> work) {
        String actor = actor(request);
        if (actor == null) {
            return answer(403, Map.of("error", "NOT_PERMITTED", "message", "Your role does not permit this."));
        }
        try {
            return answer(200, work.apply(actor));
        } catch (SplunkSearchService.Refusal refusal) {
            return answer(refusal.status(), refusal.body());
        }
    }

    private static ResponseEntity<Map<String, Object>> answer(int status, Map<String, Object> body) {
        return ResponseEntity.status(status).cacheControl(CacheControl.noStore()).body(body);
    }
}
