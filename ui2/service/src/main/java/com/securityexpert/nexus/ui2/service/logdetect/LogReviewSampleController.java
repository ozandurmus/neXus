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
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

import com.securityexpert.nexus.ui2.platform.AuthzOutcome;
import com.securityexpert.nexus.ui2.service.logdetect.LogFindingReadService.Answer;
import com.securityexpert.nexus.ui2.service.logdetect.LogFindingReadService.Refusal;
import com.securityexpert.nexus.ui2.service.privacy.PrivacyMaskingResponseBodyAdvice;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;
import com.securityexpert.nexus.ui2.service.security.RbacEvaluator;

/**
 * The review sample routes (LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md section 6.2 items 5 and 6; CLI parity
 * {@code log-review-sample-*}). The list, one sample with its masked finding summaries and the result are {@code system_log_read}
 * (aiview included, masked like every other finding read); drawing is {@code log_review_sample_draw} (security_admin) and
 * labelling is {@code log_review_sample_label} (operation_admin and above); neither is ever aiview, and each is audited. A
 * label is the authenticated actor's own: the body is a finding id and one of four words, nothing else. The finding id travels in
 * the body because a gate route carries at most one wildcard (GateChainInterceptor). Errors carry a closed code and a fixed
 * sentence, never the input.
 */
@RestController
public final class LogReviewSampleController {
    private final ReviewSampleService service;
    private final ActionRegistry actions;
    private final RbacEvaluator rbac;

    public LogReviewSampleController(ReviewSampleService service, ActionRegistry actions, RbacEvaluator rbac) {
        this.service = service;
        this.actions = actions;
        this.rbac = rbac;
    }

    @PostMapping("/api/v2/log-findings/review-samples")
    public ResponseEntity<Map<String, Object>> draw(@RequestBody(required = false) Map<String, Object> body, HttpServletRequest request) {
        String actor = (String) request.getAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE);
        if (actor == null || !mayWrite(request, actor, ActionRegistry.LOG_REVIEW_SAMPLE_DRAW)) {
            return error(new Refusal(403, "REVIEW_SAMPLE_NOT_PERMITTED",
                    "Drawing a review sample needs the Security Admin role; the aiview persona never draws."));
        }
        return json(service.draw(actor, body));
    }

    @GetMapping("/api/v2/log-findings/review-samples")
    public ResponseEntity<Map<String, Object>> list(HttpServletRequest request) {
        Answer answer = service.list();
        if (answer.isOk()) putMayWrite(answer.body(), request);
        return json(answer);
    }

    @GetMapping("/api/v2/log-findings/review-samples/{sampleId}")
    public ResponseEntity<Map<String, Object>> one(@PathVariable String sampleId, HttpServletRequest request) {
        String actor = (String) request.getAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE);
        Answer answer = service.sample(actor, sampleId);
        if (answer.isOk()) putMayWrite(answer.body(), request);
        return json(answer);
    }

    @PutMapping("/api/v2/log-findings/review-samples/{sampleId}/label")
    public ResponseEntity<Map<String, Object>> label(@PathVariable String sampleId,
            @RequestBody(required = false) Map<String, Object> body, HttpServletRequest request) {
        String actor = (String) request.getAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE);
        if (actor == null || !mayWrite(request, actor, ActionRegistry.LOG_REVIEW_SAMPLE_LABEL)) {
            return error(new Refusal(403, "REVIEW_LABEL_NOT_PERMITTED",
                    "Labelling a review sample needs the Operation Admin or Security Admin role; the aiview persona never labels."));
        }
        return json(service.label(actor, sampleId, body));
    }

    @GetMapping("/api/v2/log-findings/review-samples/{sampleId}/result")
    public ResponseEntity<Map<String, Object>> result(@PathVariable String sampleId, HttpServletRequest request) {
        String actor = (String) request.getAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE);
        return json(service.result(actor, sampleId));
    }

    /**
     * Whether this session may draw and label, decided here by the same checks the writes make, so a client offers the action only
     * to a session that holds it and never reads a role token.
     */
    private void putMayWrite(Map<String, Object> body, HttpServletRequest request) {
        String actor = (String) request.getAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE);
        body.put("may_draw", actor != null && mayWrite(request, actor, ActionRegistry.LOG_REVIEW_SAMPLE_DRAW));
        body.put("may_label", actor != null && mayWrite(request, actor, ActionRegistry.LOG_REVIEW_SAMPLE_LABEL));
    }

    private boolean mayWrite(HttpServletRequest request, String actor, String actionId) {
        if (PrivacyMaskingResponseBodyAdvice.isReplayViewer(request)) return false;
        return rbac.evaluateAny(actor, actions.find(actionId).orElseThrow().requiredRoleTokens(), Instant.now()).outcome()
                == AuthzOutcome.PERMITTED;
    }

    private static ResponseEntity<Map<String, Object>> json(Answer answer) {
        if (!answer.isOk()) return error(answer.refusal());
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(answer.body());
    }

    private static ResponseEntity<Map<String, Object>> error(Refusal refusal) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("code", refusal.code());
        body.put("error", refusal.code());
        body.put("message", refusal.message());
        return ResponseEntity.status(HttpStatus.valueOf(refusal.status())).cacheControl(CacheControl.noStore())
                .contentType(MediaType.APPLICATION_JSON).body(body);
    }
}
