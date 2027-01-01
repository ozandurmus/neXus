package com.securityexpert.nexus.ui2.service.policy;

import java.time.Instant;
import java.util.Map;
import java.util.function.BiFunction;

import jakarta.servlet.http.HttpServletRequest;

import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import com.securityexpert.nexus.ui2.platform.AuthzOutcome;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.service.privacy.PrivacyMaskingResponseBodyAdvice;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;
import com.securityexpert.nexus.ui2.service.security.RbacEvaluator;

/**
 * The accesses that passed on one rule since its package's last install: asked by who may upload a log for the policy, never
 * by the replay viewer. The browser sends the policy and the rule id, and a start only where the install time is unknown.
 */
@RestController
public final class PolicyRuleTrafficController {

    static final String PATH = "/api/v2/policy/policies/{id}/rule-activity";

    public record AskRequest(String ruleId, String from) {
    }

    public record CancelRequest(String runId) {
    }

    private final PolicyQueryService policies;
    private final PolicyRuleTrafficService service;
    private final RbacEvaluator rbac;

    public PolicyRuleTrafficController(PolicyQueryService policies, PolicyRuleTrafficService service, RbacEvaluator rbac) {
        this.policies = policies;
        this.service = service;
        this.rbac = rbac;
    }

    @GetMapping(PATH)
    public ResponseEntity<Map<String, Object>> current(@PathVariable String id, @RequestParam String ruleId,
            HttpServletRequest request) {
        return ofPolicy(id, request, (actor, snapshot) -> service.current(actor, snapshot, ruleId));
    }

    @PostMapping(PATH)
    public ResponseEntity<Map<String, Object>> ask(@PathVariable String id, @RequestBody AskRequest body,
            HttpServletRequest request) {
        return ofPolicy(id, request,
                (actor, snapshot) -> service.start(actor, snapshot, body.ruleId(), body.from()));
    }

    @PostMapping(PATH + "/cancel")
    public ResponseEntity<Map<String, Object>> cancel(@PathVariable String id, @RequestBody CancelRequest body,
            HttpServletRequest request) {
        return ofPolicy(id, request, (actor, snapshot) -> service.cancel(actor, body.runId()));
    }

    @GetMapping(PATH + ".csv")
    public ResponseEntity<byte[]> file(@PathVariable String id, @RequestParam String runId,
            @RequestParam(required = false) String kind, HttpServletRequest request) {
        String actor = actor(request);
        if (actor == null) return ResponseEntity.status(403).cacheControl(CacheControl.noStore()).build();
        if (policies.find(id).isEmpty()) return ResponseEntity.status(404).cacheControl(CacheControl.noStore()).build();
        try {
            PolicyRuleTrafficService.Download download = service.download(actor, runId, kind);
            return ResponseEntity.ok().header("Content-Type", "text/csv;charset=UTF-8")
                    .header("Content-Disposition", "attachment; filename=\"" + download.fileName() + "\"")
                    .cacheControl(CacheControl.noStore()).body(download.content());
        } catch (PolicySplunkLogService.Refusal refusal) {
            return ResponseEntity.status(refusal.status()).cacheControl(CacheControl.noStore()).build();
        }
    }

    /** The same permission as the upload of a log, or null. */
    private String actor(HttpServletRequest request) {
        String actor = (String) request.getAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE);
        if (actor == null || PrivacyMaskingResponseBodyAdvice.isReplayViewer(request)
                || rbac.evaluateAny(actor, ActionRegistry.POLICY_OFFLINE_WRITE_ROLES, Instant.now())
                        .outcome() != AuthzOutcome.PERMITTED) {
            return null;
        }
        return actor;
    }

    private ResponseEntity<Map<String, Object>> ofPolicy(String id, HttpServletRequest request,
            BiFunction<String, PolicySnapshot, Map<String, Object>> work) {
        String actor = actor(request);
        if (actor == null) {
            return answer(403, Map.of("error", "ADMIN_REQUIRED", "message", "Your role may not ask for the log of a rule."));
        }
        var snapshot = policies.find(id);
        if (snapshot.isEmpty()) {
            return answer(404, Map.of("error", "POLICY_NOT_FOUND", "message", "No stored collection of this policy was found."));
        }
        try {
            return answer(200, work.apply(actor, snapshot.get()));
        } catch (PolicySplunkLogService.Refusal refusal) {
            return answer(refusal.status(), refusal.body());
        }
    }

    private static ResponseEntity<Map<String, Object>> answer(int status, Map<String, Object> body) {
        return ResponseEntity.status(status).cacheControl(CacheControl.noStore()).body(body);
    }
}
