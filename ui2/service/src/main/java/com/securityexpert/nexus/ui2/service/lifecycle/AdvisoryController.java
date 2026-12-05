package com.securityexpert.nexus.ui2.service.lifecycle;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;

import jakarta.servlet.http.HttpServletRequest;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.CacheControl;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

import com.securityexpert.nexus.ui2.platform.RoleToken;
import com.securityexpert.nexus.ui2.service.advisorystore.AdvisoryFixRuleService;
import com.securityexpert.nexus.ui2.service.advisorystore.AdvisoryReadService;
import com.securityexpert.nexus.ui2.service.privacy.PrivacyMaskingResponseBodyAdvice;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;
import com.securityexpert.nexus.ui2.service.security.RbacEvaluator;

/**
 * Read interface of advisory matching, part 1 (docs/design/ADVISORY_MATCHING_CONTRACT.md section 8). The three {@code GET}
 * routes map to the action of {@code GET /api/v2/lifecycle} (device read). The one write is the decision on a proposed Check
 * Point fix rule (amendment A-2026-11-13, A.9): {@code POST .../advisories/{id}/fix-rule-decision}, the action
 * {@code advisory_fix_rule_decide}, {@code security_admin} only, never the replay viewer or a machine session. Advisory
 * data is public; device names are masked for the replay viewer by the response masking advice (key {@code hostname}).
 */
@RestController
public final class AdvisoryController {

    private final AdvisoryReadService advisories;
    private final AdvisoryFixRuleService fixRules;
    private final RbacEvaluator rbac;

    public AdvisoryController(AdvisoryReadService advisories, AdvisoryFixRuleService fixRules) {
        this(advisories, fixRules, null);
    }

    @Autowired
    public AdvisoryController(AdvisoryReadService advisories, AdvisoryFixRuleService fixRules, RbacEvaluator rbac) {
        this.advisories = advisories;
        this.fixRules = fixRules;
        this.rbac = rbac;
    }

    @GetMapping("/api/v2/lifecycle/advisories")
    public Map<String, Object> list() {
        return advisories.list(Instant.now());
    }

    /**
     * The advisory with its device verdicts and its proposed fix rules. {@code can_decide_fix_rules} says whether this session
     * may confirm or reject a proposal (the screen shows the buttons only then; the server decides every request again).
     */
    @GetMapping("/api/v2/lifecycle/advisories/{id}")
    public ResponseEntity<?> detail(@PathVariable String id, HttpServletRequest request) {
        return advisories.detail(id, Instant.now()).<ResponseEntity<?>>map(body -> {
            var withAccess = new LinkedHashMap<>(body);
            withAccess.put("can_decide_fix_rules", mayDecide(request));
            return ResponseEntity.ok(withAccess);
        }).orElseGet(() -> ResponseEntity.status(404).body(Map.of("error", "ADVISORY_NOT_FOUND")));
    }

    private boolean mayDecide(HttpServletRequest request) {
        String actor = (String) request.getAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE);
        return rbac != null && actor != null && !PrivacyMaskingResponseBodyAdvice.isReplayViewer(request)
                && rbac.evaluate(actor, Optional.of(RoleToken.SECURITY_ADMIN), Instant.now()).outcome().proceeds();
    }

    /** Confirm or reject one proposed fix rule. The gate chain has already required the security_admin role. */
    @PostMapping("/api/v2/lifecycle/advisories/{id}/fix-rule-decision")
    public ResponseEntity<Map<String, Object>> decideFixRule(@PathVariable String id,
            @RequestBody(required = false) Map<String, Object> body, HttpServletRequest request) {
        String actor = (String) request.getAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE);
        AdvisoryFixRuleService.Answer answer = actor == null || PrivacyMaskingResponseBodyAdvice.isReplayViewer(request)
                ? new AdvisoryFixRuleService.Answer(403, Map.of("code", "FIX_RULE_DECISION_NOT_PERMITTED", "error", "FIX_RULE_DECISION_NOT_PERMITTED"))
                : fixRules.decide(actor, id, body);
        return ResponseEntity.status(answer.status()).cacheControl(CacheControl.noStore()).contentType(MediaType.APPLICATION_JSON)
                .body(answer.body());
    }

    @GetMapping("/api/v2/lifecycle/advisory-sources")
    public Map<String, Object> sources() {
        return advisories.sources(Instant.now());
    }
}
