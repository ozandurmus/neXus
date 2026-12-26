package com.securityexpert.nexus.ui2.service.change;

import java.util.List;
import java.util.Map;

import jakarta.servlet.http.HttpServletRequest;

import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

import com.securityexpert.nexus.ui2.service.privacy.PrivacyMaskingResponseBodyAdvice;

/**
 * The change module's API, part S0 of docs/design/RULE_CHANGE_JOBS_DESIGN_2026_12_26.md:
 * {@code POST /api/v2/change/rule-lists/resolve} ({@code change_rule_list_resolve}: security_admin, operation_admin and
 * aiview masked). A POST only because the list does not fit a query string: it reads stored policies and writes nothing.
 */
@RestController
public final class RuleListController {

    /** {@code lines}: the pasted list, one UID, name or {@code #number} each; {@code candidateId}: the chosen policy. */
    public record ResolveRequest(List<String> lines, String candidateId) {
    }

    private final RuleListService service;

    public RuleListController(RuleListService service) {
        this.service = service;
    }

    @PostMapping("/api/v2/change/rule-lists/resolve")
    public ResponseEntity<RuleListResponse> resolve(@RequestBody ResolveRequest body, HttpServletRequest request) {
        boolean masked = PrivacyMaskingResponseBodyAdvice.isReplayViewer(request);
        try {
            return answer(200, service.resolve(body.lines(), body.candidateId(), masked), masked);
        } catch (RuleListResolver.Refusal refusal) {
            return answer(400, Map.of("error", refusal.code()), masked);
        }
    }

    private static ResponseEntity<RuleListResponse> answer(int status, Map<String, Object> body, boolean masked) {
        return ResponseEntity.status(status).cacheControl(CacheControl.noStore()).body(new RuleListResponse(body, masked));
    }
}
