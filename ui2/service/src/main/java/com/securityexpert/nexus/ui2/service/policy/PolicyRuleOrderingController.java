package com.securityexpert.nexus.ui2.service.policy;

import com.securityexpert.nexus.ui2.service.privacy.PrivacyMaskingResponseBodyAdvice;
import jakarta.servlet.http.HttpServletRequest;
import java.util.LinkedHashMap;
import java.util.Map;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * Policy Insights cleanup workflows step 6 (Flow 12, Q33): read-only rule-ordering recommendations combining collected hit
 * counts, cited official vendor guidance (docs/design/POLICY_INSIGHTS_RULE_ORDERING_VENDOR_RESEARCH_2026_12_20.md), and I7
 * ({@link PolicyReorder}) crossed-rule equivalence checks.
 *
 * <p>One route, {@code POLICY_READ} like every Insights read (aiview included, masked through {@link PolicyPrivacy}).
 * Zero device contact, stores nothing, zero mutation stages. Supports {@code ?format=json} (default) and
 * {@code ?format=csv} (POL-01 Report.0 recommendation export).
 */
@RestController
public final class PolicyRuleOrderingController {
    private final PolicyQueryService policies;
    private final PolicyBulkhead heavy;

    public PolicyRuleOrderingController(PolicyQueryService policies, PolicyBulkhead heavy) {
        this.policies = policies;
        this.heavy = heavy;
    }

    @GetMapping("/api/v2/policy/policies/{id}/rule-ordering")
    public ResponseEntity<?> ruleOrdering(@PathVariable String id,
            @RequestParam(name = "format", required = false, defaultValue = "json") String format,
            HttpServletRequest request) {
        if (id == null || id.isBlank() || id.length() > 200 || id.chars().anyMatch(Character::isISOControl)) {
            return error(HttpStatus.BAD_REQUEST, "RULE_ORDERING_REQUEST_INVALID", "The policy id is not valid.");
        }
        boolean csv = "csv".equals(format);
        if (!csv && !"json".equals(format)) {
            return error(HttpStatus.BAD_REQUEST, "RULE_ORDERING_REQUEST_INVALID", "The format is json or csv.");
        }
        boolean masked = PrivacyMaskingResponseBodyAdvice.isReplayViewer(request);
        return heavy.run(() -> {
            var snapshot = policies.find(id);
            if (snapshot.isEmpty()) {
                return error(HttpStatus.NOT_FOUND, "POLICY_NOT_FOUND", "No stored policy snapshot has this id.");
            }
            if (csv) {
                byte[] file = policies.ruleOrderingCsv(snapshot.get(), masked);
                return ResponseEntity.ok().cacheControl(CacheControl.noStore())
                    .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=pol-01-rule-ordering.csv")
                    .contentType(MediaType.parseMediaType("text/csv;charset=UTF-8")).body(file);
            }
            return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(policies.ruleOrdering(snapshot.get(), masked));
        });
    }

    private static ResponseEntity<?> error(HttpStatus status, String code, String message) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("code", code);
        out.put("error", status.name());
        out.put("message", message);
        return ResponseEntity.status(status).cacheControl(CacheControl.noStore()).contentType(MediaType.APPLICATION_JSON).body(out);
    }
}
