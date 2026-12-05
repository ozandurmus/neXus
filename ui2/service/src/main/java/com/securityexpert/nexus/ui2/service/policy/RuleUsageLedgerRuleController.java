package com.securityexpert.nexus.ui2.service.policy;

import java.util.Map;

import org.springframework.http.CacheControl;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import com.securityexpert.nexus.ui2.service.policy.PolicyQueryService;
import com.securityexpert.nexus.ui2.service.policy.PolicyResponse;
import com.securityexpert.nexus.ui2.service.policy.RouLedgerRuleDetail;

/**
 * The rule detail of the rule object usage ledger (amendment section 13 "Rule detail"; step L8), one rule of one stored policy:
 * {@code GET /api/v2/policy/policies/{id}/rule-usage-ledger/rule-detail?rule=<ruleId>}. Read-only, under the existing {@code policy_read}
 * action (so aiview is included). The answer lists, per object and member of the rule, the ledger state, last seen, days seen,
 * flow count, covered days and the "under observation" / "candidate" flag. It is a policy response: the AIView projection
 * ({@code PolicyPrivacy}) passes dates, counts and closed words and pseudonymizes object and rule names; it never carries a
 * gateway value, an upload digest or an observed value.
 */
@RestController
public final class RuleUsageLedgerRuleController {
    private final RouLedgerRuleDetail detail;
    private final PolicyQueryService policies;

    public RuleUsageLedgerRuleController(RouLedgerRuleDetail detail, PolicyQueryService policies) {
        this.detail = detail;
        this.policies = policies;
    }

    @GetMapping("/api/v2/policy/policies/{id}/rule-usage-ledger/rule-detail")
    public ResponseEntity<?> ruleDetail(@PathVariable String id, @RequestParam(name = "rule", required = false) String ruleId) {
        if (!token(id) || !token(ruleId)) return error(HttpStatus.BAD_REQUEST);
        var snapshot = policies.find(id);
        if (snapshot.isEmpty()) return error(HttpStatus.NOT_FOUND);
        return detail.detail(snapshot.get(), ruleId)
            .<ResponseEntity<?>>map(body -> ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(new PolicyResponse(body)))
            .orElseGet(() -> error(HttpStatus.NOT_FOUND));
    }

    private static boolean token(String value) {
        return value != null && !value.isBlank() && value.length() <= 200 && value.chars().noneMatch(Character::isISOControl);
    }

    private static ResponseEntity<Map<String, Object>> error(HttpStatus status) {
        return ResponseEntity.status(status).cacheControl(CacheControl.noStore()).body(Map.of("error", status.name()));
    }
}
