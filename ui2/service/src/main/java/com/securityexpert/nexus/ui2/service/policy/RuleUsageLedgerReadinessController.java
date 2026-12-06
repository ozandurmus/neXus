package com.securityexpert.nexus.ui2.service.policy;

import java.util.Map;

import org.springframework.http.CacheControl;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RestController;

/**
 * The evidence readiness of one policy (amendment D1, sections 6.4 and 13): {@code GET /api/v2/policy/policies/{id}/rule-usage-ledger/readiness}.
 * How many rules reached the covered days that unlock removal proposals, how many are under observation and why the rest cannot count.
 * Read-only, under the existing {@code policy_read} action (so aiview is included). The answer holds counts, one date and closed words and
 * nothing else: no rule name or id, gateway value or upload digest, so the masked and the unmasked answer have the same fields. An
 * unreadable ledger or snapshot answers {@code UNKNOWN} with a reason word and no count.
 */
@RestController
public final class RuleUsageLedgerReadinessController {
    private final RouLedgerReadiness readiness;
    private final PolicyQueryService policies;

    public RuleUsageLedgerReadinessController(RouLedgerReadiness readiness, PolicyQueryService policies) {
        this.readiness = readiness;
        this.policies = policies;
    }

    @GetMapping("/api/v2/policy/policies/{id}/rule-usage-ledger/readiness")
    public ResponseEntity<Map<String, Object>> readiness(@PathVariable String id) {
        if (!token(id)) return error(HttpStatus.BAD_REQUEST, "BAD_REQUEST");
        if (!policies.exists(id)) return error(HttpStatus.NOT_FOUND, "POLICY_NOT_FOUND");
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(RouLedgerReadiness.render(readiness.readiness(id)));
    }

    private static boolean token(String value) {
        return value != null && !value.isBlank() && value.length() <= 200 && value.chars().noneMatch(Character::isISOControl);
    }

    private static ResponseEntity<Map<String, Object>> error(HttpStatus status, String word) {
        return ResponseEntity.status(status).cacheControl(CacheControl.noStore()).body(Map.of("error", word));
    }
}
