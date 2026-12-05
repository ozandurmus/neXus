package com.securityexpert.nexus.ui2.service.policy;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.springframework.http.CacheControl;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import com.securityexpert.nexus.ui2.service.policy.PolicyQueryService;
import com.securityexpert.nexus.ui2.service.policy.RouRuleLedgerView;

/**
 * What the rule object usage ledger knows about the rules of one page of a policy (amendment section 13, the rule table's
 * "Seen in logs" column): {@code GET /api/v2/policy/policies/{id}/rule-usage-ledger/rules?rule=<rule id>&rule=...}, at most
 * {@link #MAX_RULES} ids per call. The ids are the rule ids of the stored snapshot (the ones the rule table carries), never a
 * ledger key; the ledger key is derived server side. Read-only, under the existing {@code policy_read} action (so aiview is
 * included). The answer holds dates, counts and closed words per rule and nothing else: no gateway value, device id, upload
 * digest or object name, so the masked and the unmasked answer have the same closed fields.
 */
@RestController
public final class RuleUsageLedgerRulesController {
    static final int MAX_RULES = 200;
    private final RouRuleLedgerView view;
    private final PolicyQueryService policies;

    public RuleUsageLedgerRulesController(RouRuleLedgerView view, PolicyQueryService policies) {
        this.view = view;
        this.policies = policies;
    }

    @GetMapping("/api/v2/policy/policies/{id}/rule-usage-ledger/rules")
    public ResponseEntity<Map<String, Object>> rules(@PathVariable String id, @RequestParam(name = "rule", required = false) List<String> rule) {
        if (!token(id) || rule == null || rule.isEmpty() || rule.size() > MAX_RULES || !rule.stream().allMatch(RuleUsageLedgerRulesController::token)) {
            return error(HttpStatus.BAD_REQUEST);
        }
        if (!policies.exists(id)) return error(HttpStatus.NOT_FOUND);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("rules", view.rules(id, rule).stream().map(RouRuleLedgerView::render).toList());
        body.put("countedWords", List.of("COVERED"));
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(body);
    }

    private static boolean token(String value) {
        return value != null && !value.isBlank() && value.length() <= 200 && value.chars().noneMatch(Character::isISOControl);
    }

    private static ResponseEntity<Map<String, Object>> error(HttpStatus status) {
        return ResponseEntity.status(status).cacheControl(CacheControl.noStore()).body(Map.of("error", status.name()));
    }
}
