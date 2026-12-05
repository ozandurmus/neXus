package com.securityexpert.nexus.ui2.service.policy;

import java.util.Map;

import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import com.securityexpert.nexus.ui2.service.policy.PolicyQueryService;
import com.securityexpert.nexus.ui2.service.policy.PolicyResponse;
import com.securityexpert.nexus.ui2.service.policy.RouLedgerCalendar;

/**
 * The gateway day calendar of the rule object usage ledger (RULE_OBJECT_USAGE_LEDGER_AMENDMENT section 13): for each of the last N ledger days
 * and each enrolled gateway of the policy, COVERED, UNKNOWN (the day's uploads held no row for the gateway) or NO_UPLOAD, and per day the
 * unattributable-row count and ratio. Read-only, the same action as the sibling ledger reads (policy_read). The answer is device ids, counts,
 * dates and closed words; a masked (aiview) viewer gets the existing device pseudonyms for the gateway names through the policy projection.
 */
@RestController
public final class RuleUsageLedgerCalendarController {
    private final PolicyQueryService policies;
    private final RouLedgerCalendar calendar;

    @org.springframework.beans.factory.annotation.Autowired
    public RuleUsageLedgerCalendarController(PolicyQueryService policies, RouLedgerCalendar calendar) {
        this.policies = policies; this.calendar = calendar;
    }

    @GetMapping("/api/v2/policy/policies/{id}/rule-usage-ledger/calendar")
    public ResponseEntity<?> calendar(@PathVariable String id, @RequestParam(name = "days", required = false) Integer days) {
        var snapshot = policies.find(id);
        if (snapshot.isEmpty()) return ResponseEntity.status(404).cacheControl(CacheControl.noStore()).body(Map.of("error", "POLICY_NOT_FOUND"));
        return ResponseEntity.ok().cacheControl(CacheControl.noStore())
            .body(new PolicyResponse(calendar.calendar(id, snapshot.get().metadata().targets(), RouLedgerCalendar.clampDays(days))));
    }
}
