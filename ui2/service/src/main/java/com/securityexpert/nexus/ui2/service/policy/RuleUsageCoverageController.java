package com.securityexpert.nexus.ui2.service.policy;

import java.time.LocalDate;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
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

import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.CoverageRow;
import com.securityexpert.nexus.ui2.service.policy.PolicyQueryService;
import com.securityexpert.nexus.ui2.service.policy.RouCoverageService;

/**
 * The rule-day coverage of the rule object usage ledger (amendment sections 6.4 and 6.8; step L6), one rule of one policy:
 * {@code GET /api/v2/policy/policies/{id}/rule-usage-coverage?rule=<ledger rule key>[&since=YYYY-MM-DD]}. Read-only, under the
 * existing {@code policy_read} action (so aiview is included). The answer holds, per ledger day, the closed coverage word, the
 * number of enforcing gateways the day did not cover and the snapshot basis, then the covered-day count (days with the word
 * COVERED only, not required to be consecutive) and the calendar span beside it. It never carries a gateway value, a
 * device id or an upload digest, so the masked and the unmasked answer have the same closed fields.
 */
@RestController
public final class RuleUsageCoverageController {
    /** The most recent days listed; older days still count in the totals and are reported as {@code daysNotShown}. */
    static final int MAX_DAYS = 2000;
    private final RouCoverageService coverage;
    private final PolicyQueryService policies;

    public RuleUsageCoverageController(RouCoverageService coverage, PolicyQueryService policies) {
        this.coverage = coverage;
        this.policies = policies;
    }

    @GetMapping("/api/v2/policy/policies/{id}/rule-usage-coverage")
    public ResponseEntity<Map<String, Object>> ruleUsageCoverage(@PathVariable String id, @RequestParam String rule,
            @RequestParam(required = false) String since) {
        if (!token(id) || !token(rule)) return error(HttpStatus.BAD_REQUEST);
        LocalDate from = null;
        if (since != null && !since.isEmpty()) {
            try {
                from = LocalDate.parse(since);
            } catch (DateTimeParseException invalid) {
                return error(HttpStatus.BAD_REQUEST);
            }
        }
        if (!policies.exists(id)) return error(HttpStatus.NOT_FOUND);
        List<CoverageRow> rows = coverage.days(id, rule, from);
        var covered = coverage.coveredDays(id, rule, from);
        int skip = Math.max(0, rows.size() - MAX_DAYS);
        List<Map<String, Object>> days = new ArrayList<>();
        for (CoverageRow row : rows.subList(skip, rows.size())) {
            Map<String, Object> day = new LinkedHashMap<>();
            day.put("day", row.day().toString());
            day.put("word", row.word().name());
            day.put("missingGateways", row.missingGateways());
            day.put("basis", row.basis().name());
            days.add(day);
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("ruleKey", rule);
        body.put("days", days);
        body.put("daysNotShown", skip);
        body.put("countedWords", List.of("COVERED"));
        body.put("coveredDays", covered.coveredDays());
        body.put("calendarSpanDays", covered.calendarSpanDays());
        body.put("firstDay", covered.firstDay() == null ? null : covered.firstDay().toString());
        body.put("lastDay", covered.lastDay() == null ? null : covered.lastDay().toString());
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(body);
    }

    private static boolean token(String value) {
        return value != null && !value.isBlank() && value.length() <= 200 && value.chars().noneMatch(Character::isISOControl);
    }

    private static ResponseEntity<Map<String, Object>> error(HttpStatus status) {
        return ResponseEntity.status(status).cacheControl(CacheControl.noStore()).body(Map.of("error", status.name()));
    }
}
