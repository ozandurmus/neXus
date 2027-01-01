package com.securityexpert.nexus.ui2.service.policy;

import com.securityexpert.nexus.ui2.service.policy.PolicyRuleCleanup.Kind;
import com.securityexpert.nexus.ui2.service.policy.PolicyRuleCleanup.Period;
import com.securityexpert.nexus.ui2.service.privacy.PrivacyMaskingResponseBodyAdvice;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import jakarta.servlet.http.HttpServletRequest;
import java.util.*;
import java.util.function.Function;
import org.springframework.http.*;
import org.springframework.web.bind.annotation.*;

/** Reports &gt; Rule cleanup: disabled and deleted rules of a period (policy_read, no-store, read-only). */
@RestController
public final class PolicyRuleCleanupController {
    private static final int MOST_POLICIES = 200;
    private static final int XLSX_BATCH = 500;
    private final PolicyRuleCleanupService cleanup;
    private final PolicyBulkhead heavy;
    private final TopologyNamePseudonymizer names;
    private final SubnetPreservingIpMasker ips;

    public PolicyRuleCleanupController(PolicyRuleCleanupService cleanup, PolicyBulkhead heavy, TopologyNamePseudonymizer names,
            SubnetPreservingIpMasker ips) {
        this.cleanup = cleanup; this.heavy = heavy; this.names = names; this.ips = ips;
    }

    @GetMapping("/api/v2/policy/rule-cleanup")
    public ResponseEntity<?> summary(@RequestParam(defaultValue = "") String from, @RequestParam(defaultValue = "") String to,
            @RequestParam(required = false) List<String> policyId) {
        return answer(from, to, policyId, report -> ok(new PolicyResponse(cleanup.summary(report))));
    }

    @GetMapping("/api/v2/policy/rule-cleanup/rules")
    public ResponseEntity<?> rules(@RequestParam(defaultValue = "") String from, @RequestParam(defaultValue = "") String to,
            @RequestParam(required = false) List<String> policyId, @RequestParam(defaultValue = "ALL") String kind,
            @RequestParam(defaultValue = "0") int page) {
        if (page < 0 || !kind.equals("ALL") && Arrays.stream(Kind.values()).noneMatch(k -> k.name().equals(kind))) return error(HttpStatus.BAD_REQUEST);
        Kind chosen = kind.equals("ALL") ? null : Kind.valueOf(kind);
        return answer(from, to, policyId, report -> ok(new PolicyResponse(cleanup.rules(report, chosen, page))));
    }

    /** The file is built from the same rows as the screen; AIView gets it masked. */
    @GetMapping("/api/v2/policy/rule-cleanup.xlsx")
    public ResponseEntity<?> xlsx(@RequestParam(defaultValue = "") String from, @RequestParam(defaultValue = "") String to,
            @RequestParam(required = false) List<String> policyId, HttpServletRequest request) {
        boolean masked = PrivacyMaskingResponseBodyAdvice.isReplayViewer(request);
        return answer(from, to, policyId, report -> {
            Function<Map<String, Object>, Map<String, Object>> shown = body -> masked ? PolicyRuleCleanupPrivacy.mask(body, names, ips) : body;
            var byId = new HashMap<String, PolicyRuleCleanupService.Policy>();
            var order = new ArrayList<String>();
            int count = 0;
            for (var policy : report.policies()) {
                byId.put(policy.info().policyId(), policy);
                order.add(policy.info().policyId());
                count += policy.entries().size();
            }
            byte[] file = PolicyRuleCleanupXlsx.workbook(shown.apply(cleanup.summary(report)), order, count, id -> {
                var listed = PolicyRuleCleanupService.listed(byId.get(id), null);
                var rows = new ArrayList<Map<String, Object>>(listed.size());
                for (int start = 0; start < listed.size() && start < PolicyRuleCleanupXlsx.ROW_LIMIT; start += XLSX_BATCH)
                    cleanup.details(listed.subList(start, Math.min(start + XLSX_BATCH, listed.size())))
                        .forEach(d -> rows.add(shown.apply(PolicyRuleCleanupXlsx.row(d))));
                return rows;
            });
            return ResponseEntity.ok().cacheControl(CacheControl.noStore())
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"rule-cleanup.xlsx\"")
                .contentType(MediaType.parseMediaType("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"))
                .body(file);
        });
    }

    private ResponseEntity<?> answer(String from, String to, List<String> policyId,
            Function<PolicyRuleCleanupService.Report, ResponseEntity<?>> work) {
        List<String> ids = policyId == null ? List.of() : policyId.stream().filter(id -> !id.isEmpty()).distinct().toList();
        if (ids.size() > MOST_POLICIES || ids.stream().anyMatch(id -> id.length() > 1000)) return error(HttpStatus.BAD_REQUEST);
        Period period;
        try { period = Period.parse(from, to); } catch (IllegalArgumentException invalid) { return error(HttpStatus.BAD_REQUEST); }
        return heavy.run(() -> {
            try { return work.apply(cleanup.load(period, ids, java.time.Instant.now())); }
            catch (NoSuchElementException unknown) { return error(HttpStatus.NOT_FOUND); }
        });
    }

    private static ResponseEntity<?> ok(Object body) { return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(body); }
    private static ResponseEntity<?> error(HttpStatus status) {
        return ResponseEntity.status(status).cacheControl(CacheControl.noStore()).body(Map.of("error", status.name()));
    }
}
