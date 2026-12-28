package com.securityexpert.nexus.ui2.service.policy;

import com.securityexpert.nexus.ui2.service.policy.*;
import com.securityexpert.nexus.ui2.service.privacy.PrivacyMaskingResponseBodyAdvice;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.*;
import org.springframework.web.bind.annotation.*;
import java.util.*;

@RestController
public final class PolicyController {
    private final PolicyQueryService policies;
    private final PolicyBulkhead heavy;
    private final PolicyHygieneFleetSummary fleetSummary;
    private final HaPolicyPairService haPairs;
    /** The usage ledger's per-rule evidence for rules.csv; null only where a test builds the controller without it (the file then holds the counter columns only). */
    private final RouRuleLedgerView ledger;
    public PolicyController(PolicyQueryService policies) { this(policies, new PolicyBulkhead()); }
    public PolicyController(PolicyQueryService policies, PolicyBulkhead heavy) { this(policies, heavy, new PolicyHygieneFleetSummary(policies)); }
    public PolicyController(PolicyQueryService policies, PolicyBulkhead heavy, PolicyHygieneFleetSummary fleetSummary) {
        this(policies, heavy, fleetSummary, null);
    }
    public PolicyController(PolicyQueryService policies, PolicyBulkhead heavy, PolicyHygieneFleetSummary fleetSummary,
            HaPolicyPairService haPairs) {
        this(policies, heavy, fleetSummary, haPairs, null);
    }
    @org.springframework.beans.factory.annotation.Autowired
    public PolicyController(PolicyQueryService policies, PolicyBulkhead heavy, PolicyHygieneFleetSummary fleetSummary,
            HaPolicyPairService haPairs, RouRuleLedgerView ledger) {
        this.policies = policies; this.heavy = heavy; this.fleetSummary = fleetSummary; this.haPairs = haPairs; this.ledger = ledger;
    }

    /**
     * HA pair policy comparison (record 2026-11-14 decision 6): per Cisco ASA / FortiGate pair and context SAME,
     * HA_POLICY_DIVERGENT or UNKNOWN with a reason, from stored snapshots. Read-only; the hash and the rule content are
     * never returned, and nothing is merged or counted once here.
     */
    @GetMapping("/api/v2/policy/ha-pairs")
    public ResponseEntity<?> haPairs() {
        if (haPairs == null) return error(HttpStatus.SERVICE_UNAVAILABLE);
        return heavy.run(() -> {
            try {
                return ok(haPairs.view());
            } catch (IllegalStateException unavailable) {
                // The stored configuration cannot be read (no artefact store): UNKNOWN for all, never an empty "no pairs".
                return error(HttpStatus.SERVICE_UNAVAILABLE);
            }
        });
    }

    /** The label filter of Insights, risky rules and the object search; absent only where a test builds the controller without it (a chosen label is then 503). */
    private volatile PolicyLabelFilter labelFilter;

    @org.springframework.beans.factory.annotation.Autowired(required = false)
    public void setPolicyLabelFilter(PolicyLabelFilter filter) { this.labelFilter = filter; }

    /**
     * Runs {@code work} with the checked {@code labels=} filter, or with null when nothing is chosen. A value that names no label in
     * use is a 400 with its own message: the answer is never unfiltered while it looks filtered.
     */
    private ResponseEntity<?> labelled(String labels, boolean masked, java.util.function.Function<PolicyLabelFilter.Chosen, ResponseEntity<?>> work) {
        if (labels == null || labels.isEmpty()) return work.apply(null);
        var filter = labelFilter;
        if (filter == null) return error(HttpStatus.SERVICE_UNAVAILABLE);
        PolicyLabelFilter.Chosen chosen;
        try { chosen = filter.choose(labels, masked).orElse(null); }
        catch (PolicyLabelFilter.UnknownLabel unknown) {
            return ResponseEntity.badRequest().cacheControl(CacheControl.noStore())
                .body(Map.of("error", PolicyLabelFilter.UNKNOWN_LABEL, "message", PolicyLabelFilter.UNKNOWN_LABEL_MESSAGE));
        }
        return work.apply(chosen);
    }

    /** The cached fleet summary; never computes on the request path (the background pass fills it). */
    @GetMapping("/api/v2/policy/hygiene-summary")
    public ResponseEntity<?> hygieneSummary(@RequestParam(defaultValue = "") String labels, HttpServletRequest request) {
        boolean masked = !labels.isEmpty() && PrivacyMaskingResponseBodyAdvice.isReplayViewer(request);
        return labelled(labels, masked, chosen -> ok(new PolicyResponse(fleetSummary.view(chosen))));
    }

    @GetMapping("/api/v2/policy/policies/{id}/hygiene")
    public ResponseEntity<?> hygiene(@PathVariable String id, @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "") String findingClass, @RequestParam(defaultValue = "") String severity,
            @RequestParam(name = "days", required = false) Integer requestedDays) {
        int days = unusedDays(requestedDays);
        if (page < 0 || !validHygiene(findingClass, severity, days)) return error(HttpStatus.BAD_REQUEST);
        return heavy.run(() -> policies.find(id).<ResponseEntity<?>>map(s -> ok(policies.hygiene(s, page, findingClass, severity, days)))
            .orElseGet(() -> error(HttpStatus.NOT_FOUND)));
    }
    /** Policy Insights phase P1: the package overview and one page of the Check Point insight list (read-only, stored evidence only). */
    @GetMapping("/api/v2/policy/policies/{id}/insights")
    public ResponseEntity<?> insights(@PathVariable String id, @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "") String type, @RequestParam(defaultValue = "") String grade,
            @RequestParam(name = "days", required = false) Integer requestedDays) {
        int days = unusedDays(requestedDays);
        if (page < 0 || !validInsight(type, grade, days)) return error(HttpStatus.BAD_REQUEST);
        return heavy.run(() -> policies.find(id).<ResponseEntity<?>>map(s -> ok(withHorizon(policies.insights(s, page, type, grade, days))))
            .orElseGet(() -> error(HttpStatus.NOT_FOUND)));
    }
    /** The "Risky rules" lists of one package (PO 2026-12-23): the six counts and one page of one list (read-only, stored evidence only). */
    @GetMapping("/api/v2/policy/policies/{id}/risky-rules")
    public ResponseEntity<?> riskyRules(@PathVariable String id, @RequestParam(defaultValue = "ANY_SOURCE") String list,
            @RequestParam(defaultValue = "MEMBERS") String state, @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "") String q, @RequestParam(name = "days", required = false) Integer requestedDays,
            @RequestParam(defaultValue = "") String labels, HttpServletRequest request) {
        int days = unusedDays(requestedDays);
        if (page < 0 || !validRisky(list, state, q, days))
            return error(HttpStatus.BAD_REQUEST);
        boolean masked = PrivacyMaskingResponseBodyAdvice.isReplayViewer(request);
        return labelled(labels, masked, chosen -> heavy.run(() -> policies.find(id).<ResponseEntity<?>>map(s -> {
            if (chosen == null) return ok(policies.riskyRules(s, list, state, page, q, masked));
            boolean matches = carries(chosen, s);
            Map<String, Object> body = new LinkedHashMap<>();
            if (matches) body.putAll(policies.riskyRules(s, list, state, page, q, masked).body());
            else {
                // No counts and no rows: the policy is not part of the filtered answer, which is not the same as having no risky rule.
                body.put("vendor", s.metadata().vendor());
                body.put("supported", PolicyRiskyRules.VENDORS.contains(s.metadata().vendor()));
            }
            body.put("labelFilter", Map.of("values", chosen.values(), "policyMatches", matches));
            return ok(new PolicyResponse(body));
        }).orElseGet(() -> error(HttpStatus.NOT_FOUND))));
    }
    /** One risky-rules list as CSV; the body is masked here for AIView because it is not a projected JSON response. */
    @GetMapping("/api/v2/policy/policies/{id}/risky-rules.csv")
    public ResponseEntity<?> riskyRulesCsv(@PathVariable String id, @RequestParam(defaultValue = "ANY_SOURCE") String list,
            @RequestParam(defaultValue = "MEMBERS") String state, @RequestParam(defaultValue = "") String q,
            @RequestParam(name = "days", required = false) Integer requestedDays,
            @RequestParam(defaultValue = "") String labels, HttpServletRequest request) {
        int days = unusedDays(requestedDays);
        if (!validRisky(list, state, q, days))
            return error(HttpStatus.BAD_REQUEST);
        boolean masked = PrivacyMaskingResponseBodyAdvice.isReplayViewer(request);
        return labelled(labels, masked, chosen -> heavy.run(() -> policies.find(id).<ResponseEntity<?>>map(s -> ResponseEntity.ok()
            .cacheControl(CacheControl.noStore())
            .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=policy-risky-rules.csv")
            .contentType(MediaType.parseMediaType("text/csv;charset=UTF-8"))
            .body(chosen == null ? policies.riskyRulesCsv(s, list, state, q, masked)
                : PolicyRiskyRules.filteredCsv(chosen.words(), carries(chosen, s), () -> policies.riskyRulesCsv(s, list, state, q, masked))))
            .orElseGet(() -> error(HttpStatus.NOT_FOUND))));
    }
    /** One decision per rule of one package (PO 2026-12-26): the counts and one page of one list (read-only, stored evidence only). */
    @GetMapping("/api/v2/policy/policies/{id}/rule-decisions")
    public ResponseEntity<?> ruleDecisions(@PathVariable String id, @RequestParam(defaultValue = "") String decision,
            @RequestParam(defaultValue = "0") int page, @RequestParam(defaultValue = "") String q,
            @RequestParam(name = "days", required = false) Integer requestedDays,
            @RequestParam(defaultValue = "open-space") String order, HttpServletRequest request) {
        int days = unusedDays(requestedDays);
        if (page < 0 || !validDecision(decision, q, days) || !PolicyRuleDecisions.ORDERS.contains(order)) return error(HttpStatus.BAD_REQUEST);
        boolean masked = PrivacyMaskingResponseBodyAdvice.isReplayViewer(request);
        return heavy.run(() -> policies.find(id).<ResponseEntity<?>>map(s -> ok(policies.ruleDecisions(s, decision, page, q, days, order, masked)))
            .orElseGet(() -> error(HttpStatus.NOT_FOUND)));
    }
    /** One decision list, or every assessed rule, as CSV; the body is masked in the service for AIView. */
    @GetMapping("/api/v2/policy/policies/{id}/rule-decisions.csv")
    public ResponseEntity<?> ruleDecisionsCsv(@PathVariable String id, @RequestParam(defaultValue = "") String decision,
            @RequestParam(defaultValue = "") String q, @RequestParam(name = "days", required = false) Integer requestedDays,
            @RequestParam(defaultValue = "open-space") String order, HttpServletRequest request) {
        int days = unusedDays(requestedDays);
        if (!validDecision(decision, q, days) || !PolicyRuleDecisions.ORDERS.contains(order)) return error(HttpStatus.BAD_REQUEST);
        boolean masked = PrivacyMaskingResponseBodyAdvice.isReplayViewer(request);
        return heavy.run(() -> policies.find(id).<ResponseEntity<?>>map(s -> ResponseEntity.ok().cacheControl(CacheControl.noStore())
            .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=policy-rule-decisions.csv")
            .contentType(MediaType.parseMediaType("text/csv;charset=UTF-8"))
            .body(policies.ruleDecisionsCsv(s, decision, q, days, order, masked))).orElseGet(() -> error(HttpStatus.NOT_FOUND)));
    }
    private static boolean validDecision(String decision, String q, int days) {
        return (decision.isEmpty() || PolicyRuleDecisions.CODES.contains(decision)) && q.length() <= 1000 && days >= 1 && days <= 36500;
    }
    private static boolean carries(PolicyLabelFilter.Chosen chosen, com.securityexpert.nexus.ui2.policy.PolicySnapshot snapshot) {
        return chosen.matching(java.util.List.of(snapshot.metadata().id())).contains(snapshot.metadata().id());
    }
    /** The stored insight counts read (Policy Insights S4); absent only where a test builds the controller without it (the route is then 503). */
    private volatile PolicyInsightCountReader insightCounts;

    @org.springframework.beans.factory.annotation.Autowired(required = false)
    public void setInsightCountReader(PolicyInsightCountReader reader) { this.insightCounts = reader; }

    /**
     * Policy Insights S4 (count storage contract section 10 "S4 read", FROZEN 2026-12-17): the stored insight counts of one package, newest
     * collection first, {@code limit} headers (1 to 400, default 50) earlier than {@code before} (an ISO instant) when given. Stored rows
     * only: no analysis runs and no snapshot document is read on this path.
     */
    @GetMapping("/api/v2/policy/policies/{id}/insight-counts")
    public ResponseEntity<?> insightCounts(@PathVariable String id, @RequestParam(defaultValue = "") String before,
            @RequestParam(name = "limit", required = false) Integer requestedLimit) {
        var reader = insightCounts;
        if (reader == null) return error(HttpStatus.SERVICE_UNAVAILABLE);
        int limit = requestedLimit == null ? PolicyInsightCountReader.DEFAULT_LIMIT : requestedLimit;
        if (id == null || id.isBlank() || id.length() > 512 || id.chars().anyMatch(Character::isISOControl)
                || limit < 1 || limit > PolicyInsightCountReader.MAX_LIMIT) return error(HttpStatus.BAD_REQUEST);
        java.time.Instant cursor = null;
        if (!before.isEmpty()) {
            try { cursor = java.time.Instant.parse(before); } catch (java.time.format.DateTimeParseException invalid) { return error(HttpStatus.BAD_REQUEST); }
        }
        return reader.read(id, cursor, limit).<ResponseEntity<?>>map(PolicyController::ok).orElseGet(() -> error(HttpStatus.NOT_FOUND));
    }

    /** The stored insight counts of the whole fleet (Policy Insights S5); absent only where a test builds the controller without it (the route is then 503). */
    private volatile PolicyInsightFleetReader insightFleet;

    @org.springframework.beans.factory.annotation.Autowired(required = false)
    public void setInsightFleetReader(PolicyInsightFleetReader reader) { this.insightFleet = reader; }

    /**
     * Policy Insights S5 (count storage contract section 10 "S5 -- fleet overview", FROZEN 2026-12-17): one row per Check Point and Palo Alto
     * package from the stored counts, ranked by the count of {@code queue} (a card queue; default the first), {@code pageSize} rows (1 to
     * 200, default 50; a larger value reads as 200) from {@code page} (from 0). Stored rows only: no analysis runs, no snapshot document is read.
     */
    @GetMapping("/api/v2/policy/insight-fleet")
    public ResponseEntity<?> insightFleet(@RequestParam(defaultValue = "") String queue, @RequestParam(name = "page", required = false) Integer requestedPage,
            @RequestParam(name = "pageSize", required = false) Integer requestedPageSize,
            @RequestParam(defaultValue = "") String labels, HttpServletRequest request) {
        var reader = insightFleet;
        if (reader == null) return error(HttpStatus.SERVICE_UNAVAILABLE);
        int page = requestedPage == null ? 0 : requestedPage;
        int pageSize = requestedPageSize == null ? PolicyInsightFleetReader.DEFAULT_PAGE_SIZE : requestedPageSize;
        if (!queue.isEmpty() && !PolicyInsightCounts.QUEUES.contains(queue) || page < 0 || page > 100_000 || pageSize < 1) return error(HttpStatus.BAD_REQUEST);
        boolean masked = !labels.isEmpty() && PrivacyMaskingResponseBodyAdvice.isReplayViewer(request);
        return labelled(labels, masked, chosen -> ok(reader.read(queue, page, pageSize, chosen)));
    }

    /** Policy Insights: the insight list as a CSV file for the same filters (no paging); the same validation, 400 and 404 as the list. */
    @GetMapping("/api/v2/policy/policies/{id}/insights.csv")
    public ResponseEntity<?> insightsCsv(@PathVariable String id, @RequestParam(defaultValue = "") String type,
            @RequestParam(defaultValue = "") String grade, @RequestParam(name = "days", required = false) Integer requestedDays, HttpServletRequest request) {
        int days = unusedDays(requestedDays);
        if (!validInsight(type, grade, days)) return error(HttpStatus.BAD_REQUEST);
        boolean masked = PrivacyMaskingResponseBodyAdvice.isReplayViewer(request);
        return heavy.run(() -> policies.find(id).<ResponseEntity<?>>map(s -> ResponseEntity.ok().cacheControl(CacheControl.noStore())
            .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=policy-insights.csv")
            .contentType(MediaType.parseMediaType("text/csv;charset=UTF-8"))
            .body(ledger == null ? policies.insightsCsv(s, type, grade, days, masked)
                : policies.insightsCsv(s, type, grade, days, masked, ids -> ledger.rulesForPolicy(id, ids)))).orElseGet(() -> error(HttpStatus.NOT_FOUND)));
    }
    @GetMapping("/api/v2/policy/policies/{id}/insight")
    public ResponseEntity<?> insight(@PathVariable String id, @RequestParam String insightId, @RequestParam(name = "days", required = false) Integer requestedDays) {
        int days = unusedDays(requestedDays);
        if (!validInsight("", "", days) || !insightId.matches("[0-9a-f-]{36}")) return error(HttpStatus.BAD_REQUEST);
        return heavy.run(() -> policies.find(id).flatMap(s -> policies.insightDetail(s, insightId, days)).<ResponseEntity<?>>map(PolicyController::ok)
            .orElseGet(() -> error(HttpStatus.NOT_FOUND)));
    }
    /** Policy Insights phase P2 step c-2c: the read-only reorder-only proposal over stored Check Point management intent. */
    @GetMapping("/api/v2/policy/policies/{id}/proposal")
    public ResponseEntity<?> proposal(@PathVariable String id, @RequestParam(name = "days", required = false) Integer requestedDays,
            @RequestParam(defaultValue = "false") String acrossSections) {
        int days = unusedDays(requestedDays);
        // The operator's explicit choice to include Check Point moves across a section (decision record Q9): closed words only.
        if (!validInsight("", "", days) || !acrossSections.equals("true") && !acrossSections.equals("false")) return error(HttpStatus.BAD_REQUEST);
        boolean across = acrossSections.equals("true");
        return heavy.run(() -> policies.find(id).<ResponseEntity<?>>map(s -> ok(across ? policies.proposal(s, days, true) : policies.proposal(s, days)))
            .orElseGet(() -> error(HttpStatus.NOT_FOUND)));
    }
    private static final Set<String> PROPOSAL_PREVIEW_KEYS = Set.of("moveRuleIds", "mergeSurvivingRuleIds", "acrossSections", "days");
    private static final int MAX_PREVIEW_REQUEST_IDS = 10_000;

    /** The default mode of the proposal (no section crossing): the route without its optional parameter. */
    public ResponseEntity<?> proposal(String id, int days) { return proposal(id, days, "false"); }

    /**
     * Policy Insights Part R lane R-3 (POLICY_INSIGHTS_ACTIONABLE_DESIGN_2026_12_07.md section 2.3 item 2, section 4.1 row R-3):
     * stateless interactive subset reorder and merge preview over stored management intent. Gated by {@code POLICY_READ},
     * runs inside {@link PolicyBulkhead}, stores nothing and contacts no device.
     */
    @PostMapping("/api/v2/policy/policies/{id}/proposals/preview")
    public ResponseEntity<?> proposalPreview(@PathVariable String id, @RequestBody(required = false) Map<String, Object> body) {
        if (id == null || id.isBlank() || id.length() > 200 || id.chars().anyMatch(Character::isISOControl)) return error(HttpStatus.BAD_REQUEST);
        if (body == null || !PROPOSAL_PREVIEW_KEYS.containsAll(body.keySet())) return error(HttpStatus.BAD_REQUEST);
        List<String> moveRuleIds = parsePreviewIdList(body.get("moveRuleIds"));
        List<String> mergeSurvivingRuleIds = parsePreviewIdList(body.get("mergeSurvivingRuleIds"));
        Boolean acrossSections = parsePreviewBoolean(body.get("acrossSections"), false);
        Integer days = parsePreviewDays(body.get("days"), unusedDays(null));
        if (moveRuleIds == null || mergeSurvivingRuleIds == null || acrossSections == null || days == null
                || !validInsight("", "", days)) return error(HttpStatus.BAD_REQUEST);
        return heavy.run(() -> policies.find(id)
                .<ResponseEntity<?>>map(s -> ok(policies.proposalPreview(s, moveRuleIds, mergeSurvivingRuleIds, acrossSections, days)))
                .orElseGet(() -> error(HttpStatus.NOT_FOUND)));
    }

    private static List<String> parsePreviewIdList(Object raw) {
        if (raw == null) return List.of();
        if (!(raw instanceof List<?> list) || list.size() > MAX_PREVIEW_REQUEST_IDS) return null;
        List<String> out = new ArrayList<>(list.size());
        for (Object item : list) {
            if (!(item instanceof String s) || s.isBlank() || s.length() > 200 || s.chars().anyMatch(Character::isISOControl)) return null;
            out.add(s);
        }
        return List.copyOf(out);
    }

    private static Boolean parsePreviewBoolean(Object raw, boolean defaultValue) {
        if (raw == null) return defaultValue;
        return raw instanceof Boolean b ? b : null;
    }

    private static Integer parsePreviewDays(Object raw, int defaultValue) {
        if (raw == null) return defaultValue;
        if (raw instanceof Integer i) return i;
        if (raw instanceof Long l && l >= Integer.MIN_VALUE && l <= Integer.MAX_VALUE) return l.intValue();
        return null;
    }
    /**
     * The Insights page body plus the expiring horizon (days) its analysis ran with, so the browser words the "Expiring" sub-filter
     * even when no expiring row is on the page. The same stored setting the analysis reads ({@code PolicyQueryService#horizon}).
     */
    private PolicyResponse withHorizon(PolicyResponse page) {
        if (!Boolean.TRUE.equals(page.body().get("supported"))) return page;
        int days = policies.expiringHorizonDays();
        if (days < PolicyHygiene.MIN_EXPIRING_DAYS || days > PolicyHygiene.MAX_EXPIRING_DAYS) return page;
        Map<String, Object> body = new java.util.LinkedHashMap<>(page.body());
        body.put("expiringHorizonDays", days);
        return new PolicyResponse(body);
    }
    /**
     * The days of one read: the request's own value when it names one (it keeps its validation), else the stored "unused for N
     * days" setting (default 90; never fails the read).
     */
    private int unusedDays(Integer requested) {
        if (requested != null) return requested;
        int stored = policies.unusedDays();
        return stored >= 1 && stored <= 3650 ? stored : 90;
    }
    private static boolean validRisky(String list, String state, String q, int days) {
        return PolicyRiskyRules.LISTS.contains(list) && PolicyRiskyRules.STATES.contains(state) && q.length() <= 1000 && days >= 1 && days <= 36500;
    }
    private static boolean validInsight(String type, String grade, int days) {
        return (type.isEmpty() || PolicyInsights.TYPES.contains(type)) && (grade.isEmpty() || PolicyInsights.GRADES.contains(grade)) && days >= 1 && days <= 36500;
    }
    @GetMapping("/api/v2/policy/policies/{id}/rules")
    public ResponseEntity<?> rule(@PathVariable String id, @RequestParam String ruleId, @RequestParam(name = "days", required = false) Integer requestedDays) {
        int days = unusedDays(requestedDays);
        if (!validHygiene("", "", days)) return error(HttpStatus.BAD_REQUEST);
        return heavy.run(() -> policies.find(id).flatMap(s -> policies.rule(s, ruleId, days)).<ResponseEntity<?>>map(PolicyController::ok)
            .orElseGet(() -> error(HttpStatus.NOT_FOUND)));
    }
    @GetMapping("/api/v2/policy/policies/{id}/hygiene.csv")
    public ResponseEntity<?> hygieneCsv(@PathVariable String id, @RequestParam(defaultValue = "") String findingClass,
            @RequestParam(defaultValue = "") String severity, @RequestParam(name = "days", required = false) Integer requestedDays, HttpServletRequest request) {
        int days = unusedDays(requestedDays);
        if (!validHygiene(findingClass, severity, days)) return error(HttpStatus.BAD_REQUEST);
        boolean masked = PrivacyMaskingResponseBodyAdvice.isReplayViewer(request);
        return heavy.run(() -> policies.find(id).<ResponseEntity<?>>map(s -> ResponseEntity.ok().cacheControl(CacheControl.noStore())
            .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=policy-hygiene.csv")
            .contentType(MediaType.parseMediaType("text/csv;charset=UTF-8"))
            .body(policies.hygieneCsv(s, findingClass, severity, days, masked))).orElseGet(() -> error(HttpStatus.NOT_FOUND)));
    }
    /**
     * The rule list as a CSV file: every rule the list route returns for the same q, hitFilter, days, sort and order, unpaged, at most
     * 20000 rows (above it the file ends with a cap line and the response carries {@code X-Rows-Capped: true}). The same validation, 400
     * for an invalid query and 404 for an unknown policy as the list; masked for a masked caller exactly as the list is.
     */
    public ResponseEntity<?> rulesCsv(String id, String q, String hitFilter, int days, String sort, String order, HttpServletRequest request) {
        return rulesCsv(id, q, hitFilter, days, sort, order, "", request);
    }
    /** The optional {@code logState} narrows the file to the rules the usage ledger gives that state (400 for any other word). */
    public ResponseEntity<?> rulesCsv(@PathVariable String id, @RequestParam(defaultValue = "") String q,
            @RequestParam(defaultValue = "") String hitFilter, @RequestParam(name = "days", required = false) Integer requestedDays,
            @RequestParam(defaultValue = "") String sort, @RequestParam(defaultValue = "") String order,
            @RequestParam(defaultValue = "") String logState, HttpServletRequest request) {
        return rulesCsv(id, q, hitFilter, requestedDays, sort, order, logState, false, request);
    }
    /** {@code contents=true} appends what each rule's source, destination and service objects contain. */
    @GetMapping("/api/v2/policy/policies/{id}/rules.csv")
    public ResponseEntity<?> rulesCsv(@PathVariable String id, @RequestParam(defaultValue = "") String q,
            @RequestParam(defaultValue = "") String hitFilter, @RequestParam(name = "days", required = false) Integer requestedDays,
            @RequestParam(defaultValue = "") String sort, @RequestParam(defaultValue = "") String order,
            @RequestParam(defaultValue = "") String logState, @RequestParam(defaultValue = "false") boolean contents, HttpServletRequest request) {
        int days = unusedDays(requestedDays);
        if (!Set.of("", "never", "inactive").contains(hitFilter) || days < 1 || days > 36500 || q.length() > 1000
                || !PolicyQueryService.validRuleSort(sort, order) || !PolicyQueryService.validLogState(logState)) return error(HttpStatus.BAD_REQUEST);
        boolean masked = PrivacyMaskingResponseBodyAdvice.isReplayViewer(request);
        return heavy.run(() -> {
            try {
                return policies.find(id).<ResponseEntity<?>>map(s -> {
                    var csv = ledger == null ? policies.rulesCsv(s, q, masked, hitFilter, days, sort, order, null, logState, contents)
                        : policies.rulesCsv(s, q, masked, hitFilter, days, sort, order, ids -> ledger.rulesForPolicy(id, ids), logState, contents);
                    var response = ResponseEntity.ok().cacheControl(CacheControl.noStore())
                        .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=policy-rules.csv")
                        .contentType(MediaType.parseMediaType("text/csv;charset=UTF-8"));
                    if (csv.capped()) response.header("X-Rows-Capped", "true");
                    if (csv.cellsCut()) response.header("X-Cells-Cut", "true");
                    return response.body(csv.body());
                }).orElseGet(() -> error(HttpStatus.NOT_FOUND));
            } catch (IllegalArgumentException invalid) { return error(HttpStatus.BAD_REQUEST); }
        });
    }
    /** The stored inventory of the Excel file's second sheet; absent only where a test builds the controller without it (the route is then 503). */
    private volatile PolicyRulesXlsx.Evidence networkEvidence;
    @org.springframework.beans.factory.annotation.Autowired
    public void setNetworkEvidence(
            org.springframework.beans.factory.ObjectProvider<com.securityexpert.nexus.ui2.persistence.device.inventory.DeviceInventoryRepository> inventory,
            org.springframework.beans.factory.ObjectProvider<com.securityexpert.nexus.ui2.persistence.device.DeviceRepository> devices) {
        var runs = inventory.getIfAvailable();
        var repository = devices.getIfAvailable();
        if (runs != null && repository != null) setNetworkEvidence(new PolicyRulesXlsx.Evidence(runs::findLatestRuns, repository::listAll));
    }
    void setNetworkEvidence(PolicyRulesXlsx.Evidence evidence) { this.networkEvidence = evidence; }

    /**
     * The same rules as {@code rules.csv} (same parameters, validation and cap) as an Excel file with a second sheet of the
     * networks behind the policy's firewalls. The file holds real names and addresses, so the masked persona is refused.
     */
    @GetMapping("/api/v2/policy/policies/{id}/rules.xlsx")
    public ResponseEntity<?> rulesXlsx(@PathVariable String id, @RequestParam(defaultValue = "") String q,
            @RequestParam(defaultValue = "") String hitFilter, @RequestParam(name = "days", required = false) Integer requestedDays,
            @RequestParam(defaultValue = "") String sort, @RequestParam(defaultValue = "") String order,
            @RequestParam(defaultValue = "") String logState, @RequestParam(defaultValue = "false") boolean contents, HttpServletRequest request) {
        if (PrivacyMaskingResponseBodyAdvice.isReplayViewer(request))
            return ResponseEntity.status(HttpStatus.FORBIDDEN).cacheControl(CacheControl.noStore()).body(Map.of("error", "READ_ONLY_PERSONA"));
        int days = unusedDays(requestedDays);
        if (!Set.of("", "never", "inactive").contains(hitFilter) || days < 1 || days > 36500 || q.length() > 1000
                || !PolicyQueryService.validRuleSort(sort, order) || !PolicyQueryService.validLogState(logState)) return error(HttpStatus.BAD_REQUEST);
        var evidence = networkEvidence;
        if (evidence == null) return error(HttpStatus.SERVICE_UNAVAILABLE);
        return heavy.run(() -> {
            try {
                return policies.find(id).<ResponseEntity<?>>map(s -> {
                    var table = ledger == null ? policies.rulesTable(s, q, hitFilter, days, sort, order, null, logState, contents)
                        : policies.rulesTable(s, q, hitFilter, days, sort, order, ids -> ledger.rulesForPolicy(id, ids), logState, contents);
                    var dates = RuleReferenceDates.of(s, () -> policies.ruleHistory(s));
                    var file = PolicyRulesXlsx.workbook(table, PolicyRulesXlsx.networks(s.metadata(), evidence), dates);
                    var response = ResponseEntity.ok().cacheControl(CacheControl.noStore())
                        .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"" + PolicyRulesXlsx.fileName(s.metadata().name()) + "\"")
                        .contentType(MediaType.parseMediaType("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"));
                    if (table.capped()) response.header("X-Rows-Capped", "true");
                    if (file.cellsCut()) response.header("X-Cells-Cut", "true");
                    return response.body(file.body());
                }).orElseGet(() -> error(HttpStatus.NOT_FOUND));
            } catch (IllegalArgumentException invalid) { return error(HttpStatus.BAD_REQUEST); }
        });
    }
    /** One download of all policies at a time: it holds a heavy permit for as long as the client reads. */
    private final java.util.concurrent.Semaphore exportingAll = new java.util.concurrent.Semaphore(1);

    /**
     * Every stored policy as one rules CSV each, plus {@code index.csv}, streamed on the request thread one policy at a time
     * ({@link PolicyExportZip}). Masked callers get the masked files and masked file names.
     */
    @GetMapping("/api/v2/policy/export.zip")
    public ResponseEntity<?> exportZip(@RequestParam(defaultValue = "false") boolean contents, HttpServletRequest request,
            jakarta.servlet.http.HttpServletResponse response) throws java.io.IOException {
        boolean masked = PrivacyMaskingResponseBodyAdvice.isReplayViewer(request);
        if (!exportingAll.tryAcquire()) return PolicyBulkhead.busy();
        try {
            var permit = heavy.tryEnter();
            if (permit == null) return PolicyBulkhead.busy();
            try (permit) {
                var catalog = policies.catalog();
                response.setStatus(HttpStatus.OK.value());
                response.setContentType("application/zip");
                response.setHeader(HttpHeaders.CACHE_CONTROL, "no-store");
                response.setHeader(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=policies.zip");
                new PolicyExportZip(policies, ledger).write(response.getOutputStream(), catalog, masked, contents, unusedDays(null));
                return null; // the response is written
            }
        } finally { exportingAll.release(); }
    }

    private static boolean validHygiene(String cls, String severity, int days) {
        return (cls.isEmpty() || PolicyHygiene.CLASSES.contains(cls)) && (severity.isEmpty() || PolicyHygiene.SEVERITIES.contains(severity)) && days >= 1 && days <= 36500;
    }

    @GetMapping("/api/v2/policy/tree")
    public ResponseEntity<?> tree(@RequestParam(defaultValue = "") String source,
            @RequestParam(defaultValue = "") String container, @RequestParam(defaultValue = "") String device) {
        if (!container.isEmpty() && source.isEmpty()) return error(HttpStatus.BAD_REQUEST);
        return ok(policies.tree(source, container, device));
    }
    @GetMapping("/api/v2/policy/devices")
    public ResponseEntity<?> catalog() {
        var local = policies.localSnapshots();
        var catalog = policies.catalog(local);
        var devices = catalog.stream().flatMap(p -> p.targets().stream()).distinct().toList();
        var views = policies.catalogViews(local);
        // after the views: reading the catalog is what tells the counting which snapshot versions are current
        var distinctRules = policies.distinctRules();
        return ok(new PolicyResponse(Map.of("policies", views, "distinctRules", distinctRules,
                "devices", devices.stream().map(t -> Map.of("deviceId", t.deviceId(), "name", t.name(), "context", t.context(), "syncStatus", t.syncStatus())).toList())));
    }
    @GetMapping("/api/v2/policy/devices/{id}")
    public ResponseEntity<?> device(@PathVariable String id, @RequestParam(defaultValue = "") String policy,
            @RequestParam(defaultValue = "0") int page, @RequestParam(defaultValue = "") String q, HttpServletRequest request) {
        var assigned = policies.catalog().stream().filter(p -> p.targets().stream().anyMatch(t -> t.deviceId().equals(id))).toList();
        if (assigned.isEmpty()) return ok(new PolicyResponse(Map.of("policies", List.of(), "sections", List.of(), "total", 0)));
        var chosen = policy.isEmpty() ? assigned.get(0) : assigned.stream().filter(p -> p.id().equals(policy)).findFirst().orElse(null);
        if (chosen == null) return error(HttpStatus.NOT_FOUND);
        var response = heavy.run(() -> page(chosen.id(), page, q, request));
        if (response.getBody() instanceof PolicyResponse payload) {
            Map<String, Object> body = new LinkedHashMap<>(payload.body());
            body.put("policies", assigned.stream().map(policies::metadata).toList());
            return ok(new PolicyResponse(body));
        }
        return response;
    }
    public ResponseEntity<?> filteredPage(String id, int page, String q, String hitFilter, int days, HttpServletRequest request) {
        return filteredPage(id, page, q, hitFilter, days, "", "", request);
    }
    public ResponseEntity<?> filteredPage(String id, int page, String q, String hitFilter, int days, String sort, String order, HttpServletRequest request) {
        return filteredPage(id, page, q, hitFilter, days, sort, order, "", request);
    }
    /**
     * Management policies remain navigable before any target has been assigned. The optional {@code logState} narrows the rules to
     * those the usage ledger gives that state (400 for any other word); the answer then carries {@code logFilter}.
     */
    @GetMapping("/api/v2/policy/policies/{id}")
    public ResponseEntity<?> filteredPage(@PathVariable String id, @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "") String q, @RequestParam(defaultValue = "") String hitFilter,
            @RequestParam(name = "days", required = false) Integer requestedDays, @RequestParam(defaultValue = "") String sort,
            @RequestParam(defaultValue = "") String order, @RequestParam(defaultValue = "") String logState, HttpServletRequest request) {
        int days = unusedDays(requestedDays);
        if (!Set.of("", "never", "inactive").contains(hitFilter) || days < 1 || days > 36500
                || !PolicyQueryService.validRuleSort(sort, order) || !PolicyQueryService.validLogState(logState)) return error(HttpStatus.BAD_REQUEST);
        return heavy.run(() -> page(id, page, q, request, hitFilter, days, sort, order, logState));
    }
    public ResponseEntity<?> page(String id, int page, String q, HttpServletRequest request) { return page(id, page, q, request, "", unusedDays(null), "", "", ""); }
    private ResponseEntity<?> page(String id, int page, String q, HttpServletRequest request, String hitFilter, int days, String sort, String order,
            String logState) {
        if (page < 0 || q.length() > 1000 || !PolicyQueryService.validRuleSort(sort, order)) return error(HttpStatus.BAD_REQUEST);
        try {
            boolean masked = PrivacyMaskingResponseBodyAdvice.isReplayViewer(request);
            return policies.find(id).<ResponseEntity<?>>map(snapshot -> ok(!logState.isEmpty()
                    ? policies.page(snapshot, page, q, masked, hitFilter, days, sort, order, logState, ledger == null ? null : ids -> ledger.rulesForPolicy(id, ids))
                    : (sort == null || sort.isBlank()) && (order == null || order.isBlank())
                    ? (hitFilter.isEmpty() ? policies.page(snapshot, page, q, masked) : policies.page(snapshot, page, q, masked, hitFilter, days))
                    : policies.page(snapshot, page, q, masked, hitFilter, days, sort, order))).orElseGet(() -> error(HttpStatus.NOT_FOUND));
        } catch (IllegalArgumentException invalid) { return error(HttpStatus.BAD_REQUEST); }
    }
    @GetMapping("/api/v2/policy/policies/{id}/history")
    public ResponseEntity<?> history(@PathVariable String id, @RequestParam(defaultValue = "") String rule,
            @RequestParam(defaultValue = "0") int page) {
        if (page < 0) return error(HttpStatus.BAD_REQUEST);
        // Existence only: the history of a policy never needs the policy document itself.
        if (!policies.exists(id)) return error(HttpStatus.NOT_FOUND);
        return ok(policies.history(id, rule, page));
    }
    @GetMapping("/api/v2/policy/objects/{id}")
    public ResponseEntity<?> object(@PathVariable String id, @RequestParam(defaultValue = "") String device,
            @RequestParam(defaultValue = "") String policy) {
        if (device.isEmpty() && policy.isEmpty()) return error(HttpStatus.BAD_REQUEST);
        List<String> eligible = policies.catalog().stream()
                .filter(p -> (policy.isEmpty() || p.id().equals(policy)) && (device.isEmpty() || p.targets().stream().anyMatch(t -> t.deviceId().equals(device))))
                .map(PolicySnapshot.Metadata::id).toList();
        return heavy.run(() -> {
            for (String candidate : eligible) {
                var snapshot = policies.find(candidate);
                if (snapshot.isPresent() && snapshot.get().objects().containsKey(id)) return ok(policies.object(snapshot.get(), id));
            }
            return error(HttpStatus.NOT_FOUND);
        });
    }
    public ResponseEntity<?> objects(String id, String source, int page, String q, String type, String hygiene, HttpServletRequest request) {
        return objects(id, source, page, q, type, hygiene, "", "", "", request);
    }
    public ResponseEntity<?> objects(String id, String source, int page, String q, String type, String hygiene, String sort, String order, HttpServletRequest request) {
        return objects(id, source, page, q, type, hygiene, sort, order, "", request);
    }
    public ResponseEntity<?> objects(String id, String source, int page, String q, String type, String hygiene, String sort, String order,
            String scheduleState, HttpServletRequest request) {
        return objects(id, source, page, q, type, hygiene, sort, order, scheduleState, "", request);
    }
    /**
     * The objects of one container. {@code labels=} is the object search across containers (PO 2026-12-23): an object belongs to its
     * container, not to one policy, so a container answers when at least one of its stored policies passes the filter by its own
     * approved labels; otherwise the answer is empty and says why ({@code labelFilter.containerMatches=false}).
     */
    @GetMapping("/api/v2/policy/domains/{id}/objects")
    public ResponseEntity<?> objects(@PathVariable String id, @RequestParam String source,
            @RequestParam(defaultValue = "0") int page, @RequestParam(defaultValue = "") String q,
            @RequestParam(defaultValue = "") String type, @RequestParam(defaultValue = "") String hygiene,
            @RequestParam(defaultValue = "") String sort, @RequestParam(defaultValue = "") String order,
            @RequestParam(defaultValue = "") String scheduleState, @RequestParam(defaultValue = "") String labels,
            HttpServletRequest request) {
        if (!validObjectsQuery(source, page, q, type, hygiene, sort, order, scheduleState)) return error(HttpStatus.BAD_REQUEST);
        boolean masked = PrivacyMaskingResponseBodyAdvice.isReplayViewer(request);
        return labelled(labels, masked, chosen -> heavy.run(() -> {
            if (chosen != null) {
                List<String> inContainer = policies.catalog().stream()
                    .filter(p -> source.equals(p.sourceId()) && id.equals(p.containerId())).map(PolicySnapshot.Metadata::id).toList();
                if (chosen.matching(inContainer).isEmpty()) {
                    Map<String, Object> none = new LinkedHashMap<>();
                    none.put("objects", List.of());
                    none.put("total", 0);
                    none.put("page", page);
                    none.put("pageSize", 200);
                    none.put("labelFilter", Map.of("values", chosen.values(), "containerMatches", false));
                    return ok(new PolicyResponse(none));
                }
            }
            var answer = scheduleState.isEmpty() && (sort == null || sort.isBlank()) && (order == null || order.isBlank())
                ? policies.domainObjects(source, id, page, q, type, hygiene, masked)
                : policies.domainObjects(source, id, page, q, type, hygiene, masked, sort, order, scheduleState);
            return answer.<ResponseEntity<?>>map(found -> {
                if (chosen == null) return ok(found);
                Map<String, Object> body = new LinkedHashMap<>(found.body());
                body.put("labelFilter", Map.of("values", chosen.values(), "containerMatches", true));
                return ok(new PolicyResponse(body));
            }).orElseGet(() -> error(HttpStatus.NOT_FOUND));
        }));
    }
    private static boolean validObjectsQuery(String source, int page, String q, String type, String hygiene, String sort, String order, String scheduleState) {
        return validDomain(source, page, q) && PolicyScheduleState.validFilter(scheduleState)
                && PolicyQueryService.validObjectType(type)
                && Set.of("", "unused", "duplicates", "empty", "single").contains(hygiene)
                && PolicyQueryService.validObjectSort(sort, order);
    }
    /**
     * The Objects tab's filtered list as a CSV file: every object the paged route returns for the same q, type, hygiene,
     * scheduleState, sort and order, unpaged, at most 20000 rows (above it the file ends with a cap line and the response carries
     * {@code X-Rows-Capped: true}). The same validation (400) and 404 for an unknown container as the paged route, the same read right,
     * masked for a masked caller exactly as the list is.
     */
    @GetMapping("/api/v2/policy/domains/{id}/objects.csv")
    public ResponseEntity<?> objectsCsv(@PathVariable String id, @RequestParam String source,
            @RequestParam(defaultValue = "") String q,
            @RequestParam(defaultValue = "") String type, @RequestParam(defaultValue = "") String hygiene,
            @RequestParam(defaultValue = "") String sort, @RequestParam(defaultValue = "") String order,
            @RequestParam(defaultValue = "") String scheduleState, HttpServletRequest request) {
        if (!validObjectsQuery(source, 0, q, type, hygiene, sort, order, scheduleState)) return error(HttpStatus.BAD_REQUEST);
        boolean masked = PrivacyMaskingResponseBodyAdvice.isReplayViewer(request);
        return heavy.run(() -> {
            try {
                return policies.domainObjectsCsv(source, id, q, type, hygiene, masked, sort, order, scheduleState).<ResponseEntity<?>>map(csv -> {
                    var response = ResponseEntity.ok().cacheControl(CacheControl.noStore())
                        .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=policy-objects.csv")
                        .contentType(MediaType.parseMediaType("text/csv;charset=UTF-8"));
                    if (csv.capped()) response.header("X-Rows-Capped", "true");
                    return response.body(csv.body());
                }).orElseGet(() -> error(HttpStatus.NOT_FOUND));
            } catch (IllegalArgumentException invalid) { return error(HttpStatus.BAD_REQUEST); }
        });
    }
    public ResponseEntity<?> usage(String id, String uid, String source, int page) {
        return usage(id, uid, source, page, "", "");
    }
    @GetMapping("/api/v2/policy/domains/{id}/object-usage")
    public ResponseEntity<?> usage(@PathVariable String id, @RequestParam String uid, @RequestParam String source,
            @RequestParam(defaultValue = "0") int page, @RequestParam(defaultValue = "") String sort,
            @RequestParam(defaultValue = "") String order) {
        if (!validDomain(source, page, "") || !PolicyQueryService.validUsageSort(sort, order)) return error(HttpStatus.BAD_REQUEST);
        return heavy.run(() -> ((sort == null || sort.isBlank()) && (order == null || order.isBlank())
                ? policies.objectUsage(source, id, uid, page)
                : policies.objectUsage(source, id, uid, page, sort, order))
            .<ResponseEntity<?>>map(PolicyController::ok).orElseGet(() -> error(HttpStatus.NOT_FOUND)));
    }
    @GetMapping("/api/v2/policy/domains/{id}/objects/duplicates")
    public ResponseEntity<?> duplicates(@PathVariable String id, @RequestParam String source,
            @RequestParam(defaultValue = "0") int page, @RequestParam(defaultValue = "") String q, HttpServletRequest request) {
        if (!validDomain(source, page, q)) return error(HttpStatus.BAD_REQUEST);
        return heavy.run(() -> policies.objectDuplicates(source, id, page, q, PrivacyMaskingResponseBodyAdvice.isReplayViewer(request))
            .<ResponseEntity<?>>map(PolicyController::ok).orElseGet(() -> error(HttpStatus.NOT_FOUND)));
    }
    public ResponseEntity<?> installation(String id, String source, int page, String q, String policy, HttpServletRequest request) {
        return installation(id, source, page, q, policy, "", "", request);
    }
    @GetMapping("/api/v2/policy/domains/{id}/installation")
    public ResponseEntity<?> installation(@PathVariable String id, @RequestParam String source,
            @RequestParam(defaultValue = "0") int page, @RequestParam(defaultValue = "") String q,
            @RequestParam(defaultValue = "") String policy, @RequestParam(defaultValue = "") String sort,
            @RequestParam(defaultValue = "") String order, HttpServletRequest request) {
        if (!validDomain(source, page, q) || !PolicyQueryService.validInstallationSort(sort, order)) return error(HttpStatus.BAD_REQUEST);
        boolean masked = PrivacyMaskingResponseBodyAdvice.isReplayViewer(request);
        return heavy.run(() -> ((sort == null || sort.isBlank()) && (order == null || order.isBlank())
                ? policies.installations(source, id, page, q, policy, masked)
                : policies.installations(source, id, page, q, policy, masked, sort, order))
            .<ResponseEntity<?>>map(PolicyController::ok).orElseGet(() -> error(HttpStatus.NOT_FOUND)));
    }
    private static boolean validDomain(String source, int page, String q) { return !source.isBlank() && page >= 0 && q.length() <= 1000; }
    @GetMapping("/api/v2/policy/domains/{id}/unused")
    public ResponseEntity<?> unused(@PathVariable String id, @RequestParam String source,
            @RequestParam(defaultValue = "0") int page) { return inventoryView(id, source, "unused", page); }
    @GetMapping("/api/v2/policy/domains/{id}/gateways")
    public ResponseEntity<?> gateways(@PathVariable String id, @RequestParam String source,
            @RequestParam(defaultValue = "0") int page) { return inventoryView(id, source, "gateways", page); }
    @GetMapping("/api/v2/policy/domains/{id}/hits")
    public ResponseEntity<?> hits(@PathVariable String id, @RequestParam String source,
            @RequestParam(defaultValue = "0") int page) {
        if (source.isBlank() || page < 0) return error(HttpStatus.BAD_REQUEST);
        return heavy.run(() -> policies.domainHits(source, id, page).<ResponseEntity<?>>map(PolicyController::ok)
            .orElseGet(() -> error(HttpStatus.NOT_FOUND)));
    }
    private ResponseEntity<?> inventoryView(String id, String source, String view, int page) {
        if (source.isBlank() || page < 0) return error(HttpStatus.BAD_REQUEST);
        return heavy.run(() -> policies.domainInventory(source, id, view, page).<ResponseEntity<?>>map(PolicyController::ok)
            .orElseGet(() -> error(HttpStatus.NOT_FOUND)));
    }

    private static ResponseEntity<?> ok(Object body) { return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(body); }
    private static ResponseEntity<?> error(HttpStatus status) { return ResponseEntity.status(status).cacheControl(CacheControl.noStore()).body(Map.of("error", status.name())); }
}
