package com.securityexpert.nexus.ui2.service.changes;

import com.securityexpert.nexus.ui2.service.policy.PolicyChangeInvestigation;
import com.securityexpert.nexus.ui2.service.policy.PolicyChangeInvestigationService;
import com.securityexpert.nexus.ui2.service.policy.PolicyChangesService;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;
import com.securityexpert.nexus.ui2.service.privacy.PrivacyMaskingResponseBodyAdvice;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.*;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.servlet.mvc.method.annotation.StreamingResponseBody;
import java.util.Arrays;
import java.util.List;
import java.util.Map;

@RestController
public final class PolicyChangesController {
    private final PolicyChangesService changes;
    /** Policy Change Investigation (contract 2026-12-16, FROZEN); null only where a test builds the controller for the tab alone. */
    private final PolicyChangeInvestigationService investigation;
    public PolicyChangesController(PolicyChangesService changes) { this(changes, null); }
    @org.springframework.beans.factory.annotation.Autowired
    public PolicyChangesController(PolicyChangesService changes, PolicyChangeInvestigationService investigation) {
        this.changes = changes; this.investigation = investigation;
    }
    @GetMapping("/api/v2/policy/changes")
    public ResponseEntity<?> changes(@RequestParam(defaultValue = "") String from, @RequestParam(defaultValue = "") String to,
            @RequestParam(defaultValue = "") String policy, @RequestParam(defaultValue = "") String device,
            @RequestParam(defaultValue = "") String actor, @RequestParam(defaultValue = "") String changeType,
            @RequestParam(defaultValue = "") String field, @RequestParam(defaultValue = "") String q,
            @RequestParam(defaultValue = "") String cursor, @RequestParam(defaultValue = "100") int limit,
            @RequestParam(defaultValue = "false") boolean includeInitial, HttpServletRequest request) {
        var filters = new PolicyChangesService.Request(from, to, policy, device, actor, changeType, field, q, cursor, limit, includeInitial);
        boolean masked = PrivacyMaskingResponseBodyAdvice.isReplayViewer(request);
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(changes.changes(filters, masked));
    }
    /**
     * The candidate administrators of one change whose actor is AMBIGUOUS (PO D4/D6, 2026-11-12). Authorised roles only: the
     * masked persona (aiview) never receives a candidate name, and the list endpoint never carries one.
     */
    @GetMapping("/api/v2/policy/changes/actor-candidates")
    public ResponseEntity<?> actorCandidates(@RequestParam long revision, HttpServletRequest request) {
        if (PrivacyMaskingResponseBodyAdvice.isReplayViewer(request))
            return ResponseEntity.status(HttpStatus.FORBIDDEN).cacheControl(CacheControl.noStore()).body(Map.of("error", "WITHHELD_IN_AIVIEW"));
        return ResponseEntity.ok().cacheControl(CacheControl.noStore())
            .body(Map.of("revision", String.valueOf(revision), "candidates", changes.actorCandidates(revision)));
    }
    @GetMapping("/api/v2/policy/changes.csv")
    public ResponseEntity<StreamingResponseBody> changesCsv(@RequestParam(defaultValue = "") String from, @RequestParam(defaultValue = "") String to,
            @RequestParam(defaultValue = "") String policy, @RequestParam(defaultValue = "") String device,
            @RequestParam(defaultValue = "") String actor, @RequestParam(defaultValue = "") String changeType,
            @RequestParam(defaultValue = "") String field, @RequestParam(defaultValue = "") String q,
            @RequestParam(defaultValue = "") String cursor, @RequestParam(defaultValue = "100") int limit,
            @RequestParam(defaultValue = "false") boolean includeInitial, HttpServletRequest request) {
        var filters = new PolicyChangesService.Request(from, to, policy, device, actor, changeType, field, q, cursor, limit, includeInitial);
        boolean masked = PrivacyMaskingResponseBodyAdvice.isReplayViewer(request);
        changes.validate(filters);
        StreamingResponseBody body = output -> changes.csv(filters, masked, output);
        return ResponseEntity.ok().cacheControl(CacheControl.noStore())
            .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=policy-changes.csv")
            .header(PrivacyMaskingResponseBodyAdvice.MASKED_HEADER, String.valueOf(masked))
            .contentType(MediaType.parseMediaType("text/csv;charset=UTF-8")).body(body);
    }
    // ---------------------------------------------------------------- Policy Change Investigation (contract section 4)

    /**
     * One investigation run (POLICY_CHANGE_INVESTIGATION_CONTRACT_2026_12_16.md sections 3 and 4, FROZEN): security_admin raw,
     * aiview masked (PCI-Q1); every other role is refused by the gate. Typed parameters only; {@code policy} and {@code actor}
     * repeat and are read as given (an actor value with a comma stays one value). The access row is written before the body; if
     * it cannot be, the call answers 503 ACCESS_AUDIT_UNAVAILABLE and serves nothing.
     */
    @GetMapping("/api/v2/policy/change-investigation")
    public ResponseEntity<?> investigation(@RequestParam(required = false) String start, @RequestParam(required = false) String end,
            @RequestParam(required = false) String zone, @RequestParam(defaultValue = "") String vendor,
            @RequestParam(defaultValue = "") String changeType, @RequestParam(defaultValue = "") String grade,
            @RequestParam(defaultValue = "") String field, @RequestParam(defaultValue = "") String timeStatus,
            @RequestParam(defaultValue = "false") boolean includeInitial, HttpServletRequest request) {
        var parsed = PolicyChangeInvestigation.parse(start, end, zone, values(request, "policy"), values(request, "actor"), vendor, changeType,
            grade, field, timeStatus, includeInitial);
        boolean masked = PrivacyMaskingResponseBodyAdvice.isReplayViewer(request);
        var result = service().run(parsed);
        service().recordRun(actor(request), PolicyChangeInvestigationService.RUN, masked, result);
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(service().respond(result, masked));
    }

    /** The CSV twin of the run: security_admin only, raw projection; aiview is refused here too (PCI-Q1: no export). */
    @GetMapping("/api/v2/policy/change-investigation.csv")
    public ResponseEntity<StreamingResponseBody> investigationCsv(@RequestParam(required = false) String start, @RequestParam(required = false) String end,
            @RequestParam(required = false) String zone, @RequestParam(defaultValue = "") String vendor,
            @RequestParam(defaultValue = "") String changeType, @RequestParam(defaultValue = "") String grade,
            @RequestParam(defaultValue = "") String field, @RequestParam(defaultValue = "") String timeStatus,
            @RequestParam(defaultValue = "false") boolean includeInitial, HttpServletRequest request) {
        if (PrivacyMaskingResponseBodyAdvice.isReplayViewer(request)) throw new WithheldInAiview();
        var parsed = PolicyChangeInvestigation.parse(start, end, zone, values(request, "policy"), values(request, "actor"), vendor, changeType,
            grade, field, timeStatus, includeInitial);
        var result = service().run(parsed);
        service().recordRun(actor(request), PolicyChangeInvestigationService.EXPORT_CSV, false, result);
        StreamingResponseBody body = output -> service().csv(result, output);
        return ResponseEntity.ok().cacheControl(CacheControl.noStore())
            .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=policy-change-investigation.csv")
            .header(PrivacyMaskingResponseBodyAdvice.MASKED_HEADER, "false")
            .contentType(MediaType.parseMediaType("text/csv;charset=UTF-8")).body(body);
    }

    /** The candidate administrators of one AMBIGUOUS change: security_admin only; aiview always 403 WITHHELD_IN_AIVIEW. */
    @GetMapping("/api/v2/policy/change-investigation/actor-candidates")
    public ResponseEntity<?> investigationActorCandidates(@RequestParam long revision, HttpServletRequest request) {
        if (PrivacyMaskingResponseBodyAdvice.isReplayViewer(request))
            return ResponseEntity.status(HttpStatus.FORBIDDEN).cacheControl(CacheControl.noStore()).body(Map.of("error", "WITHHELD_IN_AIVIEW"));
        if (revision < 0) throw new PolicyChangeInvestigation.InvalidRequest(PolicyChangeInvestigation.INVALID_FILTERS);
        service().recordCandidates(actor(request), revision);
        return ResponseEntity.ok().cacheControl(CacheControl.noStore())
            .body(Map.of("revision", String.valueOf(revision), "candidates", service().actorCandidates(revision)));
    }

    /** A CSV export asked by an aiview session: refused before anything is read (PCI-Q1). */
    static final class WithheldInAiview extends RuntimeException {
        WithheldInAiview() { super("WITHHELD_IN_AIVIEW"); }
    }

    @ExceptionHandler(WithheldInAiview.class)
    public ResponseEntity<Map<String, String>> withheldInAiview(WithheldInAiview refused) {
        return ResponseEntity.status(HttpStatus.FORBIDDEN).cacheControl(CacheControl.noStore()).body(Map.of("error", "WITHHELD_IN_AIVIEW"));
    }

    @ExceptionHandler(PolicyChangeInvestigation.InvalidRequest.class)
    public ResponseEntity<Map<String, String>> invalidInvestigation(PolicyChangeInvestigation.InvalidRequest invalid) {
        return ResponseEntity.badRequest().cacheControl(CacheControl.noStore()).body(Map.of("error", invalid.code()));
    }

    @ExceptionHandler(PolicyChangeInvestigationService.AccessAuditUnavailable.class)
    public ResponseEntity<Map<String, String>> accessAuditUnavailable(PolicyChangeInvestigationService.AccessAuditUnavailable failed) {
        return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE).cacheControl(CacheControl.noStore()).body(Map.of("error", "ACCESS_AUDIT_UNAVAILABLE"));
    }

    private PolicyChangeInvestigationService service() {
        if (investigation == null) throw new PolicyChangeInvestigationService.AccessAuditUnavailable(new IllegalStateException("not configured"));
        return investigation;
    }

    private static List<String> values(HttpServletRequest request, String name) {
        String[] values = request.getParameterValues(name);
        return values == null ? List.of() : Arrays.asList(values);
    }

    private static String actor(HttpServletRequest request) {
        return (String) request.getAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE);
    }

    @ExceptionHandler(IllegalArgumentException.class)
    public ResponseEntity<Map<String, String>> invalidFilters(IllegalArgumentException invalid) {
        return ResponseEntity.badRequest().cacheControl(CacheControl.noStore()).body(Map.of("error", "INVALID_CHANGE_FILTERS"));
    }
}
