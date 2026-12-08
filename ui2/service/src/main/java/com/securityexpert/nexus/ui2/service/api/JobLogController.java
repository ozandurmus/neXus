package com.securityexpert.nexus.ui2.service.api;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import com.securityexpert.nexus.ui2.service.audit.JobFamilies;
import com.securityexpert.nexus.ui2.service.audit.JobLogQueryService;
import com.securityexpert.nexus.ui2.service.audit.JobLogQueryService.Facets;
import com.securityexpert.nexus.ui2.service.audit.JobLogQueryService.JobEvent;
import com.securityexpert.nexus.ui2.service.audit.JobLogQueryService.JobPage;
import com.securityexpert.nexus.ui2.service.audit.JobLogQueryService.JobQuery;
import com.securityexpert.nexus.ui2.service.privacy.PrivacyMaskingResponseBodyAdvice;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;
import com.securityexpert.nexus.ui2.service.security.ModuleEntitlements;
import com.securityexpert.nexus.ui2.service.security.RbacEvaluator;

import jakarta.servlet.http.HttpServletRequest;

/**
 * Jobs screen (Product Owner P0, 2026-09-22): the whole history, filtered
 * and paged on the server, plus a CSV export of the same filter. All three
 * routes are {@code job_log_read} posture reads. Module structure step 2
 * (OVERWATCH_MODULE_STRUCTURE_CONTRACT.md section 4.5 item 2): every role
 * reads them, each kept to the job families of its entitled modules.
 */
@RestController
public final class JobLogController {

    private final JobLogQueryService jobLogQueryService;
    private final PrivacyMaskingResponseBodyAdvice masking;
    private final ActionRegistry actionRegistry;
    private final RbacEvaluator rbacEvaluator;

    public JobLogController(JobLogQueryService jobLogQueryService, PrivacyMaskingResponseBodyAdvice masking,
            ActionRegistry actionRegistry, RbacEvaluator rbacEvaluator) {
        this.jobLogQueryService = jobLogQueryService;
        this.masking = masking;
        this.actionRegistry = actionRegistry;
        this.rbacEvaluator = rbacEvaluator;
    }

    public ResponseEntity<JobPage> listJobs(String state, String jobType, String deviceId, String since, String until,
            String q, int page, int pageSize, HttpServletRequest request) {
        return listJobs(state, jobType, deviceId, since, until, q, page, pageSize, null, null, false, null, request);
    }

    public ResponseEntity<JobPage> listJobs(String state, String jobType, String deviceId, String since, String until,
            String q, int page, int pageSize, String sort, String order, HttpServletRequest request) {
        return listJobs(state, jobType, deviceId, since, until, q, page, pageSize, sort, order, false, null, request);
    }

    public ResponseEntity<JobPage> listJobs(String state, String jobType, String deviceId, String since, String until,
            String q, int page, int pageSize, String sort, String order, boolean latestPerDevice,
            HttpServletRequest request) {
        return listJobs(state, jobType, deviceId, since, until, q, page, pageSize, sort, order, latestPerDevice, null,
                request);
    }

    @GetMapping("/api/v2/jobs")
    public ResponseEntity<JobPage> listJobs(@RequestParam(required = false) String state,
            @RequestParam(name = "job_type", required = false) String jobType,
            @RequestParam(name = "device_id", required = false) String deviceId,
            @RequestParam(required = false) String since, @RequestParam(required = false) String until,
            @RequestParam(required = false) String q, @RequestParam(defaultValue = "1") int page,
            @RequestParam(name = "page_size", defaultValue = "50") int pageSize,
            @RequestParam(required = false) String sort, @RequestParam(required = false) String order,
            @RequestParam(name = "latest_per_device", defaultValue = "false") boolean latestPerDevice,
            @RequestParam(name = "script_id", required = false) String scriptId, HttpServletRequest request) {
        Optional<JobQuery> query = parse(state, jobType, deviceId, since, until, q, page, pageSize, sort, order,
                PrivacyMaskingResponseBodyAdvice.isReplayViewer(request), scriptId);
        if (query.isEmpty()) {
            return ResponseEntity.badRequest().build();
        }
        Optional<JobLogQueryService.Where> scope = scope(request);
        JobPage result = latestPerDevice
                ? jobLogQueryService.latestPerDevice(query.get(), scope)
                : jobLogQueryService.query(query.get(), scope);
        return ResponseEntity.ok(applySessionAccess(result, request));
    }

    private JobPage applySessionAccess(JobPage page, HttpServletRequest request) {
        String actor = (String) request.getAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE);
        boolean replayViewer = PrivacyMaskingResponseBodyAdvice.isReplayViewer(request);
        boolean allowed = actor != null && !replayViewer
                && rbacEvaluator.evaluateAny(actor, actionRegistry.find(ActionRegistry.JOB_TRANSCRIPT_READ)
                        .orElseThrow().requiredRoleTokens(), Instant.now()).outcome().proceeds();
        boolean canCancel = actor != null && !replayViewer
                && rbacEvaluator.evaluateAny(actor, actionRegistry.find(ActionRegistry.JOB_CANCEL)
                        .orElseThrow().requiredRoleTokens(), Instant.now()).outcome() == com.securityexpert.nexus.ui2.platform.AuthzOutcome.PERMITTED;
        return page.withTranscriptAccess(allowed).withCancellationAccess(canCancel);
    }

    @GetMapping("/api/v2/jobs/stats")
    public JobLogQueryService.Stats stats(HttpServletRequest request) {
        return jobLogQueryService.stats(scope(request));
    }

    @GetMapping("/api/v2/jobs/facets")
    public Facets facets(HttpServletRequest request) {
        return jobLogQueryService.facets(scope(request));
    }

    /**
     * The job families this caller sees (OVERWATCH_MODULE_STRUCTURE_CONTRACT.md section 4.5 item 2): those of its
     * entitled business modules; a caller entitled to all four (security_admin, viewer, aiview) sees every family, a
     * caller with no actor none.
     */
    private Optional<JobLogQueryService.Where> scope(HttpServletRequest request) {
        String actor = (String) request.getAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE);
        var entitlements = new ModuleEntitlements(actionRegistry, rbacEvaluator);
        Set<String> entitled = entitlements.entitledModules(actor);
        return JobFamilies.filter(entitled, entitlements.entitledToAll(entitled));
    }

    public ResponseEntity<byte[]> exportCsv(String state, String jobType, String deviceId, String since, String until,
            String q, HttpServletRequest request) {
        return exportCsv(state, jobType, deviceId, since, until, q, null, null, null, request);
    }

    public ResponseEntity<byte[]> exportCsv(String state, String jobType, String deviceId, String since, String until,
            String q, String sort, String order, HttpServletRequest request) {
        return exportCsv(state, jobType, deviceId, since, until, q, sort, order, null, request);
    }

    @GetMapping(value = "/api/v2/jobs/export.csv", produces = "text/csv")
    public ResponseEntity<byte[]> exportCsv(@RequestParam(required = false) String state,
            @RequestParam(name = "job_type", required = false) String jobType,
            @RequestParam(name = "device_id", required = false) String deviceId,
            @RequestParam(required = false) String since, @RequestParam(required = false) String until,
            @RequestParam(required = false) String q, @RequestParam(required = false) String sort,
            @RequestParam(required = false) String order,
            @RequestParam(name = "script_id", required = false) String scriptId, HttpServletRequest request) {
        Optional<JobQuery> query = parse(state, jobType, deviceId, since, until, q, 1, 1, sort, order,
                PrivacyMaskingResponseBodyAdvice.isReplayViewer(request), scriptId);
        if (query.isEmpty()) {
            return ResponseEntity.badRequest().build();
        }
        String csv;
        // The body advice masks objects, not a byte body: the AIView persona's CSV is masked here. Each row goes through
        // the same record masking as the JSON page first (the target label may be a cluster, container, policy source or
        // packet case name that text masking has never registered), then the rendered text is masked once more.
        Optional<JobLogQueryService.Where> scope = scope(request);
        if (PrivacyMaskingResponseBodyAdvice.isReplayViewer(request)) {
            List<JobEvent> masked = new ArrayList<>();
            for (JobEvent row : jobLogQueryService.exportRows(query.get(), scope)) {
                masked.add((JobEvent) masking.maskObject(row, null));
            }
            csv = (String) masking.maskObject(JobLogQueryService.toCsv(masked), null);
        } else {
            csv = jobLogQueryService.exportCsv(query.get(), scope);
        }
        byte[] body = csv.getBytes(StandardCharsets.UTF_8);
        return ResponseEntity.ok()
                .header("Content-Type", "text/csv; charset=utf-8")
                .header("Content-Disposition", "attachment; filename=\"nexus-jobs-" + Instant.now().toString().replace(":", "") + ".csv\"")
                .header("Cache-Control", "no-store")
                .body(body);
    }

    /**
     * The masked view asked to sort by target (security review 2026-11-05 M-2): a 400 that says why, so the UI can show
     * it. The body carries no value from the request.
     */
    @ExceptionHandler(JobLogQueryService.MaskedSortRefused.class)
    public ResponseEntity<Map<String, String>> maskedSortRefused(JobLogQueryService.MaskedSortRefused refusal) {
        Map<String, String> body = new LinkedHashMap<>();
        body.put("error", refusal.getMessage());
        body.put("code", JobLogQueryService.MASKED_SORT_REFUSED);
        return ResponseEntity.badRequest().body(body);
    }

    private static Optional<JobQuery> parse(String state, String jobType, String deviceId, String since, String until,
            String q, int page, int pageSize, String sort, String order, boolean masked,
            String scriptId) {
        try {
            Optional<Instant> s = instant(since);
            Optional<Instant> u = instant(until);
            if (s.isPresent() && u.isPresent() && s.get().isAfter(u.get())) {
                return Optional.empty();
            }
            return Optional.of(new JobQuery(Optional.ofNullable(state), Optional.ofNullable(jobType),
                    Optional.ofNullable(deviceId), s, u, Optional.ofNullable(q), page, pageSize,
                    Optional.ofNullable(sort), Optional.ofNullable(order), masked, Optional.ofNullable(scriptId)));
        } catch (JobLogQueryService.MaskedSortRefused refused) {
            throw refused; // answered with its message by maskedSortRefused, not as a bare 400
        } catch (DateTimeParseException | IllegalArgumentException e) {
            return Optional.empty();
        }
    }

    private static Optional<Instant> instant(String value) {
        return value == null || value.isBlank() ? Optional.empty() : Optional.of(Instant.parse(value.strip()));
    }
}
