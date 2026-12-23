package com.securityexpert.nexus.ui2.service.policy;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;

import jakarta.servlet.http.HttpServletRequest;

import org.springframework.beans.factory.ObjectProvider;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import com.securityexpert.nexus.ui2.platform.AuthzOutcome;
import com.securityexpert.nexus.ui2.service.policy.PolicyProposalService.Answer;
import com.securityexpert.nexus.ui2.service.policy.PolicyProposalService.Refusal;
import com.securityexpert.nexus.ui2.service.privacy.PrivacyMaskingResponseBodyAdvice;
import com.securityexpert.nexus.ui2.service.report.ProjectionMode;
import com.securityexpert.nexus.ui2.service.report.ReportExecutor;
import com.securityexpert.nexus.ui2.service.report.ReportFormat;
import com.securityexpert.nexus.ui2.service.report.ReportParameters;
import com.securityexpert.nexus.ui2.service.report.ReportService;
import com.securityexpert.nexus.ui2.service.report.ReportTemplate;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;
import com.securityexpert.nexus.ui2.service.security.RbacEvaluator;

/**
 * The Policy Insights cleanup run routes (design POLICY_INSIGHTS_CLEANUP_WORKFLOWS_DESIGN_2026_12_18.md section 16 step 7).
 * Reads are {@code policy_read} (aiview included, masked); starting a run, generating a report or a vendor script and closing are
 * {@code policy_proposal_write}; approving a stage is {@code policy_proposal_approve}. Every write is decided again here, so the
 * aiview persona and the break-glass root identity are refused. A stage approval also builds that stage's POL-01 report and
 * links its digest into the run. Nothing here contacts a device.
 */
@RestController
public final class PolicyCleanupRunController {
    private final PolicyCleanupRunService service;
    private final PolicyBulkhead heavy;
    private final ActionRegistry actions;
    private final RbacEvaluator rbac;
    private final ObjectProvider<ReportService> reports;
    private final PolicyScheduleSettingsService settings;

    public PolicyCleanupRunController(PolicyCleanupRunService service, PolicyBulkhead heavy, ActionRegistry actions,
            RbacEvaluator rbac, ObjectProvider<ReportService> reports, PolicyScheduleSettingsService settings) {
        this.service = service;
        this.heavy = heavy;
        this.actions = actions;
        this.rbac = rbac;
        this.reports = reports;
        this.settings = settings;
    }

    @GetMapping("/api/v2/policy/policies/{policyId}/cleanup-runs")
    public ResponseEntity<?> list(@PathVariable String policyId, HttpServletRequest request) {
        return respond(service.list(policyId), request);
    }

    @PostMapping("/api/v2/policy/policies/{policyId}/cleanup-runs")
    public ResponseEntity<?> create(@PathVariable String policyId, @RequestBody(required = false) Map<String, Object> body,
            HttpServletRequest request) {
        String actor = actor(request);
        if (!may(request, actor, ActionRegistry.POLICY_PROPOSAL_WRITE)) return refuseWrite();
        return heavy.run(() -> respond(service.create(actor, policyId, body), request));
    }

    /**
     * With any of {@code offset}, {@code limit}, {@code q}, {@code lastHit} or {@code preselected} the candidates of the run are
     * one page. In a masked view {@code q} matches rule numbers only.
     */
    @GetMapping("/api/v2/policy/cleanup-runs/{runId}")
    public ResponseEntity<?> one(@PathVariable String runId, @RequestParam(required = false) String offset,
            @RequestParam(required = false) String limit, @RequestParam(required = false) String q,
            @RequestParam(required = false) String lastHit, @RequestParam(required = false) String preselected,
            HttpServletRequest request) {
        PolicyCleanupRunService.Requested requested = PolicyCleanupRunService.Page.of(offset, limit, q, lastHit, preselected,
                PrivacyMaskingResponseBodyAdvice.isReplayViewer(request));
        if (requested.refusal() != null) return refuse(requested.refusal());
        return heavy.run(() -> respond(service.get(runId, requested.page()), request));
    }

    @PostMapping("/api/v2/policy/cleanup-runs/{runId}/approve-stage")
    public ResponseEntity<?> approveStage(@PathVariable String runId, @RequestBody(required = false) Map<String, Object> body,
            HttpServletRequest request) {
        String actor = actor(request);
        if (!may(request, actor, ActionRegistry.POLICY_PROPOSAL_APPROVE)) {
            return refuse(new Refusal(403, "PROPOSAL_APPROVE_NOT_PERMITTED",
                    "Approving a stage needs the Security Admin role; the aiview persona and the root identity never do."));
        }
        return heavy.run(() -> {
            Answer approved = service.approveStage(actor, runId, body);
            if (!approved.isOk()) return respond(approved, request);
            // The approval stands whether or not its report could be built; the report can be generated again from the run.
            Map<String, Object> report = report(actor, runId, body.get("stage"), body.get("format"), body.get("projection"));
            Answer after = service.get(runId);
            if (after.isOk()) after.body().put("report", report);
            return respond(after.isOk() ? after : approved, request);
        });
    }

    /** {@code {"stage": 0|1|2|"final", "format": "PDF"|"XLSX"|"CSV", "projection": "RAW"|"MASKED"}}. */
    @PostMapping("/api/v2/policy/cleanup-runs/{runId}/reports")
    public ResponseEntity<?> generateReport(@PathVariable String runId, @RequestBody(required = false) Map<String, Object> body,
            HttpServletRequest request) {
        String actor = actor(request);
        if (!may(request, actor, ActionRegistry.POLICY_PROPOSAL_WRITE)) return refuseWrite();
        if (!may(request, actor, ActionRegistry.REPORT_GENERATE)) {
            return refuse(new Refusal(403, "REPORT_GENERATE_NOT_PERMITTED", "Generating a report needs the report permission."));
        }
        if (body == null) return refuse(new Refusal(400, "CLEANUP_STAGE_INVALID", "The request names the stage to report."));
        return heavy.run(() -> {
            PolicyCleanupRunService.Target target = service.reportTarget(runId, body.get("stage"));
            if (target.refusal() != null) return refuse(target.refusal());
            Map<String, Object> report = report(actor, runId, body.get("stage"), body.get("format"), body.get("projection"));
            Answer after = service.get(runId);
            if (after.isOk()) after.body().put("report", report);
            return respond(after, request);
        });
    }

    /**
     * {@code {"stage": n}}: the Check Point script of that approved stage (never run by Overwatch). It carries rule and object
     * names, so it needs the raw report view on top of the write permission; the aiview persona gets none, masked or not.
     */
    @PostMapping("/api/v2/policy/cleanup-runs/{runId}/vendor-script")
    public ResponseEntity<?> vendorScript(@PathVariable String runId, @RequestBody(required = false) Map<String, Object> body,
            HttpServletRequest request) {
        String actor = actor(request);
        if (!may(request, actor, ActionRegistry.POLICY_PROPOSAL_WRITE)) return refuseWrite();
        ReportService reportService = reports.getIfAvailable();
        if (reportService == null || !reportService.mayRaw(actor, false)) {
            return refuse(new Refusal(403, "RAW_VIEW_NOT_PERMITTED",
                    "The script holds rule and object names; it needs the raw report view."));
        }
        return heavy.run(() -> {
            Answer script = service.vendorScript(runId, body == null ? null : body.get("stage"));
            if (!script.isOk()) return refuse(script.refusal());
            return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(new PolicyResponse(script.body()));
        });
    }

    @PostMapping("/api/v2/policy/cleanup-runs/{runId}/close")
    public ResponseEntity<?> close(@PathVariable String runId, @RequestBody(required = false) Map<String, Object> body,
            HttpServletRequest request) {
        String actor = actor(request);
        if (!may(request, actor, ActionRegistry.POLICY_PROPOSAL_WRITE)) return refuseWrite();
        return respond(service.close(actor, runId, body), request);
    }

    /**
     * Builds the POL-01 report of one stage and links it into the run. The caller is a signed-in writer (never aiview), so the
     * projection is RAW when the session holds the raw view and MASKED otherwise, unless the request names one. A failure is a
     * closed code in the body, never a lost approval.
     */
    private Map<String, Object> report(String actor, String runId, Object stage, Object format, Object projection) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("recorded", false);
        ReportService reportService = reports.getIfAvailable();
        PolicyCleanupRunService.Target target = service.reportTarget(runId, stage);
        if (reportService == null || target.refusal() != null) {
            out.put("errorCode", target.refusal() != null ? target.refusal().code() : "REPORTS_UNAVAILABLE");
            return out;
        }
        PolicyCleanupRunService.ReportTarget t = target.target();
        if (!may(actor, ActionRegistry.REPORT_GENERATE)) {
            out.put("errorCode", "REPORT_GENERATE_NOT_PERMITTED");
            return out;
        }
        try {
            ReportFormat chosen = format == null ? ReportFormat.PDF
                    : ReportFormat.parse(String.valueOf(format)).orElse(null);
            ProjectionMode mode = projection == null
                    ? reportService.mayRaw(actor, false) ? ProjectionMode.RAW : ProjectionMode.MASKED
                    : ProjectionMode.parse(String.valueOf(projection)).orElse(null);
            if (chosen == null || mode == null) {
                out.put("errorCode", chosen == null ? "INVALID_FORMAT" : "INVALID_PROJECTION");
                return out;
            }
            ReportParameters parameters = ReportParameters.parse(ReportTemplate.POL_01, null, null, null,
                    t.proposalId() == null ? t.policyId() : null, null, null, null, null, t.proposalId(), t.findingQueue(),
                    t.unusedDays(), settings.unusedDays(), reportService.now());
            ReportService.Generated generated = reportService.generateNow(actor, false, ReportTemplate.POL_01, parameters, mode,
                    chosen);
            UUID reportRunId = generated.run().runId();
            out.put("reportRunId", reportRunId.toString());
            out.put("projection", generated.run().projectionMode());
            out.put("format", generated.run().format());
            if (generated.sha256() == null) {
                out.put("errorCode", generated.run().errorCode());
                return out;
            }
            out.put("sha256", generated.sha256());
            out.put("recorded", service.recordReport(actor, runId, t, new PolicyCleanupRunService.ReportRef(
                    reportRunId.toString(), generated.sha256(), generated.run().requestedAt(), generated.run().expiresAt())));
        } catch (ReportParameters.Invalid e) {
            out.put("errorCode", e.code());
        } catch (ReportService.Refusal e) {
            out.put("errorCode", e.code());
        } catch (ReportExecutor.Busy e) {
            out.put("errorCode", "REPORTS_BUSY");
        }
        return out;
    }

    private static String actor(HttpServletRequest request) {
        return (String) request.getAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE);
    }

    /** The same decision as {@link PolicyProposalController}: never aiview, never the break-glass root identity. */
    private boolean may(HttpServletRequest request, String actor, String actionId) {
        if (actor == null || PrivacyMaskingResponseBodyAdvice.isReplayViewer(request)) return false;
        return may(actor, actionId);
    }

    private boolean may(String actor, String actionId) {
        RbacEvaluator.Decision decision = rbac.evaluateAny(actor, actions.find(actionId).orElseThrow().requiredRoleTokens(), Instant.now());
        return decision.outcome() == AuthzOutcome.PERMITTED
                && !RbacEvaluator.ROOT_AUTHORITY.equals(decision.authority().orElse(null));
    }

    private ResponseEntity<?> respond(Answer answer, HttpServletRequest request) {
        if (!answer.isOk()) return refuse(answer.refusal());
        Map<String, Object> body = answer.body();
        String actor = actor(request);
        body.put("may_write", may(request, actor, ActionRegistry.POLICY_PROPOSAL_WRITE));
        body.put("may_approve", may(request, actor, ActionRegistry.POLICY_PROPOSAL_APPROVE));
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(new PolicyResponse(body));
    }

    private static ResponseEntity<?> refuseWrite() {
        return refuse(new Refusal(403, "PROPOSAL_WRITE_NOT_PERMITTED",
                "A cleanup run needs the Security Admin or Onboarding Admin role; the aiview persona and the root identity never do."));
    }

    private static ResponseEntity<Map<String, Object>> refuse(Refusal refusal) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("code", refusal.code());
        body.put("error", refusal.code());
        body.put("message", refusal.message());
        if (!refusal.drifted().isEmpty()) body.put("driftedItems", refusal.drifted());
        return ResponseEntity.status(HttpStatus.valueOf(refusal.status())).cacheControl(CacheControl.noStore())
                .contentType(MediaType.APPLICATION_JSON).body(body);
    }
}
