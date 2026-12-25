package com.securityexpert.nexus.ui2.service.report;

import java.io.InputStream;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.function.IntSupplier;

import jakarta.servlet.http.HttpServletRequest;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.servlet.mvc.method.annotation.StreamingResponseBody;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.report.ReportRunStore.RunRow;
import com.securityexpert.nexus.ui2.service.policy.PolicyScheduleSettingsService;
import com.securityexpert.nexus.ui2.service.privacy.PrivacyMaskingResponseBodyAdvice;
import com.securityexpert.nexus.ui2.service.report.ProjectionMode;
import com.securityexpert.nexus.ui2.service.report.ReportExecutor;
import com.securityexpert.nexus.ui2.service.report.ReportFormat;
import com.securityexpert.nexus.ui2.service.report.ReportJson;
import com.securityexpert.nexus.ui2.service.report.ReportParameters;
import com.securityexpert.nexus.ui2.service.report.ReportResponse;
import com.securityexpert.nexus.ui2.service.report.ReportService;
import com.securityexpert.nexus.ui2.service.report.ReportTemplate;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;

/**
 * Reports R1 API (docs/design/REPORTS_R1_CONTRACT.md). The route map gates {@code report_read} (catalogue, preview,
 * history) and {@code report_generate} (generate, download); {@link ReportService} then checks the underlying domain
 * reads and the RAW projection ({@code report_raw_view}, never a replay viewer). Every JSON body is either projected
 * already or identity-free, and travels as a {@link ReportResponse}.
 *
 * <p>ZM-01 (ZONE_MATRIX_CONTRACT.md 7.3) takes the optional {@code policy_id} and {@code outcome} filter and the
 * opt-in {@code include_blocks_appendix}; {@link ReportParameters} refuses them on every other template and
 * {@link ReportService} refuses the appendix (403 {@code BLOCKS_NOT_PERMITTED}) unless RAW, {@code report_raw_view}
 * and {@code zone_matrix_zones_read}, never for a replay viewer.</p>
 *
 * <p>ACI-01 (pre-cutover impact assessment, CSV only) takes the one {@code assessment_id}; {@link ReportParameters}
 * refuses it on every other template and an unknown id is refused with 404 {@code ASSESSMENT_NOT_FOUND}.</p>
 *
 * <p>RPT-02, RPT-03, RPT-17, LIC-01 (device rows) and ZM-01 (rule rows) take the optional {@code labels} filter (PO
 * 2026-12-23), the same values and rule as the label filter of Policy &gt; Insights; a value that names no label in use is
 * refused with {@code UNKNOWN_LABEL}.</p>
 *
 * <p>POL-01 (Policy Insights cleanup and change proposal; PDF, CSV, XLSX) takes either one {@code proposal_id} or
 * {@code policy_id} with a {@code finding_queue} and an optional {@code unused_days} (omitted: the installation Unused setting, which the report prints with its origin);
 * {@link ReportParameters} refuses them on every other template and an unknown proposal or policy is refused with 404 {@code PROPOSAL_NOT_FOUND} or
 * {@code POLICY_NOT_FOUND}. With {@code policy_ids} (at most 50) instead, POL-01 is the unused-rule workbook over those
 * policies (PO 2026-12-25).</p>
 */
@RestController
public final class ReportsController {

    private static final String BASE = "/api/v2/reports";

    public record ReportRequest(String template_id, String from, String to, String framework, String projection,
            String format, String policy_id, String outcome, Boolean include_blocks_appendix, String assessment_id,
            String license_scope, String proposal_id, String finding_queue, Integer unused_days, String finding_action,
            String access_run_id, String labels,
            String source_addresses, String tufin_runs, List<String> policy_ids) {
    }

    private static final ObjectMapper JSON = new ObjectMapper();

    private final ReportService service;

    /** The installation Unused threshold a POL-01 request without {@code unused_days} resolves to (PO D3, 2026-12-09). */
    private final IntSupplier installationUnusedDays;

    @Autowired
    public ReportsController(ReportService service, PolicyScheduleSettingsService settings) {
        this(service, settings::unusedDays);
    }

    /** Without a settings service the last-resort default applies; for wiring that reads no stored setting. */
    public ReportsController(ReportService service) {
        this(service, () -> ReportParameters.DEFAULT_UNUSED_DAYS);
    }

    ReportsController(ReportService service, IntSupplier installationUnusedDays) {
        this.service = service;
        this.installationUnusedDays = installationUnusedDays;
    }

    @GetMapping(BASE + "/catalogue")
    public ResponseEntity<Object> catalogue(HttpServletRequest request) {
        String actor = actor(request);
        boolean masked = masked(request);
        List<Map<String, Object>> templates = new ArrayList<>();
        for (ReportTemplate t : ReportTemplate.values()) {
            // Module structure step 2: a template whose domain reads the caller lacks is outside its modules; not listed.
            if (!service.missingDomainReads(actor, t).isEmpty()) continue;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("template_id", t.id());
            m.put("title", t.title());
            m.put("audience", t.audience());
            m.put("question", t.question());
            m.put("formats", t.fileFormatsOrdered().stream().map(Enum::name).toList());
            m.put("framework_parameter", t.frameworkParameter());
            m.put("zone_matrix_parameters", t.zoneMatrixParameters());
            m.put("assessment_parameter", t.assessmentParameter());
            m.put("license_scope_parameter", t.licenseScopeParameter());
            m.put("policy_proposal_parameters", t.policyProposalParameters());
            m.put("access_run_parameter", t.accessRunParameter());
            m.put("source_reach_parameters", t.sourceReachParameters());
            // DEVICE or POLICY where the report takes the label filter (`labels`); NONE where it cannot apply.
            m.put("label_parameter", t.labelTargets().name());
            m.put("missing_reads", service.missingDomainReads(actor, t));
            templates.add(m);
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("templates", templates);
        body.put("frameworks", ReportParameters.FRAMEWORKS);
        body.put("license_scopes", ReportParameters.LICENSE_SCOPES);
        body.put("permissions", permissions(request));
        body.put("retention_days", service.settings().retention().toDays());
        return ok(body, true);
    }

    /**
     * The retention days of newly generated report files (A3, amendment 2026-12-05): {@code report_read} reads it (the
     * masked persona too; {@code can_write} is then false). The literal path {@code settings} is a route of its own, never
     * a run id: run ids live under {@code /runs/}.
     */
    @GetMapping(BASE + "/settings")
    public ResponseEntity<Object> settings(HttpServletRequest request) {
        return ok(service.settings().view(service.maySetSettings(actor(request), masked(request))), true);
    }

    /** {@code {"retention_days": N}}, security_admin only ({@code report_settings_write}), never the masked persona. */
    @PutMapping(BASE + "/settings")
    public ResponseEntity<Object> writeSettings(@RequestBody(required = false) Map<String, Object> body,
            HttpServletRequest request) {
        String actor = actor(request);
        if (actor == null || !service.maySetSettings(actor, masked(request))) {
            return error(403, "REPORT_SETTINGS_NOT_PERMITTED", "Changing the report settings needs the Security Admin role.");
        }
        ReportSettingsService.Result result = service.settings().update(actor, body);
        if (!result.isOk()) return error(result.refusal().status(), result.refusal().code(), result.refusal().message());
        return ok(result.body(), true);
    }

    @PostMapping(BASE + "/preview")
    public ResponseEntity<Object> preview(@RequestBody ReportRequest body, HttpServletRequest request) {
        try {
            ReportTemplate template = template(body);
            ReportParameters parameters = parameters(template, body);
            var doc = service.preview(actor(request), masked(request), template, parameters, projection(body));
            return ok(ReportJson.toMap(doc), "MASKED".equals(doc.projection()));
        } catch (ReportParameters.Invalid e) {
            return error(400, e.code(), e.getMessage());
        } catch (ReportService.Refusal e) {
            return error(e.status(), e.code(), e.getMessage());
        } catch (ReportExecutor.Busy e) {
            return error(503, "REPORTS_BUSY", e.getMessage());
        }
    }

    @PostMapping(BASE + "/runs")
    public ResponseEntity<Object> generate(@RequestBody ReportRequest body, HttpServletRequest request) {
        try {
            ReportTemplate template = template(body);
            ReportFormat format = ReportFormat.parse(body.format())
                    .orElseThrow(() -> new ReportService.Refusal(400, "INVALID_FORMAT", "Format is PDF, XLSX or CSV"));
            ReportParameters parameters = parameters(template, body);
            RunRow row = service.submit(actor(request), masked(request), template, parameters, projection(body), format);
            return ResponseEntity.status(202).cacheControl(CacheControl.noStore())
                    .body(new ReportResponse(run(row, actor(request), masked(request)), true));
        } catch (ReportParameters.Invalid e) {
            return error(400, e.code(), e.getMessage());
        } catch (ReportService.Refusal e) {
            return error(e.status(), e.code(), e.getMessage());
        }
    }

    @GetMapping(BASE + "/runs")
    public ResponseEntity<Object> history(@RequestParam(required = false, defaultValue = "100") int limit,
            @RequestParam(required = false) String template, @RequestParam(required = false) String state,
            @RequestParam(required = false) String before, HttpServletRequest request) {
        String actor = actor(request);
        try {
            ReportService.HistoryPage page = service.history(actor, masked(request), blankToNull(template),
                    blankToNull(state), blankToNull(before), limit);
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("runs", page.rows().stream().map(r -> run(r, actor, masked(request))).toList());
            body.put("next_cursor", page.nextCursor());
            body.put("total_matching", page.totalMatching());
            body.put("permissions", permissions(request));
            return ok(body, true);
        } catch (ReportService.Refusal e) {
            return error(e.status(), e.code(), e.getMessage());
        }
    }

    private static String blankToNull(String v) {
        return v == null || v.isBlank() ? null : v.trim();
    }

    @GetMapping(BASE + "/runs/{runId}")
    public ResponseEntity<Object> runDetail(@PathVariable String runId, HttpServletRequest request) {
        UUID id = uuid(runId);
        if (id == null) return error(400, "INVALID_ID", "Run ids are opaque UUIDs");
        try {
            return ok(run(service.run(actor(request), masked(request), id), actor(request), masked(request)), true);
        } catch (ReportService.Refusal e) {
            return error(e.status(), e.code(), e.getMessage());
        }
    }

    @GetMapping(BASE + "/runs/{runId}/download")
    public ResponseEntity<StreamingResponseBody> download(@PathVariable String runId, HttpServletRequest request) {
        UUID id = uuid(runId);
        if (id == null) return streamError(400, "INVALID_ID", "Run ids are opaque UUIDs");
        ReportService.Download download;
        try {
            download = service.download(actor(request), masked(request), id);
        } catch (ReportService.Refusal e) {
            return streamError(e.status(), e.code(), e.getMessage());
        }
        InputStream stream = download.stream();
        StreamingResponseBody body = out -> {
            try (InputStream in = stream) {
                in.transferTo(out);
            }
        };
        HttpHeaders headers = new HttpHeaders();
        headers.set(HttpHeaders.CONTENT_TYPE, download.contentType());
        headers.set(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"" + download.fileName() + "\"");
        headers.set("X-Content-Type-Options", "nosniff");
        if ("MASKED".equals(download.run().projectionMode())) headers.set(PrivacyMaskingResponseBodyAdvice.MASKED_HEADER, "true");
        if (download.bytes() >= 0) headers.setContentLength(download.bytes());
        return ResponseEntity.ok().headers(headers).cacheControl(CacheControl.noStore()).body(body);
    }

    // ---- helpers --------------------------------------------------------------------------------------------

    private Map<String, Object> run(RunRow r, String actor, boolean masked) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("run_id", r.runId().toString());
        m.put("template_id", r.templateId());
        m.put("title", ReportTemplate.fromId(r.templateId()).map(ReportTemplate::title).orElse("UNKNOWN"));
        m.put("state", r.state());
        m.put("projection", r.projectionMode());
        m.put("format", r.format());
        m.put("parameters", parameters(parse(r.parametersJson()), masked));
        m.put("data_as_of", parse(r.dataAsOfJson()));
        m.put("plaintext_bytes", r.plaintextBytes());
        m.put("error_code", r.errorCode());
        m.put("requested_at", r.requestedAt() == null ? null : r.requestedAt().toString());
        m.put("finished_at", r.finishedAt() == null ? null : r.finishedAt().toString());
        m.put("expires_at", r.expiresAt() == null ? null : r.expiresAt().toString());
        m.put("downloadable", service.downloadable(r));
        // The requester is an actor fingerprint; the screen only needs to know whether it was this session.
        m.put("mine", actor != null && actor.equals(r.requestedBy()));
        return m;
    }

    /** A replay viewer reads the source addresses of a stored SRC-01 run masked, whoever asked for it. */
    private Object parameters(Object stored, boolean masked) {
        if (!masked || !(stored instanceof Map<?, ?> map)
                || !(map.get(ReportParameters.SOURCE_ADDRESSES) instanceof String sources)) {
            return stored;
        }
        Map<Object, Object> out = new LinkedHashMap<>(map);
        out.put(ReportParameters.SOURCE_ADDRESSES, service.maskedText(sources));
        return out;
    }

    private static Object parse(String json) {
        if (json == null || json.isBlank()) return Map.of();
        try {
            return JSON.readValue(json, Object.class);
        } catch (Exception e) {
            return Map.of();
        }
    }

    private Map<String, Object> permissions(HttpServletRequest request) {
        Map<String, Object> p = new LinkedHashMap<>();
        p.put("masked", masked(request));
        p.put("raw_view", service.mayRaw(actor(request), masked(request)));
        return p;
    }

    private static ReportTemplate template(ReportRequest body) {
        if (body == null) throw new ReportService.Refusal(400, "INVALID_TEMPLATE", "A template is required");
        return ReportTemplate.fromId(body.template_id())
                .orElseThrow(() -> new ReportService.Refusal(400, "INVALID_TEMPLATE", "Unknown report template"));
    }

    private ReportParameters parameters(ReportTemplate template, ReportRequest body) {
        if (body.policy_ids() != null) {
            boolean other = java.util.stream.Stream.of(body.from(), body.to(), body.framework(), body.policy_id(), body.outcome(),
                    body.assessment_id(), body.license_scope(), body.proposal_id(), body.finding_action(), body.access_run_id(),
                    body.labels(), body.source_addresses(), body.tufin_runs()).anyMatch(v -> v != null && !v.isBlank())
                    || body.unused_days() != null || Boolean.TRUE.equals(body.include_blocks_appendix());
            return ReportParameters.unusedRules(template, body.policy_ids(), body.finding_queue(), other, service.now());
        }
        return ReportParameters.parse(template, body.from(), body.to(), body.framework(), body.policy_id(), body.outcome(),
                body.include_blocks_appendix(), body.assessment_id(), body.license_scope(), body.proposal_id(),
                body.finding_queue(), body.unused_days(), installationUnusedDays(), service.now())
                .withFindingAction(body.finding_action())
                .withAccessRun(template, body.access_run_id())
                .withSourceReach(template, body.source_addresses())
                .withLabels(template, body.labels())
                .withTufinRuns(template, body.tufin_runs());
    }

    /** The cached installation setting; a failed read falls back to the last-resort default, the report still builds. */
    private int installationUnusedDays() {
        try {
            return installationUnusedDays.getAsInt();
        } catch (RuntimeException unreadable) {
            return ReportParameters.DEFAULT_UNUSED_DAYS;
        }
    }

    private static ProjectionMode projection(ReportRequest body) {
        return ProjectionMode.parse(body.projection())
                .orElseThrow(() -> new ReportService.Refusal(400, "INVALID_PROJECTION", "Projection is MASKED or RAW"));
    }

    private static UUID uuid(String value) {
        try {
            UUID id = UUID.fromString(value);
            return id.toString().equals(value.toLowerCase(java.util.Locale.ROOT)) ? id : null;
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private static boolean masked(HttpServletRequest request) {
        return PrivacyMaskingResponseBodyAdvice.isReplayViewer(request);
    }

    private static String actor(HttpServletRequest request) {
        return (String) request.getAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE);
    }

    private static ResponseEntity<Object> ok(Object body, boolean masked) {
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(new ReportResponse(body, masked));
    }

    /** A refusal on the download route: JSON, but through the streaming return type the route declares. */
    private static ResponseEntity<StreamingResponseBody> streamError(int status, String code, String reason) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("error", code);
        body.put("reason", reason);
        byte[] bytes;
        try {
            bytes = JSON.writeValueAsBytes(body);
        } catch (Exception e) {
            bytes = ("{\"error\":\"" + code + "\"}").getBytes(java.nio.charset.StandardCharsets.UTF_8);
        }
        byte[] payload = bytes;
        return ResponseEntity.status(status).cacheControl(CacheControl.noStore())
                .contentType(org.springframework.http.MediaType.APPLICATION_JSON).body(out -> out.write(payload));
    }

    private static ResponseEntity<Object> error(int status, String code, String reason) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("error", code);
        body.put("reason", reason);
        return ResponseEntity.status(status).cacheControl(CacheControl.noStore()).body(new ReportResponse(body, true));
    }
}
