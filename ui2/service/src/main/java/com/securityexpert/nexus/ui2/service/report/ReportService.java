package com.securityexpert.nexus.ui2.service.report;

import java.io.IOException;
import java.io.InputStream;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;
import java.util.logging.Level;
import java.util.logging.Logger;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.artefact.ArtefactRef;
import com.securityexpert.nexus.ui2.persistence.artefact.ArtefactStore;
import com.securityexpert.nexus.ui2.persistence.report.ReportRunStore;
import com.securityexpert.nexus.ui2.persistence.report.ReportRunStore.RunRow;
import com.securityexpert.nexus.ui2.service.policy.PolicyLabelFilter;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixService;

/**
 * Reports R1 (docs/design/REPORTS_R1_CONTRACT.md, FROZEN): catalogue, on-screen preview, generated files, history and
 * download. Order of a file build: read stored evidence, build one document, project it once (MASKED or RAW), render,
 * check the 25 MiB cap, store encrypted, record SUCCEEDED (one audit row). Order of a download: authorize, check the
 * run and its retention, write the download audit row, and only then open the encrypted file.
 *
 * <p>ZM-01, the zone matrix evidence report (ZONE_MATRIX_CONTRACT.md 3.4, 7.3), follows the same order. Its content
 * follows the caller's screen view ({@link ReportBuilder.Caller}); its opt-in blocks appendix is refused with
 * {@code BLOCKS_NOT_PERMITTED} (403) before anything is built or stored unless the request is RAW and the caller holds
 * {@code report_raw_view} and {@code zone_matrix_zones_read} and is not a replay viewer (ZM-38).</p>
 */
public final class ReportService {

    private static final Logger LOG = Logger.getLogger(ReportService.class.getName());
    /**
     * The default of the {@code report_settings.retention_days} setting (REPORTS_R1_CONTRACT.md A3, amendment 2026-12-05):
     * what applies when no row can be read. The configured value comes from {@link ReportSettingsService}.
     */
    public static final Duration DEFAULT_RETENTION = Duration.ofDays(ReportSettingsService.DEFAULT_DAYS);
    public static final String SYSTEM_ACTOR = "system:reports";

    /** A refused request: HTTP status, a stable code and a reason the screen shows. */
    public static final class Refusal extends RuntimeException {
        private final int status;
        private final String code;

        public Refusal(int status, String code, String reason) {
            super(reason);
            this.status = status;
            this.code = code;
        }

        public int status() {
            return status;
        }

        public String code() {
            return code;
        }
    }

    /** A download ready to stream; the caller owns and closes {@code stream}. */
    public record Download(RunRow run, String fileName, String contentType, long bytes, InputStream stream) {
    }

    private static final ObjectMapper JSON = new ObjectMapper();

    private final ReportData data;
    private final ReportRunStore runs;
    private final ArtefactStore store;
    private final ReportArtefactWriter writer;
    private final ReportDocumentMasker masker;
    private final ReportExecutor executor;
    private final ReportAccess access;
    private final Clock clock;
    private final ReportSettingsService settings;
    private final Map<ReportFormat, ReportRenderer> renderers = new EnumMap<>(ReportFormat.class);

    /** The default retention (30 days) and no settings store: tests and runs without a database. */
    public ReportService(ReportData data, ReportRunStore runs, ArtefactStore storeOrNull, ReportDocumentMasker masker,
            ReportExecutor executor, ReportAccess access, Clock clock) {
        this(data, runs, storeOrNull, masker, executor, access, clock, ReportSettingsService.defaults(clock));
    }

    public ReportService(ReportData data, ReportRunStore runs, ArtefactStore storeOrNull, ReportDocumentMasker masker,
            ReportExecutor executor, ReportAccess access, Clock clock, ReportSettingsService settings) {
        this.data = Objects.requireNonNull(data, "data");
        this.runs = Objects.requireNonNull(runs, "runs");
        this.store = storeOrNull;
        this.writer = new ReportArtefactWriter(storeOrNull);
        this.masker = Objects.requireNonNull(masker, "masker");
        this.executor = Objects.requireNonNull(executor, "executor");
        this.access = Objects.requireNonNull(access, "access");
        this.clock = Objects.requireNonNull(clock, "clock");
        this.settings = Objects.requireNonNull(settings, "settings");
        for (ReportRenderer r : List.of(new PdfReportRenderer(), new XlsxReportRenderer(), new CsvReportRenderer())) {
            renderers.put(r.format(), r);
        }
    }

    // ---- label filter ---------------------------------------------------------------------------------------

    /** Absent without the label reads: a chosen label is then refused, never ignored. */
    private volatile PolicyLabelFilter labelFilter;

    public ReportService withLabelFilter(PolicyLabelFilter filter) {
        this.labelFilter = filter;
        return this;
    }

    private record Scoped(ReportParameters parameters, ReportData data) {
    }

    /**
     * The parameters and reads of one build. Without chosen labels both are unchanged. A value that names no label in use
     * (removed since it was chosen) is refused: a report is never unfiltered while it looks filtered. Label names are those
     * the projection may show.
     */
    private Scoped scoped(ReportTemplate template, ReportParameters parameters, ProjectionMode mode, boolean replayViewer) {
        if (parameters.labels() == null) return new Scoped(parameters, data);
        PolicyLabelFilter filter = labelFilter;
        if (filter == null) {
            throw new Refusal(503, "LABELS_UNAVAILABLE", "The labels cannot be read, so no report filtered by label is built");
        }
        PolicyLabelFilter.Chosen chosen;
        try {
            chosen = filter.choose(parameters.labels(), replayViewer || mode == ProjectionMode.MASKED).orElseThrow();
        } catch (PolicyLabelFilter.UnknownLabel unknown) {
            throw new Refusal(400, PolicyLabelFilter.UNKNOWN_LABEL, PolicyLabelFilter.UNKNOWN_LABEL_MESSAGE);
        }
        return new Scoped(parameters.withLabelWords(chosen.words()),
                new LabelScopedReportData(data, chosen, template.labelTargets()));
    }

    private static ReportDocument build(ReportTemplate template, ReportBuilder.Context context, ReportData reads) {
        ReportDocument document = ReportBuilder.forTemplate(template).build(context, reads);
        return reads instanceof LabelScopedReportData labelled ? labelled.annotate(document) : document;
    }

    // ---- authorization --------------------------------------------------------------------------------------

    /** The projection this caller gets: a replay viewer is always MASKED; RAW needs {@code report_raw_view}. */
    ProjectionMode authorize(String actor, boolean replayViewer, ReportTemplate template, ProjectionMode requested) {
        return authorize(actor, replayViewer, template, null, requested);
    }

    /**
     * As {@link #authorize(String, boolean, ReportTemplate, ProjectionMode)}, and a requested ZM-01 blocks appendix
     * needs a RAW projection, {@code report_raw_view} and {@code zone_matrix_zones_read}, never a replay viewer (ZM-38).
     */
    ProjectionMode authorize(String actor, boolean replayViewer, ReportTemplate template, ReportParameters parameters,
            ProjectionMode requested) {
        List<String> missing = access.missingDomainReads(actor, template);
        if (!missing.isEmpty()) {
            throw new Refusal(403, "DOMAIN_READ_REQUIRED", "This report needs read access to: " + String.join(", ", missing));
        }
        if (parameters != null && parameters.includeBlocksAppendix()
                && !access.mayBlocksAppendix(actor, replayViewer, requested)) {
            throw ZoneMatrixEvidenceReportBuilder.blocksNotPermitted();
        }
        if (requested == ProjectionMode.RAW && !access.mayRaw(actor, replayViewer)) {
            throw new Refusal(403, "RAW_VIEW_REFUSED", replayViewer
                    ? "A masked (AIView) session never receives a RAW report"
                    : "A RAW report needs the report_raw_view action");
        }
        return requested;
    }

    /** The retention setting behind {@code GET/PUT /api/v2/reports/settings} and the catalogue's {@code retention_days}. */
    public ReportSettingsService settings() {
        return settings;
    }

    /** May this caller change the report settings: holds {@code report_settings_write} and is not the masked persona. */
    public boolean maySetSettings(String actor, boolean replayViewer) {
        return !replayViewer && access.holds(actor, ActionRegistry.REPORT_SETTINGS_WRITE);
    }

    public boolean mayRaw(String actor, boolean replayViewer) {
        return access.mayRaw(actor, replayViewer);
    }

    /**
     * The caller's authorised view for a build; only ZM-01 and ACI-01 read the rights (ACI-01 needs {@code policy_read}
     * for the rule identity), so only they evaluate them.
     */
    ReportBuilder.Caller caller(String actor, boolean replayViewer, ReportTemplate template, ProjectionMode mode) {
        if (!template.zoneMatrixParameters() && !template.assessmentParameter()) {
            return new ReportBuilder.Caller(mode, replayViewer, false, false, false);
        }
        return new ReportBuilder.Caller(mode, replayViewer, access.holds(actor, ActionRegistry.POLICY_READ),
                access.holds(actor, ActionRegistry.ZONE_MATRIX_ZONES_READ), access.mayRaw(actor, replayViewer));
    }

    public List<String> missingDomainReads(String actor, ReportTemplate template) {
        return access.missingDomainReads(actor, template);
    }

    // ---- preview --------------------------------------------------------------------------------------------

    /** The on-screen preview: built and projected now, never stored. */
    public ReportDocument preview(String actor, boolean replayViewer, ReportTemplate template, ReportParameters parameters,
            ProjectionMode requested) {
        ProjectionMode mode = authorize(actor, replayViewer, template, parameters, requested);
        ReportBuilder.Caller caller = caller(actor, replayViewer, template, mode);
        Instant now = clock.instant();
        Scoped scoped = scoped(template, parameters, mode, replayViewer);
        try {
            return executor.runNow(() -> masker.project(build(template,
                    new ReportBuilder.Context(template, scoped.parameters(), now, actor, caller), scoped.data()), mode));
        } catch (ZoneMatrixService.Refused e) {
            throw new Refusal(e.status, e.code, e.getMessage());
        }
    }

    // ---- generate -------------------------------------------------------------------------------------------

    public RunRow submit(String actor, boolean replayViewer, ReportTemplate template, ReportParameters parameters,
            ProjectionMode requested, ReportFormat format) {
        Queued queued = queue(actor, replayViewer, template, parameters, requested, format);
        try {
            executor.submit(() -> execute(queued.row(), template, queued.parameters(), queued.mode(), format, queued.caller()));
        } catch (ReportExecutor.Busy busy) {
            throw busy(queued.row(), actor, busy);
        }
        return runs.find(queued.row().runId()).orElse(queued.row());
    }

    /** A file built on the caller's thread: its run row and the SHA-256 of the file, null when the build failed. */
    public record Generated(RunRow run, String sha256) {
    }

    /**
     * As {@link #submit}, built before the call returns, for a caller that records the file's digest (the report chain of a
     * policy cleanup run). Same checks, same run row, same audit.
     */
    public Generated generateNow(String actor, boolean replayViewer, ReportTemplate template, ReportParameters parameters,
            ProjectionMode requested, ReportFormat format) {
        Queued queued = queue(actor, replayViewer, template, parameters, requested, format);
        String sha256;
        try {
            sha256 = executor.runNow(
                    () -> execute(queued.row(), template, queued.parameters(), queued.mode(), format, queued.caller()));
        } catch (ReportExecutor.Busy busy) {
            throw busy(queued.row(), actor, busy);
        }
        return new Generated(runs.find(queued.row().runId()).orElse(queued.row()), sha256);
    }

    private record Queued(RunRow row, ProjectionMode mode, ReportBuilder.Caller caller, ReportParameters parameters) {
    }

    private Refusal busy(RunRow row, String actor, ReportExecutor.Busy busy) {
        runs.markFailed(row.runId(), "REPORTS_BUSY", "{}", actor);
        return new Refusal(503, "REPORTS_BUSY", busy.getMessage());
    }

    private Queued queue(String actor, boolean replayViewer, ReportTemplate template, ReportParameters parameters,
            ProjectionMode requested, ReportFormat format) {
        if (format == ReportFormat.JSON || !template.fileFormats().contains(format)) {
            throw new Refusal(400, "INVALID_FORMAT", "This report is generated as "
                    + String.join(" or ", template.fileFormatsOrdered().stream().map(Enum::name).toList()));
        }
        if (parameters.from() != null && parameters.to() != null && parameters.from().isAfter(parameters.to())) {
            throw new Refusal(400, "INVALID_DATE_RANGE", "The range starts after it ends");
        }
        ProjectionMode mode = authorize(actor, replayViewer, template, parameters, requested);
        ReportBuilder.Caller caller = caller(actor, replayViewer, template, mode);
        requireStoredAssessment(template, parameters);
        requireStoredPolicyTarget(template, parameters);
        requireStoredAccessRun(template, parameters);
        requireStoredEntryPolicy(template, parameters);
        // Refused before a run row exists; the run keeps the choice and its names.
        ReportParameters kept = scoped(template, parameters, mode, replayViewer).parameters();
        if (!writer.available()) {
            throw new Refusal(503, "STORE_UNAVAILABLE", "The service has no artefact store mounted");
        }
        Instant now = clock.instant();
        RunRow row = new RunRow(UUID.randomUUID(), template.id(), "QUEUED", mode.name(), format.name(),
                json(kept.asMap()), "{}", null, null, null, actor, now, null, now.plus(settings.retention()));
        runs.insertQueued(row);
        return new Queued(row, mode, caller, kept);
    }

    /** ACI-01 only: an unknown assessment id is refused with its named reason before a run row exists. */
    private void requireStoredAssessment(ReportTemplate template, ReportParameters parameters) {
        if (!template.assessmentParameter()) return;
        boolean stored;
        try {
            stored = data.cutoverImpact().exists(parameters.assessmentId());
        } catch (IllegalStateException e) {
            throw new Refusal(503, "ASSESSMENTS_UNAVAILABLE", "The cutover assessment service is unavailable");
        }
        if (!stored) throw CutoverImpactReportBuilder.notFound();
    }

    /**
     * POL-01 only: an unknown proposal or policy is refused with its named reason before a run row exists. The policy
     * services' own failure is an unavailable source (503), never a missing proposal.
     */
    private void requireStoredPolicyTarget(ReportTemplate template, ReportParameters parameters) {
        if (!template.policyProposalParameters()) return;
        boolean stored;
        try {
            PolicyProposalReportBuilder.Source source = data.policyProposals();
            stored = parameters.proposalMode() ? source.proposalExists(parameters.proposalId())
                    : parameters.policyIds() != null ? parameters.policyIdList().stream().allMatch(source::policyExists)
                    : source.policyExists(parameters.policyId());
        } catch (IllegalStateException e) {
            throw new Refusal(503, "POLICY_UNAVAILABLE", "The policy service is unavailable");
        }
        if (!stored) throw parameters.proposalMode() ? PolicyProposalReportBuilder.proposalNotFound()
                : PolicyProposalReportBuilder.policyNotFound();
    }

    /** SRC-01 only: a given entry policy that is not stored is refused before a run row exists. */
    private void requireStoredEntryPolicy(ReportTemplate template, ReportParameters parameters) {
        if (!template.sourceReachParameters() || parameters.policyId() == null) return;
        boolean stored;
        try {
            stored = data.sourceReach().catalog().stream().anyMatch(p -> p.id().equals(parameters.policyId()));
        } catch (IllegalStateException e) {
            throw new Refusal(503, "POLICY_UNAVAILABLE", "The policy service is unavailable");
        }
        if (!stored) throw SourceReachReportBuilder.notFound();
    }

    /** The stored parameters of a run as a masked session reads them: the source addresses through the report masking. */
    String maskedText(String text) {
        return masker.text(text);
    }

    /** ACC-01 and EXP-01: an unknown run is refused with its named reason before a run row exists. */
    private void requireStoredAccessRun(ReportTemplate template, ReportParameters parameters) {
        if (!template.accessRunParameter()) return;
        boolean ruleQuery = template == ReportTemplate.EXP_01;
        boolean stored;
        try {
            stored = parameters.accessRunId() != null && (ruleQuery ? data.ruleQueries().runExists(parameters.accessRunId())
                    : data.accessPath().runExists(parameters.accessRunId()));
        } catch (IllegalStateException e) {
            throw new Refusal(503, "ACCESS_PATH_UNAVAILABLE", "The access path report is unavailable");
        }
        if (!stored) throw ruleQuery ? ExposureReportBuilder.notFound() : AccessPathReportBuilder.notFound();
    }

    /**
     * One file build; every failure ends the run FAILED with a code (the terminal transition is the audit row). Returns the
     * SHA-256 of the stored file, or null.
     */
    String execute(RunRow row, ReportTemplate template, ReportParameters parameters, ProjectionMode mode, ReportFormat format,
            ReportBuilder.Caller caller) {
        String dataAsOf = "{}";
        try {
            runs.markRunning(row.runId());
            // Checked again: a label removed since the request fails the run with its code.
            Scoped scoped = scoped(template, parameters, mode, caller.replayViewer());
            ReportDocument doc = build(template,
                    new ReportBuilder.Context(template, scoped.parameters(), clock.instant(), row.requestedBy(), caller),
                    scoped.data());
            dataAsOf = ReportJson.dataAsOfJson(doc.dataAsOf());
            ReportDocument projected = masker.project(doc, mode);
            byte[] bytes = renderers.get(format).render(projected);
            var manifest = writer.write(row.runId(), bytes, row.expiresAt());
            if (template.zoneMatrixParameters()) {
                // ZM-28 (PO 2026-12-01, B7): the generate audit row snapshots this column, so it names the stored file and
                // carries the hash of its bytes (the manifest keeps the same hash). Generated name pattern only.
                dataAsOf = ReportJson.withArtefact(dataAsOf, fileName(row, format), manifest.plaintextSha256());
            }
            runs.markSucceeded(row.runId(), manifest, dataAsOf, row.requestedBy());
            return manifest.plaintextSha256();
        } catch (ReportRenderer.TooLarge e) {
            fail(row, "REPORT_TOO_LARGE", dataAsOf);
        } catch (ReportArtefactWriter.StoreUnavailable e) {
            fail(row, "STORE_UNAVAILABLE", dataAsOf);
        } catch (com.securityexpert.nexus.ui2.persistence.artefact.ArtefactStore.QuotaExceededException e) {
            // The store refused the write (and audited it): the run ends with the quota reason, nothing is stored.
            LOG.log(Level.WARNING, "[REPORTS] storing run " + row.runId() + " refused: " + e.getMessage());
            fail(row, "STORE_QUOTA_EXCEEDED", dataAsOf);
        } catch (IOException e) {
            LOG.log(Level.WARNING, "[REPORTS] storing run " + row.runId() + " failed: " + e.getMessage());
            fail(row, "STORE_FAILED", dataAsOf);
        } catch (Refusal e) {
            fail(row, e.code(), dataAsOf);
        } catch (ZoneMatrixService.Refused e) {
            // Codes only (section 8.2): never a zone, block or rule name in the log or the run row.
            fail(row, e.code, dataAsOf);
        } catch (RuntimeException e) {
            LOG.log(Level.WARNING, "[REPORTS] building run " + row.runId() + " failed", e);
            fail(row, "BUILD_FAILED", dataAsOf);
        }
        return null;
    }

    private void fail(RunRow row, String code, String dataAsOf) {
        try {
            runs.markFailed(row.runId(), code, dataAsOf, row.requestedBy());
        } catch (RuntimeException e) {
            LOG.log(Level.SEVERE, "[REPORTS] could not record the failure of run " + row.runId(), e);
        }
    }

    // ---- history and download -------------------------------------------------------------------------------

    /** The run states a report run can be in; the history {@code state} filter accepts exactly these. */
    public static final List<String> RUN_STATES = List.of("QUEUED", "RUNNING", "SUCCEEDED", "FAILED");

    public static final int HISTORY_DEFAULT_LIMIT = 100;
    public static final int HISTORY_MAX_LIMIT = 200;

    /** One history page: its rows, the cursor of the next page (null at the end) and the count of all matching rows. */
    public record HistoryPage(List<RunRow> rows, String nextCursor, long totalMatching) {
    }

    /** History: a session without RAW authority (every replay viewer) sees only MASKED runs. */
    public List<RunRow> history(String actor, boolean replayViewer, int limit) {
        return history(actor, replayViewer, null, null, null, limit).rows();
    }

    /**
     * One page of the history. Visibility (RAW runs only for a session that may see them) and the optional template
     * and state filters are applied inside the store query, so a page is full and {@code totalMatching} counts only
     * rows this caller may see. {@code limit} is clamped to 1..{@value #HISTORY_MAX_LIMIT}; {@code before} is the
     * opaque cursor of a previous page.
     */
    public HistoryPage history(String actor, boolean replayViewer, String templateId, String state, String before,
            int limit) {
        if (templateId != null && ReportTemplate.fromId(templateId).isEmpty()) {
            throw new Refusal(400, "INVALID_TEMPLATE", "Unknown report template");
        }
        if (state != null && !RUN_STATES.contains(state)) {
            throw new Refusal(400, "INVALID_STATE", "State is one of " + String.join(", ", RUN_STATES));
        }
        Instant beforeAt = null;
        UUID beforeId = null;
        if (before != null) {
            try {
                String[] parts = new String(java.util.Base64.getUrlDecoder().decode(before),
                        java.nio.charset.StandardCharsets.UTF_8).split("\\|", -1);
                if (parts.length != 2) throw new IllegalArgumentException("shape");
                beforeAt = Instant.parse(parts[0]);
                beforeId = UUID.fromString(parts[1]);
            } catch (RuntimeException e) {
                throw new Refusal(400, "INVALID_CURSOR", "The paging cursor is not valid");
            }
        }
        int bounded = Math.max(1, Math.min(limit, HISTORY_MAX_LIMIT));
        boolean maskedOnly = !access.mayRaw(actor, replayViewer);
        ReportRunStore.RunQuery query = new ReportRunStore.RunQuery(templateId, state, maskedOnly, beforeAt, beforeId,
                visibleTemplateIds(actor));
        List<RunRow> fetched = runs.search(query, bounded + 1);
        boolean more = fetched.size() > bounded;
        List<RunRow> rows = more ? List.copyOf(fetched.subList(0, bounded)) : List.copyOf(fetched);
        String next = null;
        if (more) {
            RunRow last = rows.get(rows.size() - 1);
            next = java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(
                    (last.requestedAt() + "|" + last.runId()).getBytes(java.nio.charset.StandardCharsets.UTF_8));
        }
        return new HistoryPage(rows, next, runs.count(query));
    }

    public RunRow run(String actor, boolean replayViewer, UUID runId) {
        RunRow r = runs.find(runId).orElseThrow(() -> new Refusal(404, "RUN_NOT_FOUND", "No such report run"));
        if ("RAW".equals(r.projectionMode()) && !access.mayRaw(actor, replayViewer)) {
            // Not even its existence: a RAW run is invisible to a session that may not download it.
            throw new Refusal(404, "RUN_NOT_FOUND", "No such report run");
        }
        if (!visibleTemplateIds(actor).contains(r.templateId())) {
            // Module structure step 2: a run of a template outside the caller's modules is not even listed.
            throw new Refusal(404, "RUN_NOT_FOUND", "No such report run");
        }
        return r;
    }

    /**
     * The templates this actor may see (module structure step 2, OVERWATCH_MODULE_STRUCTURE_CONTRACT.md section 4.4):
     * those whose every domain read it holds, so the template's source modules are all among its entitled modules.
     */
    public java.util.Set<String> visibleTemplateIds(String actor) {
        java.util.Set<String> out = new java.util.TreeSet<>();
        for (ReportTemplate t : ReportTemplate.values()) {
            if (access.missingDomainReads(actor, t).isEmpty()) out.add(t.id());
        }
        return out;
    }

    public boolean downloadable(RunRow r) {
        return "SUCCEEDED".equals(r.state()) && r.artefactId() != null && r.expiresAt() != null
                && r.expiresAt().isAfter(clock.instant());
    }

    /** Authorize, check retention, audit, then open: no byte is read before the audit row is written. */
    public Download download(String actor, boolean replayViewer, UUID runId) {
        RunRow r = runs.find(runId).orElseThrow(() -> new Refusal(404, "RUN_NOT_FOUND", "No such report run"));
        ReportTemplate template = ReportTemplate.fromId(r.templateId())
                .orElseThrow(() -> new Refusal(404, "RUN_NOT_FOUND", "No such report run"));
        if ("RAW".equals(r.projectionMode()) && !access.mayRaw(actor, replayViewer)) {
            throw new Refusal(403, "RAW_VIEW_REFUSED", replayViewer
                    ? "A masked (AIView) session never receives a RAW report"
                    : "A RAW report needs the report_raw_view action");
        }
        List<String> missing = access.missingDomainReads(actor, template);
        if (!missing.isEmpty()) {
            throw new Refusal(403, "DOMAIN_READ_REQUIRED", "This report needs read access to: " + String.join(", ", missing));
        }
        if (template.zoneMatrixParameters() && blocksAppendix(r) && !access.mayBlocksAppendix(actor, replayViewer,
                ProjectionMode.parse(r.projectionMode()).orElse(ProjectionMode.MASKED))) {
            throw ZoneMatrixEvidenceReportBuilder.blocksNotPermitted();
        }
        if (!"SUCCEEDED".equals(r.state()) || r.artefactId() == null) {
            throw new Refusal(409, "RUN_NOT_READY", "The report has no file (state " + r.state() + ")");
        }
        if (!downloadable(r)) throw new Refusal(410, "REPORT_EXPIRED", "The report is past its 30-day retention");
        var location = runs.artefact(r.artefactId())
                .orElseThrow(() -> new Refusal(410, "REPORT_EXPIRED", "The report file was removed by retention"));
        if (store == null) throw new Refusal(503, "STORE_UNAVAILABLE", "The service has no artefact store mounted");
        try {
            runs.auditDownload(r.runId(), actor);
        } catch (RuntimeException e) {
            LOG.log(Level.SEVERE, "[REPORTS] download audit row could not be written; download refused", e);
            throw new Refusal(503, "AUDIT_REFUSED", "The download could not be audited, so it was refused");
        }
        try {
            InputStream stream = store.retrieve(new ArtefactRef(location.recoveryVolumePath()), location.wrappedDataKey(), false);
            ReportFormat format = ReportFormat.parse(r.format()).orElse(ReportFormat.CSV);
            return new Download(r, fileName(r, format), format.contentType(), location.plaintextBytes(), stream);
        } catch (IOException e) {
            throw new Refusal(500, "STORE_FAILED", "The report file could not be read");
        }
    }

    /** Whether a stored ZM-01 run carries the blocks appendix; unreadable parameters count as carrying it (fail closed). */
    static boolean blocksAppendix(RunRow r) {
        try {
            return "true".equals(JSON.readTree(r.parametersJson()).path(ReportParameters.INCLUDE_BLOCKS_APPENDIX).asText());
        } catch (Exception e) {
            return true;
        }
    }

    /** {@code nexus-RPT-01-2026-11-05-masked.pdf}: template, generation day, projection. No identity. */
    static String fileName(RunRow r, ReportFormat format) {
        String day = r.requestedAt().atZone(com.securityexpert.nexus.ui2.platform.JobWindowPolicy.ZONE_ID).toLocalDate().toString();
        return "nexus-" + r.templateId() + "-" + day + "-" + r.projectionMode().toLowerCase(java.util.Locale.ROOT) + "."
                + format.extension();
    }

    /** Marks runs a stopped service left open as FAILED (SERVICE_RESTARTED). */
    public int recoverInterrupted() {
        return runs.failUnfinished("SERVICE_RESTARTED", SYSTEM_ACTOR);
    }

    /** Test seam: replaces the renderer of one format (size-cap and failure tests). */
    ReportService withRenderer(ReportRenderer renderer) {
        renderers.put(renderer.format(), renderer);
        return this;
    }

    public Optional<ReportRenderer> renderer(ReportFormat format) {
        return Optional.ofNullable(renderers.get(format));
    }

    public Instant now() {
        return clock.instant();
    }

    static String json(Object value) {
        try {
            return JSON.writeValueAsString(value);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }
}
