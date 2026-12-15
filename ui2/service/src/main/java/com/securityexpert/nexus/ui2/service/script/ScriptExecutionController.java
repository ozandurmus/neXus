package com.securityexpert.nexus.ui2.service.script;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import jakarta.servlet.http.HttpServletRequest;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import com.fasterxml.jackson.annotation.JsonAlias;
import com.fasterxml.jackson.annotation.JsonProperty;
import com.securityexpert.nexus.ui2.persistence.script.ScriptRecord;
import com.securityexpert.nexus.ui2.persistence.script.ScriptRepository;
import com.securityexpert.nexus.ui2.persistence.script.ScriptRunRecord;
import com.securityexpert.nexus.ui2.persistence.script.ScriptSecretFinding;
import com.securityexpert.nexus.ui2.persistence.script.ScriptVersionRecord;
import com.securityexpert.nexus.ui2.service.privacy.PrivacyMaskingResponseBodyAdvice;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import com.securityexpert.nexus.ui2.service.script.ScriptExecutionService;
import com.securityexpert.nexus.ui2.service.script.ScriptExecutionService.CreateScriptCommand;
import com.securityexpert.nexus.ui2.service.script.ScriptExecutionService.NewVersionCommand;
import com.securityexpert.nexus.ui2.service.script.ScriptExecutionService.Outcome;
import com.securityexpert.nexus.ui2.service.script.ScriptExecutionService.OutputOutcome;
import com.securityexpert.nexus.ui2.service.script.ScriptExecutionService.RunOutcome;
import com.securityexpert.nexus.ui2.service.script.ScriptExecutionService.ScriptDetails;
import com.securityexpert.nexus.ui2.service.script.ScriptExecutionService.UpdateSettingsCommand;
import com.securityexpert.nexus.ui2.persistence.identity.AuthzDecisionRepository;
import com.securityexpert.nexus.ui2.platform.AuthzOutcome;
import com.securityexpert.nexus.ui2.platform.ScriptExecutionJob;
import com.securityexpert.nexus.ui2.service.device.DeviceWorkspaceAffordanceEvaluator;
import com.securityexpert.nexus.ui2.service.script.ScriptSchedule;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;
import com.securityexpert.nexus.ui2.service.security.RbacEvaluator;

/**
 * Operations › Script Execution REST routes, slice 1 ({@code SCRIPT_EXECUTION_CONTRACT.md} sections 3.1, 3.6, 3.7
 * and Amendment 2026-11-18 in {@code PO_DECISION_RECORD_2026_11_18_SCRIPT_EXECUTION_NO_REFUSALS.md}).
 *
 * <p>No route on this controller ever returns a stored script body, {@code artefact_ref}, {@code key_id} or
 * {@code wrapped_data_key} — not even to {@code role:security_admin}. Read routes return metadata only. For the
 * {@code aiview} ({@code role:replay_viewer}) persona, actor fingerprints and egress hostnames/addresses are masked,
 * and every state-changing endpoint refuses the replay viewer as defence in depth.</p>
 */
@RestController
public final class ScriptExecutionController {

    public record CreateScriptRequest(
            @JsonProperty("name") String name,
            @JsonProperty("file_name") @JsonAlias("fileName") String fileName,
            @JsonProperty("kind") String kind,
            @JsonProperty("body") @JsonAlias("content") String body,
            @JsonProperty("content_base64") @JsonAlias({"contentBase64", "body_base64", "bodyBase64"}) String contentBase64,
            @JsonProperty("schedule") String schedule,
            @JsonProperty("enabled") Boolean enabled,
            @JsonProperty("timeout_s") @JsonAlias({"timeout", "timeoutSeconds"}) Integer timeoutSeconds,
            @JsonProperty("egress") List<String> egress,
            @JsonProperty("credential_refs") @JsonAlias("credentialRefs") List<String> credentialRefs,
            @JsonProperty("notify") @JsonAlias("notifyMode") String notifyMode,
            @JsonProperty("run_as") @JsonAlias("runAs") String runAs,
            @JsonProperty("notify_mail_on_failure_only") @JsonAlias("notifyMailOnFailureOnly")
            Boolean notifyMailOnFailureOnly) {

        /** Without the V266 "mail on failure only" option. */
        public CreateScriptRequest(String name, String fileName, String kind, String body, String contentBase64,
                String schedule, Boolean enabled, Integer timeoutSeconds, List<String> egress,
                List<String> credentialRefs, String notifyMode, String runAs) {
            this(name, fileName, kind, body, contentBase64, schedule, enabled, timeoutSeconds, egress, credentialRefs,
                    notifyMode, runAs, null);
        }
    }

    public record NewVersionRequest(
            @JsonProperty("file_name") @JsonAlias("fileName") String fileName,
            @JsonProperty("kind") String kind,
            @JsonProperty("body") @JsonAlias("content") String body,
            @JsonProperty("content_base64") @JsonAlias({"contentBase64", "body_base64", "bodyBase64"}) String contentBase64,
            @JsonProperty("credential_refs") @JsonAlias("credentialRefs") List<String> credentialRefs) {
    }

    public record PatchSettingsRequest(
            @JsonProperty("schedule") String schedule,
            @JsonProperty("clear_schedule") @JsonAlias("clearSchedule") Boolean clearSchedule,
            @JsonProperty("enabled") Boolean enabled,
            @JsonProperty("timeout_s") @JsonAlias({"timeout", "timeoutSeconds"}) Integer timeoutSeconds,
            @JsonProperty("egress") List<String> egress,
            @JsonProperty("credential_refs") @JsonAlias("credentialRefs") List<String> credentialRefs,
            @JsonProperty("notify") @JsonAlias("notifyMode") String notifyMode,
            @JsonProperty("run_as") @JsonAlias("runAs") String runAs,
            @JsonProperty("notify_mail_on_failure_only") @JsonAlias("notifyMailOnFailureOnly")
            Boolean notifyMailOnFailureOnly) {

        /** Without the V266 "mail on failure only" option (left unchanged). */
        public PatchSettingsRequest(String schedule, Boolean clearSchedule, Boolean enabled, Integer timeoutSeconds,
                List<String> egress, List<String> credentialRefs, String notifyMode, String runAs) {
            this(schedule, clearSchedule, enabled, timeoutSeconds, egress, credentialRefs, notifyMode, runAs, null);
        }
    }

    private final ScriptExecutionService service;
    private final TopologyNamePseudonymizer names;
    private final SubnetPreservingIpMasker ipMasker;
    private DeviceWorkspaceAffordanceEvaluator affordances;

    @Autowired
    public ScriptExecutionController(
            ScriptExecutionService service,
            Optional<TopologyNamePseudonymizer> names,
            Optional<SubnetPreservingIpMasker> ipMasker,
            Optional<ActionRegistry> actions,
            Optional<RbacEvaluator> rbac,
            Optional<AuthzDecisionRepository> decisions) {
        this(service, names.orElse(null), ipMasker.orElse(null));
        if (actions.isPresent() && rbac.isPresent() && decisions.isPresent()) {
            this.affordances = new DeviceWorkspaceAffordanceEvaluator(actions.get(), rbac.get(), decisions.get());
        }
    }

    /** Test seam: the affordance evaluator behind {@code can_write} / {@code can_run}. */
    void useAffordances(DeviceWorkspaceAffordanceEvaluator evaluator) {
        this.affordances = evaluator;
    }

    /**
     * {@code can_write} / {@code can_run} / {@code can_read_output} for the caller, from the same RBAC decision the routes
     * use (the screen hides what the caller cannot do; the routes still decide). The replay viewer never writes or runs.
     */
    private Map<String, Boolean> permissions(HttpServletRequest request) {
        Map<String, Boolean> out = new LinkedHashMap<>();
        out.put("can_write", false);
        out.put("can_run", false);
        out.put("can_read_output", false);
        String actor = actor(request);
        if (affordances == null || actor == null || actor.isBlank() || isReplayViewer(request)) {
            return out;
        }
        var permitted = affordances.evaluate(
                List.of(ActionRegistry.SCRIPT_WRITE, ActionRegistry.SCRIPT_RUN, ActionRegistry.SCRIPT_OUTPUT_READ),
                (String) request.getAttribute(GateChainInterceptor.SESSION_ID_ATTRIBUTE), actor, "scripts",
                java.time.Instant.now());
        out.put("can_write", permitted.get(ActionRegistry.SCRIPT_WRITE).outcome() == AuthzOutcome.PERMITTED);
        out.put("can_run", permitted.get(ActionRegistry.SCRIPT_RUN).outcome() == AuthzOutcome.PERMITTED);
        out.put("can_read_output", permitted.get(ActionRegistry.SCRIPT_OUTPUT_READ).outcome() == AuthzOutcome.PERMITTED);
        return out;
    }

    public ScriptExecutionController(
            ScriptExecutionService service,
            TopologyNamePseudonymizer names,
            SubnetPreservingIpMasker ipMasker) {
        this.service = service;
        this.names = names;
        this.ipMasker = ipMasker;
    }

    @GetMapping("/api/v2/scripts")
    public ResponseEntity<Map<String, Object>> list(HttpServletRequest request) {
        boolean masked = isReplayViewer(request);
        Map<String, Boolean> permissions = permissions(request);
        boolean runnerAvailable = service.runnerAvailable();
        List<ScriptDetails> scripts = service.list();
        List<Map<String, Object>> items = new ArrayList<>(scripts.size());
        for (ScriptDetails details : scripts) {
            Map<String, Object> item = toScriptMap(details, false, masked);
            item.put("can_run", permissions.get("can_run"));
            item.put("runner_available", runnerAvailable);
            items.add(item);
        }
        Map<String, Object> response = new LinkedHashMap<>();
        response.put("scripts", items);
        response.put("masked", masked);
        response.putAll(permissions);
        response.put("runner_available", runnerAvailable);
        response.put("run_as_options", ScriptExecutionJob.RUN_AS_ALLOWLIST);
        response.put("schedule_zone", ScriptSchedule.zone().getId());
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(response);
    }

    /**
     * The create form's schedule preview (contract section 3.6): the next five fires, or the closed reason the schedule
     * is refused, from the parser the save path uses. Gated like creating a script ({@code script_write}); the replay
     * viewer is refused as defence in depth. Stores nothing, runs nothing.
     */
    @GetMapping("/api/v2/scripts/schedule-preview")
    public ResponseEntity<Map<String, Object>> schedulePreview(
            @RequestParam(name = "schedule", required = false) String schedule,
            HttpServletRequest request) {
        String actor = actor(request);
        if (actor == null || actor.isBlank()) {
            return error(403, "AUTHENTICATION_REQUIRED", "An authenticated security_admin is required");
        }
        if (isReplayViewer(request)) {
            return error(403, "FORBIDDEN_FOR_VIEWER", "The schedule preview is not permitted for the replay viewer");
        }
        ScriptExecutionService.SchedulePreview preview = service.previewSchedule(schedule);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("valid", preview.valid());
        if (preview.valid()) {
            out.put("next_five_fires", preview.nextFiveFires().stream().map(Instant::toString).toList());
            out.put("timezone", preview.zone());
            if (!preview.hasSchedule()) {
                out.put("message", NO_SCHEDULE_MESSAGE);
            }
        } else {
            out.put("reason", preview.reason());
            out.put("detail", preview.detail());
            out.put("timezone", preview.zone());
        }
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(out);
    }

    /**
     * The Script Execution settings (V338): how many days a run's captured output is kept, the scheduler catch-up window
     * and the timeout a new script starts with. Readable by whoever reads
     * scripts ({@code script_read}); the literal {@code settings} segment wins over {@code /api/v2/scripts/{id}} in Spring's
     * pattern order, and the route table lists it explicitly.
     */
    @GetMapping("/api/v2/scripts/settings")
    public ResponseEntity<Map<String, Object>> getSettings() {
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(settingsMap(service.settings()));
    }

    /**
     * Stores any subset of the three settings ({@code script_write}: security_admin, never the replay viewer or a machine
     * session). A value outside its range, not a whole number or null is refused with a 400 naming the allowed range, a
     * catch-up window above the contract's 3600 s with {@code CATCH_UP_WINDOW_ABOVE_CONTRACT}; a body that names none of
     * the keys is {@code SETTINGS_REQUIRED}; values equal to the stored ones are a no-op 200 that writes no audit row.
     */
    @PutMapping("/api/v2/scripts/settings")
    public ResponseEntity<Map<String, Object>> putSettings(
            @RequestBody(required = false) Map<String, Object> body,
            HttpServletRequest request) {
        ResponseEntity<Map<String, Object>> viewerRefusal = refuseReplayViewerOrAnonymous(request);
        if (viewerRefusal != null) {
            return viewerRefusal;
        }
        if (body == null) {
            return error(400, "BODY_REQUIRED", "Request body is required");
        }
        ScriptExecutionService.SettingsOutcome outcome =
                service.updateExecutionSettings(body, actor(request));
        if (outcome instanceof ScriptExecutionService.SettingsOutcome.Refused refused) {
            return error(refused.status(), refused.code(), refused.message());
        }
        ScriptExecutionService.SettingsOutcome.Stored stored = (ScriptExecutionService.SettingsOutcome.Stored) outcome;
        Map<String, Object> out = settingsMap(stored.view());
        out.put("changed", stored.changed());
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(out);
    }

    private static Map<String, Object> settingsMap(ScriptExecutionService.SettingsView view) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("output_retention_days", view.outputRetentionDays());
        out.put("default_output_retention_days", view.defaultOutputRetentionDays());
        out.put("min_output_retention_days", view.minOutputRetentionDays());
        out.put("max_output_retention_days", view.maxOutputRetentionDays());
        out.put("catch_up_window_seconds", view.catchUpWindowSeconds());
        out.put("default_catch_up_window_seconds", view.defaultCatchUpWindowSeconds());
        out.put("min_catch_up_window_seconds", view.minCatchUpWindowSeconds());
        out.put("max_catch_up_window_seconds", view.maxCatchUpWindowSeconds());
        out.put("default_timeout_seconds", view.defaultTimeoutSeconds());
        out.put("shipped_default_timeout_seconds", view.defaultDefaultTimeoutSeconds());
        out.put("min_default_timeout_seconds", view.minDefaultTimeoutSeconds());
        out.put("max_default_timeout_seconds", view.maxDefaultTimeoutSeconds());
        out.put("stored", view.stored());
        out.put("updated_at", view.updatedAt() == null ? null : view.updatedAt().toString());
        return out;
    }

    static final String NO_SCHEDULE_MESSAGE = "No schedule: the script runs only when started by hand.";

    @GetMapping("/api/v2/scripts/{id}")
    public ResponseEntity<Map<String, Object>> get(@PathVariable("id") String id, HttpServletRequest request) {
        if (!isSafeId(id)) {
            return error(400, "INVALID_SCRIPT_ID", "script_id must be a valid identifier");
        }
        boolean masked = isReplayViewer(request);
        Optional<ScriptDetails> found = service.findById(id);
        if (found.isEmpty()) {
            return error(404, "SCRIPT_NOT_FOUND", "No script with id '" + id + "'");
        }
        Map<String, Object> item = toScriptMap(found.get(), true, masked);
        item.putAll(permissions(request));
        item.put("runner_available", service.runnerAvailable());
        item.put("run_as_options", ScriptExecutionJob.RUN_AS_ALLOWLIST);
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(item);
    }

    @PostMapping("/api/v2/scripts")
    public ResponseEntity<Map<String, Object>> create(
            @RequestBody(required = false) CreateScriptRequest body,
            HttpServletRequest request) {
        ResponseEntity<Map<String, Object>> viewerRefusal = refuseReplayViewerOrAnonymous(request);
        if (viewerRefusal != null) {
            return viewerRefusal;
        }
        if (body == null) {
            return error(400, "BODY_REQUIRED", "Request body is required");
        }
        DecodedBody decoded = decodeBody(body.body(), body.contentBase64());
        if (decoded.error != null) {
            return decoded.error;
        }
        CreateScriptCommand command = new CreateScriptCommand(
                body.name(),
                body.fileName(),
                body.kind(),
                decoded.bytes,
                body.schedule(),
                body.enabled(),
                body.timeoutSeconds(),
                body.egress(),
                body.credentialRefs(),
                body.notifyMode(),
                body.runAs(),
                body.notifyMailOnFailureOnly());
        Outcome outcome = service.create(command, actor(request));
        return toOutcomeResponse(outcome, HttpStatus.CREATED);
    }

    @PostMapping("/api/v2/scripts/{id}/versions")
    public ResponseEntity<Map<String, Object>> addVersion(
            @PathVariable("id") String id,
            @RequestBody(required = false) NewVersionRequest body,
            HttpServletRequest request) {
        ResponseEntity<Map<String, Object>> viewerRefusal = refuseReplayViewerOrAnonymous(request);
        if (viewerRefusal != null) {
            return viewerRefusal;
        }
        if (!isSafeId(id)) {
            return error(400, "INVALID_SCRIPT_ID", "script_id must be a valid identifier");
        }
        if (body == null) {
            return error(400, "BODY_REQUIRED", "Request body is required");
        }
        DecodedBody decoded = decodeBody(body.body(), body.contentBase64());
        if (decoded.error != null) {
            return decoded.error;
        }
        NewVersionCommand command = new NewVersionCommand(
                body.fileName(),
                body.kind(),
                decoded.bytes,
                body.credentialRefs());
        Outcome outcome = service.addVersion(id, command, actor(request));
        return toOutcomeResponse(outcome, HttpStatus.CREATED);
    }

    @PatchMapping("/api/v2/scripts/{id}")
    public ResponseEntity<Map<String, Object>> updateSettings(
            @PathVariable("id") String id,
            @RequestBody(required = false) PatchSettingsRequest body,
            HttpServletRequest request) {
        ResponseEntity<Map<String, Object>> viewerRefusal = refuseReplayViewerOrAnonymous(request);
        if (viewerRefusal != null) {
            return viewerRefusal;
        }
        if (!isSafeId(id)) {
            return error(400, "INVALID_SCRIPT_ID", "script_id must be a valid identifier");
        }
        if (body == null) {
            return error(400, "BODY_REQUIRED", "Request body is required");
        }
        boolean clearSchedule = Boolean.TRUE.equals(body.clearSchedule())
                || (body.schedule() != null && body.schedule().isBlank());
        UpdateSettingsCommand command = new UpdateSettingsCommand(
                Optional.ofNullable(body.schedule()),
                clearSchedule,
                Optional.ofNullable(body.enabled()),
                Optional.ofNullable(body.timeoutSeconds()),
                Optional.ofNullable(body.egress()),
                Optional.ofNullable(body.credentialRefs()),
                Optional.ofNullable(body.notifyMode()),
                Optional.ofNullable(body.runAs()),
                Optional.ofNullable(body.notifyMailOnFailureOnly()));
        Outcome outcome = service.updateSettings(id, command, actor(request));
        return toOutcomeResponse(outcome, HttpStatus.OK);
    }

    @PostMapping("/api/v2/scripts/{id}/enable")
    public ResponseEntity<Map<String, Object>> enable(@PathVariable("id") String id, HttpServletRequest request) {
        return setEnabled(id, true, request);
    }

    @PostMapping("/api/v2/scripts/{id}/disable")
    public ResponseEntity<Map<String, Object>> disable(@PathVariable("id") String id, HttpServletRequest request) {
        return setEnabled(id, false, request);
    }

    @PostMapping("/api/v2/scripts/{id}/run")
    public ResponseEntity<Map<String, Object>> runNow(@PathVariable("id") String id, HttpServletRequest request) {
        ResponseEntity<Map<String, Object>> viewerRefusal = refuseReplayViewerOrAnonymous(request);
        if (viewerRefusal != null) {
            return viewerRefusal;
        }
        if (!isSafeId(id)) {
            return error(400, "INVALID_SCRIPT_ID", "script_id must be a valid identifier");
        }
        RunOutcome outcome = service.runNow(id, actor(request));
        return switch (outcome) {
            case RunOutcome.RunSubmitted submitted -> ResponseEntity.status(HttpStatus.ACCEPTED)
                    .cacheControl(CacheControl.noStore())
                    .contentType(MediaType.APPLICATION_JSON)
                    .body(toRunMap(submitted.run(), false, false));
            case RunOutcome.Refused refused -> error(refused.status(), refused.code(), refused.message());
        };
    }

    @GetMapping("/api/v2/scripts/{id}/runs")
    public ResponseEntity<Map<String, Object>> listRuns(@PathVariable("id") String id, HttpServletRequest request) {
        if (!isSafeId(id)) {
            return error(400, "INVALID_SCRIPT_ID", "script_id must be a valid identifier");
        }
        boolean masked = isReplayViewer(request);
        if (service.findById(id).isEmpty()) {
            return error(404, "SCRIPT_NOT_FOUND", "No script with id '" + id + "'");
        }
        int limit = RUNS_DEFAULT_LIMIT;
        String rawLimit = request.getParameter("limit");
        if (rawLimit != null) {
            if (!rawLimit.matches("[0-9]{1,4}")) {
                return error(400, "INVALID_LIMIT", RUNS_LIMIT_REFUSAL);
            }
            limit = Integer.parseInt(rawLimit);
            if (limit < 1 || limit > RUNS_MAX_LIMIT) {
                return error(400, "INVALID_LIMIT", RUNS_LIMIT_REFUSAL);
            }
        }
        // One row more than asked for says whether older runs exist; that extra row is never sent.
        List<ScriptRunRecord> runs = service.listRuns(id, limit + 1);
        boolean truncated = runs.size() > limit;
        List<Map<String, Object>> items = new ArrayList<>(Math.min(runs.size(), limit));
        for (ScriptRunRecord r : runs.subList(0, Math.min(runs.size(), limit))) {
            items.add(toRunMap(r, masked, false));
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("script_id", id);
        out.put("runs", items);
        out.put("limit", limit);
        out.put("truncated", truncated);
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(out);
    }

    /** The run history's default cut; the largest accepted cut is one below the service's 500-row ceiling (one probe row). */
    static final int RUNS_DEFAULT_LIMIT = 100;
    static final int RUNS_MAX_LIMIT = 499;
    static final String RUNS_LIMIT_REFUSAL = "limit must be a whole number from 1 to " + RUNS_MAX_LIMIT;

    @GetMapping("/api/v2/scripts/runs/{runId}")
    public ResponseEntity<Map<String, Object>> getRun(@PathVariable("runId") String runId, HttpServletRequest request) {
        if (!isSafeId(runId)) {
            return error(400, "INVALID_RUN_ID", "run_id must be a valid identifier");
        }
        boolean masked = isReplayViewer(request);
        Optional<ScriptRunRecord> found = service.findRun(runId);
        if (found.isEmpty()) {
            return error(404, "SCRIPT_RUN_NOT_FOUND", "No script run with id '" + runId + "'");
        }
        ScriptRunRecord run = found.get();
        boolean canReadOutput = canReadOutputForRun(request, masked);
        // Counted before this request writes its own audit row: "audit rows that existed before this read".
        Optional<ScriptRepository.OutputAuditReads> auditReads =
                canReadOutput ? service.outputAuditReads(run.jobId()) : Optional.empty();
        // An output older than the retention is never served as output_tail, and its read is not audited (no bytes).
        boolean tailAllowed = canReadOutput && !service.outputExpired(run);
        if (tailAllowed && run.outputTail().isPresent()) {
            if (!service.auditOutputRead(run.jobId(), actor(request))) {
                return error(500, "SCRIPT_OUTPUT_AUDIT_FAILED", "Could not record the output read audit row");
            }
        }
        Map<String, Object> body = toRunMap(run, masked, tailAllowed);
        if (canReadOutput) {
            // Only for a caller that may read output; the replay viewer's answer never carries the key. A count that
            // could not be read is null (UNKNOWN), never 0.
            body.put("output_audit_reads", auditReads.map(a -> {
                Map<String, Object> m = new LinkedHashMap<>();
                m.put("count", a.count());
                m.put("last_at", a.count() == 0 ? null : a.lastAt().map(Instant::toString).orElse(null));
                return m;
            }).orElse(null));
        }
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(body);
    }

    @GetMapping("/api/v2/scripts/runs/{runId}/output")
    public ResponseEntity<?> downloadRunOutput(@PathVariable("runId") String runId, HttpServletRequest request) {
        if (!isSafeId(runId)) {
            return error(400, "INVALID_RUN_ID", "run_id must be a valid identifier");
        }
        String actor = actor(request);
        if (actor == null || actor.isBlank()) {
            return error(403, "AUTHENTICATION_REQUIRED", "An authenticated session is required");
        }
        boolean masked = isReplayViewer(request);
        if (masked) {
            return error(403, "FORBIDDEN_FOR_VIEWER", "Script output download is not permitted for the replay viewer");
        }
        OutputOutcome outcome = service.downloadRunOutput(runId, actor);
        return switch (outcome) {
            case OutputOutcome.OutputReady ready -> {
                String text = new String(ready.plaintextBytes(), StandardCharsets.UTF_8);
                yield ResponseEntity.ok()
                        .cacheControl(CacheControl.noStore())
                        .contentType(MediaType.TEXT_PLAIN)
                        .body(text);
            }
            case OutputOutcome.Refused refused -> error(refused.status(), refused.code(), refused.message());
        };
    }

    private ResponseEntity<Map<String, Object>> setEnabled(String id, boolean enabled, HttpServletRequest request) {
        ResponseEntity<Map<String, Object>> viewerRefusal = refuseReplayViewerOrAnonymous(request);
        if (viewerRefusal != null) {
            return viewerRefusal;
        }
        if (!isSafeId(id)) {
            return error(400, "INVALID_SCRIPT_ID", "script_id must be a valid identifier");
        }
        Outcome outcome = service.setEnabled(id, enabled, actor(request));
        return toOutcomeResponse(outcome, HttpStatus.OK);
    }

    private ResponseEntity<Map<String, Object>> toOutcomeResponse(Outcome outcome, HttpStatus okStatus) {
        return switch (outcome) {
            case Outcome.Ok ok -> ResponseEntity.status(okStatus)
                    .cacheControl(CacheControl.noStore())
                    .contentType(MediaType.APPLICATION_JSON)
                    .body(toScriptMap(ok.details(), true, false));
            case Outcome.Refused refused -> error(refused.status(), refused.code(), refused.message());
        };
    }

    private record DecodedBody(byte[] bytes, ResponseEntity<Map<String, Object>> error) {
    }

    private static DecodedBody decodeBody(String plainBody, String base64Body) {
        if (base64Body != null && !base64Body.isBlank()) {
            try {
                return new DecodedBody(Base64.getDecoder().decode(base64Body.strip()), null);
            } catch (IllegalArgumentException e) {
                return new DecodedBody(null, error(400, "INVALID_BASE64", "content_base64 is not valid Base64"));
            }
        }
        if (plainBody != null) {
            return new DecodedBody(plainBody.getBytes(StandardCharsets.UTF_8), null);
        }
        return new DecodedBody(new byte[0], null);
    }

    private Map<String, Object> toScriptMap(ScriptDetails details, boolean includeVersions, boolean masked) {
        ScriptRecord s = details.script();
        List<ScriptVersionRecord> versions = details.versions();
        ScriptVersionRecord current = versions.stream()
                .filter(v -> v.version() == s.currentVersion())
                .findFirst()
                .orElse(versions.isEmpty() ? null : versions.get(0));

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("script_id", s.scriptId());
        out.put("name", s.name());
        out.put("kind", s.kind());
        out.put("current_version", s.currentVersion());
        out.put("sha256", current == null ? null : current.sha256());
        out.put("size_bytes", current == null ? 0L : current.sizeBytes());
        out.put("secret_findings", toSecretFindingsMap(current == null ? List.of() : current.secretFindings()));
        // PO 2026-12-15 (Mythos M-01): whether the current version carries a user name or password in clear text, and which
        // pattern kinds matched (closed words, never a value). The editor and the list show a warning from this.
        List<ScriptSecretFinding> currentFindings = current == null ? List.of() : current.secretFindings();
        out.put("contains_credentials", ScriptCredentialPatterns.containsCredentials(currentFindings));
        out.put("credential_pattern_kinds", ScriptCredentialPatterns.kindsOf(currentFindings));
        out.put("enabled", s.enabled());
        out.put("schedule", s.schedule().orElse(null));
        out.put("next_five_fires", details.nextFiveFires().stream().map(Instant::toString).toList());
        out.put("timeout_s", s.timeoutSeconds());
        out.put("egress", masked ? maskEgressList(s.egress()) : s.egress());
        out.put("egress_device_targets", s.egressDeviceTargets());
        out.put("credential_refs", s.credentialRefs());
        out.put("notify", s.notifyMode());
        out.put("notify_mail_on_failure_only", s.notifyMailOnFailureOnly());
        out.put("run_as", maskRunAs(s.runAs(), masked));
        out.put("created_by_actor_fingerprint", maskActor(s.createdByActorFingerprint(), masked));
        out.put("created_at", s.createdAt().toString());
        out.put("updated_at", s.updatedAt().toString());
        out.put("warnings", details.warnings());
        // Outcome token and finish time of the latest FINISHED run only; null/null when none finished (never invented).
        Optional<ScriptRunRecord> lastRun = service.lastFinishedRun(s.scriptId());
        out.put("last_run_outcome", lastRun.flatMap(ScriptRunRecord::outcome).orElse(null));
        out.put("last_run_at", lastRun.flatMap(ScriptRunRecord::finishedAt).map(Instant::toString).orElse(null));
        if (includeVersions) {
            List<Map<String, Object>> versionList = new ArrayList<>(versions.size());
            for (ScriptVersionRecord v : versions) {
                Map<String, Object> vm = new LinkedHashMap<>();
                vm.put("version", v.version());
                vm.put("sha256", v.sha256());
                vm.put("size_bytes", v.sizeBytes());
                vm.put("secret_findings", toSecretFindingsMap(v.secretFindings()));
                vm.put("credential_refs", v.credentialRefs());
                vm.put("egress_device_targets", v.egressDeviceTargets());
                vm.put("created_by", maskActor(v.createdBy(), masked));
                vm.put("created_at", v.createdAt().toString());
                versionList.add(vm);
            }
            out.put("versions", versionList);
        }
        return out;
    }

    private boolean canReadOutputForRun(HttpServletRequest request, boolean masked) {
        if (masked || affordances == null) {
            return false;
        }
        String actor = actor(request);
        if (actor == null || actor.isBlank()) {
            return false;
        }
        return Boolean.TRUE.equals(permissions(request).get("can_read_output"));
    }

    private Map<String, Object> toRunMap(ScriptRunRecord r, boolean masked, boolean includeOutputTail) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("job_id", r.jobId());
        out.put("run_id", r.jobId());
        out.put("script_id", r.scriptId());
        out.put("version", r.version());
        out.put("state", r.state());
        out.put("outcome", r.outcome().orElse(null));
        out.put("trigger_kind", r.triggerKind());
        out.put("scheduled_slot", r.scheduledSlot().map(Instant::toString).orElse(null));
        out.put("run_as", maskRunAs(r.runAs(), masked));
        out.put("requested_by", maskActor(r.requestedBy(), masked));
        out.put("requested_at", r.requestedAt().toString());
        out.put("started_at", r.startedAt().map(Instant::toString).orElse(null));
        out.put("finished_at", r.finishedAt().map(Instant::toString).orElse(null));
        out.put("duration_ms", r.durationMs().orElse(null));
        out.put("exit_code", r.exitCode().orElse(null));
        out.put("stdout_bytes", r.stdoutBytes());
        out.put("stderr_bytes", r.stderrBytes());
        out.put("stdout_truncated", r.stdoutTruncated());
        out.put("stderr_truncated", r.stderrTruncated());
        out.put("has_output", r.outputArtefactRef().isPresent());
        out.put("output_sha256", r.outputSha256().orElse(null));
        out.put("output_size_bytes", r.outputSizeBytes().orElse(null));
        String tail = (!masked && includeOutputTail) ? r.outputTail().orElse(null) : null;
        out.put("output_tail", tail);
        // True once the run finished before the stored output retention (default 30 days; PO 2026-11-30, B2): neither the tail nor the full output is
        // served for it, whether or not the pruner has cleared them yet. A run without a finish time reads false (unknown).
        out.put("output_expired", service.outputExpired(r));
        out.put("egress", masked ? maskEgressList(r.egressDeclared()) : r.egressDeclared());
        out.put("egress_device_targets", r.egressDeviceTargets());
        out.put("credential_refs_used", r.credentialRefsUsed());
        out.put("failure_reason", maskFailureReason(r.failureReason().orElse(null), masked));
        out.put("notification", r.notification().map(n -> {
            Map<String, Object> nm = new LinkedHashMap<>();
            nm.put("syslog", n.syslog());
            nm.put("syslog_code", n.syslogCode().orElse(null));
            nm.put("smtp", n.smtp());
            nm.put("smtp_code", n.smtpCode().orElse(null));
            nm.put("notified_at", n.notifiedAt().toString());
            return nm;
        }).orElse(null));
        return out;
    }

    private static Map<String, Object> toSecretFindingsMap(List<ScriptSecretFinding> findings) {
        List<ScriptSecretFinding> list = findings == null ? List.of() : findings;
        List<Integer> lineNumbers = list.stream().map(ScriptSecretFinding::line).distinct().sorted().toList();
        List<Map<String, Object>> items = new ArrayList<>(list.size());
        for (ScriptSecretFinding f : list) {
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("line", f.line());
            item.put("pattern_class", f.patternClass());
            items.add(item);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", list.size());
        out.put("line_numbers", lineNumbers);
        out.put("findings", items);
        return out;
    }

    private String maskActor(String actor, boolean masked) {
        if (!masked || actor == null || actor.isBlank()) {
            return actor;
        }
        if (actor.startsWith("system:") || actor.startsWith("migration:")) {
            return actor;
        }
        return names != null ? names.identityTokens().user(actor.strip()) : "USR-MASKED";
    }

    private String maskRunAs(String runAs, boolean masked) {
        if (!masked || runAs == null || runAs.isBlank() || runAs.startsWith("role:")) {
            return runAs;
        }
        return maskActor(runAs, true);
    }

    private List<String> maskEgressList(List<String> egress) {
        if (egress == null || egress.isEmpty()) {
            return List.of();
        }
        List<String> out = new ArrayList<>(egress.size());
        for (String item : egress) {
            int colon = item.lastIndexOf(':');
            if (colon <= 0) {
                // No port: the whole entry is the host. A stored entry always has one, but an entry without it must
                // not carry a hostname through (script oracle 2026-11-29).
                out.add(maskEgressHost(item));
                continue;
            }
            out.add(maskEgressHost(item.substring(0, colon)) + ":" + item.substring(colon + 1));
        }
        return List.copyOf(out);
    }

    private String maskEgressHost(String host) {
        String maskedHost = ipMasker != null ? ipMasker.maskText(host) : "192.0.2.1";
        if (maskedHost.equals(host) && names != null) {
            maskedHost = names.maskDomainName(host);
        }
        return maskedHost;
    }

    /** Text an aiview caller sees in place of a failure reason that is not a closed machine token. */
    static final String WITHHELD = "Withheld in AIView";

    /**
     * A closed machine token such as {@code TIMED_OUT}, {@code START_REFUSED:SCRIPT_RUN_NOT_FOUND} or
     * {@code EXECUTION_ERROR:IOException}, optionally joined by {@code "; "} (the runner reports tokens; the stored value is
     * text from another process).
     */
    private static final java.util.regex.Pattern FAILURE_TOKEN =
            java.util.regex.Pattern.compile("[A-Z][A-Z0-9_]{0,63}(?::[A-Za-z0-9_]{1,64})?(?:; [A-Z][A-Z0-9_]{0,63}(?::[A-Za-z0-9_]{1,64})?){0,3}");

    /**
     * The run's failure reason is stored text from the runner process, scrubbed of credential values only. The aiview
     * persona sees it only when it is a closed machine token; any other text (it may name a host the estate does not
     * know) is withheld, never masked by guesswork. The ordinary answer is unchanged.
     */
    private static String maskFailureReason(String reason, boolean masked) {
        if (!masked || reason == null || reason.isBlank() || FAILURE_TOKEN.matcher(reason).matches()) {
            return reason;
        }
        return WITHHELD;
    }

    private static ResponseEntity<Map<String, Object>> refuseReplayViewerOrAnonymous(HttpServletRequest request) {
        String actor = actor(request);
        if (actor == null || actor.isBlank()) {
            return error(403, "AUTHENTICATION_REQUIRED", "An authenticated security_admin is required");
        }
        if (isReplayViewer(request)) {
            return error(403, "FORBIDDEN_FOR_VIEWER", "Script mutations are not permitted for the replay viewer");
        }
        return null;
    }

    private static boolean isReplayViewer(HttpServletRequest request) {
        return request != null && PrivacyMaskingResponseBodyAdvice.isReplayViewer(request);
    }

    private static String actor(HttpServletRequest request) {
        return request == null ? null : (String) request.getAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE);
    }

    private static boolean isSafeId(String id) {
        return id != null && !id.isBlank() && id.length() <= 128 && id.matches("[A-Za-z0-9._:-]+");
    }

    private static ResponseEntity<Map<String, Object>> error(int status, String code, String message) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("error", code);
        body.put("code", code);
        body.put("reason", message);
        body.put("message", message);
        return ResponseEntity.status(HttpStatus.valueOf(status))
                .cacheControl(CacheControl.noStore())
                .contentType(MediaType.APPLICATION_JSON)
                .body(body);
    }
}
