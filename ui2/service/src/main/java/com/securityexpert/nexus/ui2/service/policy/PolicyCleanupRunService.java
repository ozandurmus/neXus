package com.securityexpert.nexus.ui2.service.policy;

import java.lang.ref.WeakReference;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Supplier;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyCleanupRunRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyCleanupRunRepository.Run;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyCleanupRunRepository.RunRow;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyCleanupRunRepository.StepRow;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyProposalRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyProposalRepository.ItemRow;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyProposalRepository.ObservedItem;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyProposalRepository.Proposal;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.PolicyObject;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Section;
import com.securityexpert.nexus.ui2.service.policy.PolicyProposalService.Answer;
import com.securityexpert.nexus.ui2.service.policy.PolicyProposalService.Refusal;

/**
 * The Policy Insights cleanup runs (design POLICY_INSIGHTS_CLEANUP_WORKFLOWS_DESIGN_2026_12_18.md sections 3 and 16 step 7):
 * Scope, Selection, Action, Report, observation, the stage gate and the final report, for Flow 1 (unused rules: disable, wait,
 * delete), Flow 7 (long-disabled rules: one delete stage), Flow 6 (timed rules: expired disable, wait, delete) and Flow 2
 * (shadowed rules: delete, disable then delete, or move above) of section 16 step 8, and Flow 3 (consolidation, Lifecycle B:
 * write the merged rule above the members, watch their hits, disable them, watch again, delete them; section 6.7 and step 9).
 * Every stage is approved as an ordinary change proposal; the run
 * links the proposals and the report digests. The two object flows (step 10: unused and duplicate objects) keep the same run and
 * run over one object scope instead of one package ({@link PolicyCleanupObjectFlows}). <b>W0: nothing here contacts a device</b>: an administrator applies each plan by
 * hand and a later policy collection verifies it. Candidates come from the insights the screen already shows. The two
 * log-backed flows of step 11 (Flow 5 member removal, Flow 9b catch-all narrowing) are in {@link PolicyCleanupLogFlows}.
 */
public class PolicyCleanupRunService {
    public static final String FLOW_UNUSED = "UNUSED";
    public static final String FLOW_LONG_DISABLED = "LONG_DISABLED";
    public static final String FLOW_TIMED = "TIMED";
    public static final String FLOW_SHADOWED = "SHADOWED";
    public static final String FLOW_CONSOLIDATION = "CONSOLIDATION";
    private static final List<String> FLOWS = List.of(FLOW_UNUSED, FLOW_LONG_DISABLED, FLOW_TIMED, FLOW_SHADOWED,
            FLOW_CONSOLIDATION, PolicyCleanupObjectFlows.UNUSED_OBJECTS, PolicyCleanupObjectFlows.DUPLICATE_OBJECTS,
            PolicyCleanupLogFlows.LOG_FINDINGS, PolicyCleanupLogFlows.NARROWING);
    public static final String OBSERVE_ACTOR = "system:policy-cleanup-observer";
    public static final String W0_STATEMENT = "Overwatch has not changed any firewall or management server. The administrator "
            + "applies this plan; Overwatch verifies it from the next complete policy collection.";
    static final int MAX_THRESHOLD_DAYS = 3650;

    private static final String DISABLE = "DISABLE_RULE", DELETE = "DELETE_RULE", KEEP = "KEEP_WITH_REASON", MOVE = "REORDER_RULE",
            MERGE = "MERGE_RULES";
    private static final String REDUNDANT = "REDUNDANT", CONFLICT = "CONFLICT", PARTIAL = "PARTIAL";
    static final String SHADOWED_BUT_HIT = PolicyCleanupGate.SHADOWED_BUT_HIT;
    static final int MAX_COVERING = 10;
    static final int MAX_EXPIRING_HORIZON_DAYS = 90;
    private static final int NO_THRESHOLD = 1;
    /** Candidates of one page when the request names no size, and the most one page holds. */
    static final int PAGE_SIZE = 100, MAX_PAGE_SIZE = 200;
    static final int MAX_FILTER_TEXT = 200;
    private static final Duration CANDIDATE_CACHE_AGE = Duration.ofMinutes(5);
    private static final int CANDIDATE_CACHE_ENTRIES = 4;
    private static final String OLD_LAST_HIT = "old", NO_LAST_HIT = "none";
    /** A warning word of an Unused candidate: zero hits and no last-hit date, never pre-selected (PO 2026-12-23). */
    private static final String NO_HIT_RECORDED = "NO_HIT_RECORDED";
    private static final String RECENTLY_ADDED_OR_CHANGED = "RECENTLY_ADDED_OR_CHANGED", CHANGE_HISTORY_UNREADABLE = "CHANGE_HISTORY_UNREADABLE";
    private static final String SEEN_IN_LOGS = "SEEN_IN_LOGS", NOT_SEEN_IN_LOGS = "NOT_SEEN_IN_LOGS", LOGS_UNKNOWN = "LOGS_UNKNOWN";
    private static final org.slf4j.Logger LOG = org.slf4j.LoggerFactory.getLogger(PolicyCleanupRunService.class);
    private static final ObjectMapper JSON = new ObjectMapper();

    /** The stored evidence a run reads; no device is behind any of these. */
    interface Evidence {
        Optional<PolicySnapshot> find(String policyId);

        PolicyInsights.Report insights(PolicySnapshot snapshot, int days);

        /** Rule id to SEEN_IN_LOGS, NOT_SEEN_IN_LOGS or LOGS_UNKNOWN; a rule that is missing is unknown. */
        Map<String, String> logWords(String policyId, List<String> ruleIds);

        int unusedDays();

        /** The installation's expiring horizon in days (1 to 90): the default scope of a timed-rule run. */
        int expiringHorizonDays();

        /** Rule id to what the usage ledger holds of it; a rule that is missing is unknown. */
        default Map<String, PolicyCleanupGate.Traffic> traffic(String policyId, List<String> ruleIds) {
            return Map.of();
        }

        /** The object scopes a run can be started on from this package; empty when its object inventory is not readable. */
        default List<PolicyCleanupObjects.ScopeRef> objectScopes(PolicySnapshot snapshot) {
            return List.of();
        }

        /** The current evidence of one object scope; empty when it cannot be read. */
        default Optional<PolicyCleanupObjects.Scope> objectScope(String vendor, String sourceId, String containerId) {
            return Optional.empty();
        }
    }

    /**
     * One page of the candidate list: where it starts, how many, a text filter on rule number and name, and the two-way filter of
     * an unused run ({@code old} last hit or {@code none} recorded). {@code numberOnly} is set for a masked view, so a filter
     * cannot be used to guess a masked name. {@code preselected} asks for every pre-selected candidate as well.
     */
    public record Page(int offset, int limit, String text, String lastHit, boolean preselected, boolean numberOnly) {
        /** Null when the request names none of the page parameters; a refusal when one is not valid. */
        public static Requested of(String offset, String limit, String text, String lastHit, String preselected, boolean masked) {
            if (offset == null && limit == null && text == null && lastHit == null && preselected == null) {
                return new Requested(null, null);
            }
            Integer from = wholeNumber(offset, 0), size = wholeNumber(limit, PAGE_SIZE);
            String filter = text == null ? "" : text.strip();
            String recorded = lastHit == null || lastHit.isBlank() ? null : lastHit;
            if (from == null || size == null || size < 1 || filter.length() > MAX_FILTER_TEXT
                    || recorded != null && !OLD_LAST_HIT.equals(recorded) && !NO_LAST_HIT.equals(recorded)) {
                return new Requested(null, new Refusal(400, "CLEANUP_PAGE_INVALID", "The page is offset 0 or more, limit 1 to "
                        + MAX_PAGE_SIZE + ", a filter of at most " + MAX_FILTER_TEXT + " characters and lastHit old or none."));
            }
            return new Requested(new Page(from, Math.min(size, MAX_PAGE_SIZE), filter, recorded,
                    "true".equals(preselected), masked), null);
        }

        private static Integer wholeNumber(String value, int fallback) {
            if (value == null) return fallback;
            try {
                int parsed = Integer.parseInt(value);
                return parsed < 0 ? null : parsed;
            } catch (NumberFormatException notANumber) {
                return null;
            }
        }
    }

    public record Requested(Page page, Refusal refusal) {
    }

    /** One report link of the chain, as the report service produced it. */
    public record ReportRef(String reportRunId, String sha256, Instant generatedAt, Instant expiresAt) {
    }

    /** What the report of one stage renders: a queue report (stage 0) or one proposal. */
    public record ReportTarget(int stage, boolean finalReport, String policyId, String proposalId, String findingQueue,
            Integer unusedDays) {
    }

    final PolicyCleanupRunRepository runs;
    private final PolicyProposalService proposals;
    final PolicyProposalRepository ledger;
    final Evidence evidence;
    private final Supplier<PolicyScheduleSettingsService.Cleanup> settings;
    final Clock clock;
    private final Map<String, Object> locks = new ConcurrentHashMap<>();
    private final Map<String, CachedCandidates> candidateCache = new LinkedHashMap<>(8, 0.75f, true);
    private final PolicyCleanupObjectFlows objects;
    private final PolicyCleanupLogFlows logs;
    private boolean narrowingAllowed;
    private boolean uploadedLogAllowed;
    private PolicyCleanupUploadedLog.Store uploadedChoices;

    PolicyCleanupRunService(PolicyCleanupRunRepository runs, PolicyProposalService proposals, PolicyProposalRepository ledger,
            Evidence evidence, Supplier<PolicyScheduleSettingsService.Cleanup> settings, Clock clock) {
        this.runs = runs;
        this.proposals = proposals;
        this.ledger = ledger;
        this.evidence = evidence;
        this.settings = settings;
        this.clock = clock;
        this.objects = new PolicyCleanupObjectFlows(runs, ledger, evidence, clock);
        this.logs = new PolicyCleanupLogFlows(this);
    }

    /** Set from the installation property once the usage ledger is validated in the real environment (D8, Q31). */
    void allowNarrowing(boolean allowed) {
        this.narrowingAllowed = allowed;
    }

    /** The separate switch of narrowing from an uploaded log (on unless the installation turns it off), and where its choice is kept. */
    void uploadedLogNarrowing(boolean allowed, PolicyCleanupUploadedLog.Store store) {
        this.uploadedLogAllowed = allowed;
        this.uploadedChoices = store;
    }

    boolean uploadedLogNarrowing() {
        return uploadedLogAllowed;
    }

    static Answer uploadedLogOff() {
        return fail(409, "UPLOADED_LOG_NARROWING_OFF", "Narrowing from an uploaded log is switched off.");
    }

    // ---------------------------------------------------------------- reads

    public Answer list(String policyId) {
        if (!validId(policyId)) return fail(400, "CLEANUP_POLICY_INVALID", "The policy id is not valid.");
        // The object runs of the package's domain or device groups are listed with it: several packages share a scope.
        List<PolicyCleanupObjects.ScopeRef> scopes = evidence.find(policyId).map(evidence::objectScopes).orElse(List.of());
        List<RunRow> stored = new ArrayList<>(runs.list(policyId));
        for (PolicyCleanupObjects.ScopeRef scope : scopes) stored.addAll(runs.list(scope.scopeId()));
        List<Object> rows = new ArrayList<>();
        stored.stream().sorted(Comparator.comparing(RunRow::createdAt).reversed()).limit(PolicyCleanupRunRepository.MAX_LIST)
                .forEach(row -> rows.add(headerView(row)));
        PolicyScheduleSettingsService.Cleanup cleanup = settings.get();
        Map<String, Object> defaults = new LinkedHashMap<>();
        defaults.put("unusedThresholdDays", defaultUnusedThreshold());
        defaults.put("minimumUnusedDays", PolicyInsights.UNUSED_MINIMUM_DAYS);
        defaults.put("waitDays", cleanup.waitDays());
        defaults.put("disabledCleanupEnabled", cleanup.disabledEnabled());
        defaults.put("disabledCleanupDays", cleanup.disabledDays());
        defaults.put("expiringHorizonDays", evidence.expiringHorizonDays());
        defaults.put("narrowingAvailable", narrowingAllowed);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("cleanupRuns", rows);
        body.put("objectScopes", scopes.stream().map(scope -> {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("scopeRef", scope.containerId());
            row.put("scopeKind", scope.kind());
            row.put("scopeName", scope.name());
            row.put("vendor", scope.vendor());
            return row;
        }).toList());
        body.put("cleanupRunDefaults", defaults);
        body.put("cleanupRunsNote", rows.size() >= PolicyCleanupRunRepository.MAX_LIST
                ? "Newest " + PolicyCleanupRunRepository.MAX_LIST + " cleanup runs of this policy; older ones are not listed."
                : "All stored cleanup runs of this policy.");
        return ok(body);
    }

    public Answer get(String runId) {
        return get(runId, null);
    }

    /**
     * The run, with one page of its candidates when {@code page} is given. Without a page the answer keeps its first form: the
     * first {@link PolicyProposalService#MAX_ITEMS} candidates. A run without a candidate list ignores the page.
     */
    public Answer get(String runId, Page page) {
        Optional<Run> found = load(runId);
        if (found.isEmpty()) return notFound();
        return ok(wrap(detail(found.get(), page)));
    }

    // --------------------------------------------------------------- writes

    /** A new OPEN run: the scope (policy, flow, threshold, waiting days) and what was eligible and excluded at that collection. */
    public Answer create(String actor, String policyId, Map<String, Object> body) {
        if (!validId(policyId)) return fail(400, "CLEANUP_POLICY_INVALID", "The policy id is not valid.");
        Object flowValue = body == null ? null : body.get("flow");
        if (!(flowValue instanceof String flow) || !FLOWS.contains(flow)) {
            return fail(400, "CLEANUP_FLOW_INVALID", "The flow is UNUSED, LONG_DISABLED, TIMED, SHADOWED, CONSOLIDATION, UNUSED_OBJECTS, DUPLICATE_OBJECTS, "
                    + "LOG_FINDINGS or NARROWING.");
        }
        PolicyScheduleSettingsService.Cleanup cleanup = settings.get();
        if (FLOW_LONG_DISABLED.equals(flow) && !cleanup.disabledEnabled()) return flowDisabled();
        if (PolicyCleanupLogFlows.NARROWING.equals(flow) && !narrowingAllowed) {
            return fail(409, "LEDGER_NOT_VALIDATED", "Narrowing from logs is offered only after the usage ledger is validated "
                    + "in the real environment.");
        }
        // A shadowed-rule or consolidation run has no age threshold; the column stores a fixed value that is never shown.
        int threshold = NO_THRESHOLD;
        if (hasThreshold(flow)) {
            boolean timed = FLOW_TIMED.equals(flow);
            int maximum = timed ? MAX_EXPIRING_HORIZON_DAYS : MAX_THRESHOLD_DAYS;
            Integer asked = integer(body.get("thresholdDays"), timed ? evidence.expiringHorizonDays()
                    : FLOW_UNUSED.equals(flow) ? defaultUnusedThreshold() : cleanup.disabledDays());
            if (asked == null || asked < 1 || asked > maximum) {
                return fail(400, "CLEANUP_THRESHOLD_INVALID", "The threshold is 1 to " + maximum + " days.");
            }
            threshold = asked;
        }
        if (FLOW_UNUSED.equals(flow) && threshold < PolicyInsights.UNUSED_MINIMUM_DAYS) {
            return fail(400, "THRESHOLD_BELOW_MINIMUM", "The unused window is at least "
                    + PolicyInsights.UNUSED_MINIMUM_DAYS + " days.");
        }
        Integer wait = integer(body.get("waitDays"), cleanup.waitDays());
        if (!validWait(wait)) return waitRefusal();
        if (PolicyCleanupObjectFlows.handles(flow)) {
            return objects.create(actor, policyId, flow, body.get("scopeRef"), wait);
        }
        Optional<PolicySnapshot> latest = evidence.find(policyId);
        Answer unusable = unusableSnapshot(latest);
        if (unusable != null) return unusable;
        PolicySnapshot snapshot = latest.get();
        Candidates candidates = FLOW_CONSOLIDATION.equals(flow) ? PolicyCleanupConsolidation.summary(snapshot)
                : PolicyCleanupLogFlows.handles(flow) ? logs.summary(snapshot, flow)
                : candidates(snapshot, policyId, flow, threshold);
        return ok(wrap(detail(open(actor, policyId, flow, snapshot, threshold, wait, candidates, Map.of()))));
    }

    /**
     * A NARROWING run over the rules an operator chose from an uploaded log ({@link PolicyCleanupUploadedLog}). {@code record} was
     * built over the snapshot the log was analysed with; the latest one must still hold the same broad rule. The choice is stored
     * first and removed again when the run cannot be created.
     */
    Answer createFromUploadedLog(String actor, String policyId, String fileName, Map<String, Object> record, String waitDays) {
        if (!uploadedLogAllowed) return uploadedLogOff();
        Integer wait = waitDays == null ? Integer.valueOf(settings.get().waitDays())
                : waitDays.matches("[0-9]{1,2}") ? Integer.valueOf(waitDays) : null;
        if (!validWait(wait)) return waitRefusal();
        Optional<PolicySnapshot> latest = evidence.find(policyId);
        Answer unusable = unusableSnapshot(latest);
        if (unusable != null) return unusable;
        String stale = PolicyCleanupUploadedLog.staleReason(latest.get(), record);
        if (stale != null) return fail(409, stale, "The broad rule cannot be narrowed in the latest stored policy.");
        String analysisId = uploadedChoices.save(policyId, actor, fileName, record);
        Run created;
        try {
            Map<String, Object> more = new LinkedHashMap<>();
            more.put("narrowingSource", PolicyCleanupUploadedLog.SOURCE_WORD);
            more.put("analysisId", analysisId);
            more.put("choiceSha256", PolicyCleanupUploadedLog.digest(record));
            created = open(actor, policyId, PolicyCleanupLogFlows.NARROWING, latest.get(), NO_THRESHOLD, wait,
                    new Candidates(List.of(), Map.of(), null, 1), more);
        } catch (RuntimeException failed) {
            uploadedChoices.delete(analysisId, actor);
            throw failed;
        }
        return ok(wrap(detail(created)));
    }

    private static boolean validWait(Integer wait) {
        return wait != null && wait >= 1 && wait <= 90;
    }

    private static Answer waitRefusal() {
        return fail(400, "CLEANUP_WAIT_INVALID", "The waiting period is 1 to 90 days.");
    }

    /** Null when a run can be started on the latest snapshot of a rule flow. */
    private static Answer unusableSnapshot(Optional<PolicySnapshot> latest) {
        if (latest.isEmpty()) return fail(404, "CLEANUP_POLICY_NOT_FOUND", "No stored snapshot of this policy.");
        if (!RuleVersion.VENDORS.contains(latest.get().metadata().vendor())) {
            return fail(400, "CLEANUP_VENDOR_UNSUPPORTED", "Cleanup runs are recorded for Check Point and Palo Alto packages only.");
        }
        if (!latest.get().ruleComplete() || instant(latest.get().metadata().collectedAt()) == null) {
            return fail(409, "SNAPSHOT_NOT_COMPLETE", "The stored policy snapshot is not complete; a cleanup run needs a complete snapshot.");
        }
        return null;
    }

    private Run open(String actor, String policyId, String flow, PolicySnapshot snapshot, int threshold, int wait,
            Candidates candidates, Map<String, Object> more) {
        PolicySnapshot.Metadata meta = snapshot.metadata();
        Instant collectedAt = instant(meta.collectedAt());
        Instant now = clock.instant();
        String runId = UUID.randomUUID().toString();
        RunRow header = new RunRow(runId, UUID.randomUUID().toString(), flow, policyId, meta.sourceId(), meta.containerId(),
                meta.vendor(), threshold, wait, collectedAt, true, sha256(versionLines(snapshot)), candidates.countersCollectedAt(),
                PolicyCleanupRunRepository.OPEN, null, actor, now, now, null, null);
        Map<String, Object> scope = new LinkedHashMap<>();
        scope.put("candidates", candidates.offered());
        scope.put("excluded", candidates.excluded());
        scope.put("collectedAt", collectedAt.toString());
        scope.putAll(more);
        return runs.create(actor, header,
                List.of(step(runId, PolicyCleanupRunRepository.KIND_SCOPE, null, null, scope, actor, now)));
    }

    /** The SCOPE detail of a run over an uploaded log; empty for every other run. */
    private static Map<String, Object> uploadedLogScope(Run run) {
        if (!PolicyCleanupLogFlows.NARROWING.equals(run.header().flow())) return Map.of();
        return run.steps().stream().filter(s -> PolicyCleanupRunRepository.KIND_SCOPE.equals(s.kind())).findFirst()
                .map(PolicyCleanupRunService::detailOf)
                .filter(d -> PolicyCleanupUploadedLog.SOURCE_WORD.equals(d.get("narrowingSource")))
                .orElse(Map.of());
    }

    /**
     * Approves one stage: stage 1 from the eligible candidates of the latest collection, a later stage from the rules of the
     * stage before, through the gate. A held item is left out unless the operator overrides it with a reason.
     */
    public Answer approveStage(String actor, String runId, Map<String, Object> body) {
        synchronized (locks.computeIfAbsent(runId == null ? "" : runId, k -> new Object())) {
            Optional<Run> found = load(runId);
            if (found.isEmpty()) return notFound();
            Run run = found.get();
            if (closed(run.header())) return stateRefusal();
            Integer stage = integer(body == null ? null : body.get("stage"), null);
            if (stage == null || stage < 1 || stage > stageCount(run.header().flow())) {
                return fail(400, "CLEANUP_STAGE_INVALID", "No such stage in this flow.");
            }
            if (action(run, stage).isPresent() || stage > 1 && action(run, stage - 1).isEmpty()) return stateRefusal();
            if (FLOW_LONG_DISABLED.equals(run.header().flow()) && !settings.get().disabledEnabled()) return flowDisabled();
            // What the latest collection showed is recorded before the gate is read, so the gate never waits for the poll.
            if (stage > 1 && observe(runId)) run = load(runId).orElse(run);
            if (closed(run.header())) return stateRefusal();
            if (PolicyCleanupObjectFlows.handles(run.header().flow())) return objects.approve(actor, run, stage, body);
            if (PolicyCleanupLogFlows.handles(run.header().flow())) {
                Map<String, Object> uploaded = uploadedLogScope(run);
                if (stage == 1 && !uploaded.isEmpty()) {
                    // The switch stops new approvals only; an approved run continues with what the ledger holds.
                    return uploadedLogAllowed ? logs.approveUploaded(actor, run, body, uploaded, uploadedChoices) : uploadedLogOff();
                }
                if (stage == 1) return logs.approveFirst(actor, run, body);
                return PolicyCleanupLogFlows.LOG_FINDINGS.equals(run.header().flow())
                        ? logs.approveObjects(actor, run, body) : approveGated(actor, run, stage, body);
            }
            if (FLOW_CONSOLIDATION.equals(run.header().flow())) {
                return stage == 1 ? approveMerge(actor, run, body) : approveGated(actor, run, stage, body);
            }
            return stage == 1 ? approveFirst(actor, run, body) : approveGated(actor, run, stage, body);
        }
    }

    private Answer approveFirst(String actor, Run run, Map<String, Object> body) {
        Optional<PolicySnapshot> latest = evidence.find(run.header().policyId());
        if (latest.isEmpty() || !latest.get().ruleComplete()) {
            return fail(409, "SNAPSHOT_NOT_COMPLETE", "The latest stored policy snapshot is not complete; an approval needs a complete snapshot.");
        }
        Candidates candidates = candidates(latest.get(), run.header().policyId(), run.header().flow(), run.header().thresholdDays());
        Map<String, Candidate> byRule = new HashMap<>();
        for (Candidate c : candidates.rows()) byRule.put(c.ruleId(), c);
        if (!(body.get("selections") instanceof List<?> selections) || selections.isEmpty()) {
            return fail(400, "CLEANUP_SELECTION_INVALID", "A stage needs 1 to " + PolicyProposalService.MAX_ITEMS + " selected rules.");
        }
        if (selections.size() > PolicyProposalService.MAX_ITEMS) {
            return fail(400, "CLEANUP_SELECTION_INVALID", "A stage holds at most " + PolicyProposalService.MAX_ITEMS
                    + " rules; " + selections.size() + " are selected. Select fewer and approve again.");
        }
        List<Map<String, Object>> items = new ArrayList<>();
        Map<String, Candidate> chosen = new LinkedHashMap<>();
        List<String> previewMoves = new ArrayList<>();
        int overridden = 0;
        for (Object value : selections) {
            if (!(value instanceof Map<?, ?> selection) || !(selection.get("ruleId") instanceof String ruleId)) {
                return fail(400, "CLEANUP_SELECTION_INVALID", "Every selection names a rule and an option.");
            }
            Candidate c = byRule.get(ruleId);
            if (c == null || chosen.put(ruleId, c) != null) {
                return fail(409, "CANDIDATE_NOT_OFFERED", "A selected rule is not offered by the latest stored collection, or is selected twice.");
            }
            String option = selection.get("option") instanceof String s ? s : c.defaultOption();
            if (!c.options().contains(option)) return fail(400, "CLEANUP_SELECTION_INVALID", "That option is not offered for this rule.");
            String flow = run.header().flow();
            List<String> codes = new ArrayList<>(List.of(flowCode(flow)));
            // Q20: a rule that is shadowed but still counts hits is held; the operator may include it with a reason.
            if (c.warnings().contains(SHADOWED_BUT_HIT) && !KEEP.equals(option)) {
                if (!(selection.get("reason") instanceof String reason) || reason.strip().length() < 10) {
                    return fail(400, "OVERRIDE_REASON_REQUIRED",
                            "A shadowed rule that still shows hits needs a reason of 10 to 2000 characters.");
                }
                codes.add("GATE_OVERRIDE");
                overridden++;
            }
            Map<String, Object> item = item(ruleId, queue(flow), c.type(), c.grade(), codes, option, effect(flow, c, option),
                    c.warnings(), selection.get("reason"));
            if (MOVE.equals(option)) {
                item.put("targetRuleId", c.targetRuleId());
                if (PARTIAL.equals(c.evidence().get("category"))) previewMoves.add(ruleId);
            }
            items.add(item);
        }
        Map<String, Object> movePreview = previewMoves.isEmpty() ? null : stackedPreview(latest.get(), previewMoves);
        Map<String, Object> more = new LinkedHashMap<>();
        if (movePreview != null) {
            @SuppressWarnings("unchecked")
            Set<String> unproven = (Set<String>) movePreview.remove("unprovenRuleIds");
            for (Map<String, Object> item : items) {
                if (!unproven.contains(item.get("ruleId"))) continue;
                List<String> warnings = new ArrayList<>(chosen.get((String) item.get("ruleId")).warnings());
                warnings.add("STACKED_MOVE_NOT_PROVEN");
                item.put("policyWarnings", warnings);
                item.put("changeEffect", "BEHAVIOUR_MAY_CHANGE");
            }
            // The package word is only claimed when the moves are the whole change of the stage.
            if (items.stream().allMatch(i -> MOVE.equals(i.get("optionKind")) || KEEP.equals(i.get("optionKind")))
                    && previewMoves.size() == items.stream().filter(i -> MOVE.equals(i.get("optionKind"))).count()
                    && Set.of("EQUIVALENT", "CHANGES", "NOT_PROVEN").contains(movePreview.get("packageVerdict"))) {
                more.put("packageEquivalence", movePreview.get("packageVerdict"));
            }
        }
        Answer approved = propose(actor, run, 1, items, body.get("changeTicketRef"), more);
        if (!approved.isOk()) return approved;
        Map<String, ItemView> stored = storedItems(approved.body());
        List<Object> facts = new ArrayList<>();
        Map<String, Integer> options = new LinkedHashMap<>();
        for (Candidate c : chosen.values()) {
            ItemView item = stored.get(c.ruleId());
            if (item == null) continue;
            options.merge(item.option(), 1, Integer::sum);
            Map<String, Object> fact = c.facts();
            fact.put("itemId", item.itemId());
            fact.put("option", item.option());
            facts.add(fact);
        }
        Map<String, Object> selection = new LinkedHashMap<>();
        selection.put("items", facts);
        selection.put("collectedAt", latest.get().metadata().collectedAt());
        selection.put(PolicyZeroHits.FIELD, PolicyZeroHits.oldestFirstHit(latest.get()));
        Map<String, Object> plan = new LinkedHashMap<>();
        plan.put("options", options);
        plan.put("notSelected", candidates.rows().size() - chosen.size());
        if (overridden > 0) plan.put("overridden", overridden);
        if (movePreview != null) plan.put("movePreview", movePreview);
        if (FLOW_TIMED.equals(run.header().flow())) {
            plan.put("expiringListed", subKindCount(candidates, PolicyInsights.EXPIRING_14D));
            plan.put("scheduleUnknownListed", subKindCount(candidates, PolicyInsights.SCHEDULE_UNKNOWN));
        }
        return appendStage(actor, run, 1, approved, selection, plan);
    }

    /**
     * Stage 1 of a consolidation: the ticked groups of the latest collection (a group may lose members and may get another
     * name). Every member is recorded as a merge item; the plan writes one new rule above the top-most member and leaves the
     * members enabled.
     */
    private Answer approveMerge(String actor, Run run, Map<String, Object> body) {
        Optional<PolicySnapshot> latest = evidence.find(run.header().policyId());
        if (latest.isEmpty() || !latest.get().ruleComplete()) {
            return fail(409, "SNAPSHOT_NOT_COMPLETE", "The latest stored policy snapshot is not complete; an approval needs a complete snapshot.");
        }
        PolicyCleanupConsolidation.Selection selection = PolicyCleanupConsolidation.select(latest.get(), body.get("groups"));
        if (selection.code() != null) return fail(selection.status(), selection.code(), selection.message());
        if (selection.items().size() > PolicyProposalService.MAX_ITEMS) {
            return fail(400, "CLEANUP_SELECTION_INVALID", "A stage holds at most " + PolicyProposalService.MAX_ITEMS + " rules.");
        }
        List<Map<String, Object>> items = new ArrayList<>();
        for (PolicyCleanupConsolidation.Member member : selection.items()) {
            List<String> codes = List.of(flowCode(run.header().flow()), PolicyProposalObservation.CONSOLIDATION_GROUP,
                    "GROUP_" + member.group());
            Map<String, Object> item = item(member.rule().id(), "reorder", "I5", PolicyInsights.PROVEN, codes, MERGE,
                    "NO_BEHAVIOUR_CHANGE", member.warnings(), member.newName());
            item.put("targetRuleId", member.targetRuleId());
            if (member.differingCell() != null) item.put("differingCell", member.differingCell());
            items.add(item);
        }
        Answer approved = propose(actor, run, 1, items, body.get("changeTicketRef"), Map.of());
        if (!approved.isOk()) return approved;
        Map<String, ItemView> stored = storedItems(approved.body());
        List<Object> facts = new ArrayList<>();
        for (PolicyCleanupConsolidation.Member member : selection.items()) {
            ItemView item = stored.get(member.rule().id());
            if (item == null) continue;
            Map<String, Object> fact = counterFacts(new Current(null, member.rule(), false));
            fact.put("itemId", item.itemId());
            fact.put("option", item.option());
            facts.add(fact);
        }
        Map<String, Object> detail = new LinkedHashMap<>();
        detail.put("items", facts);
        detail.put("groups", selection.groups().stream().map(g -> {
            Map<String, Object> row = new LinkedHashMap<>(g.stored());
            row.put("itemIds", g.memberRuleIds().stream().map(id -> stored.get(id).itemId()).toList());
            return row;
        }).toList());
        detail.put("baselineKeys", selection.baselineKeys());
        detail.put("collectedAt", latest.get().metadata().collectedAt());
        Map<String, Object> plan = new LinkedHashMap<>();
        plan.put("options", Map.of(MERGE, items.size()));
        plan.put("groups", selection.groups().size());
        plan.put("notSelected", selection.offered() - selection.groups().size());
        return appendStage(actor, run, 1, approved, detail, plan);
    }

    private Answer approveGated(String actor, Run run, int stage, Map<String, Object> body) {
        Optional<PolicySnapshot> latest = evidence.find(run.header().policyId());
        if (latest.isEmpty() || !latest.get().ruleComplete()) {
            return fail(409, "SNAPSHOT_NOT_COMPLETE", "The latest stored policy snapshot is not complete; an approval needs a complete snapshot.");
        }
        boolean consolidation = FLOW_CONSOLIDATION.equals(run.header().flow());
        // A consolidation disables in stage 2 and deletes in stage 3; every other flow deletes in stage 2.
        boolean narrowing = PolicyCleanupLogFlows.NARROWING.equals(run.header().flow());
        String kind = (consolidation || narrowing) && stage == 2 ? DISABLE : DELETE;
        List<Gated> gate = gate(run, latest.get(), stage);
        Map<String, Object> overrides = new HashMap<>();
        if (body.get("overrides") instanceof List<?> list) {
            for (Object value : list) {
                if (!(value instanceof Map<?, ?> o) || !(o.get("itemId") instanceof String id)
                        || !(o.get("reason") instanceof String reason) || reason.strip().length() < 10 || reason.length() > 2000) {
                    return fail(400, "OVERRIDE_REASON_REQUIRED", "An override needs a held item and a reason of 10 to 2000 characters.");
                }
                overrides.put(id, reason);
            }
        }
        Set<Object> excluded = new LinkedHashSet<>(body.get("excludeItemIds") instanceof List<?> list ? list : List.of());
        // A consolidation group moves as a whole: one left-out or held member leaves the whole group out.
        Set<Integer> leftGroups = new LinkedHashSet<>(), heldGroups = new LinkedHashSet<>();
        for (Gated g : gate) {
            if (g.group() == null) continue;
            if (excluded.contains(g.item().itemId())) leftGroups.add(g.group());
            boolean passes = PolicyCleanupGate.PASS.equals(g.result().result())
                    || PolicyCleanupGate.GROUP_HELD.equals(g.result().reason()) || overrides.containsKey(g.item().itemId());
            if (!passes || g.ruleId() == null) heldGroups.add(g.group());
        }
        List<Map<String, Object>> items = new ArrayList<>();
        Map<String, Gated> chosen = new LinkedHashMap<>();
        List<Object> results = new ArrayList<>();
        int held = 0, left = 0;
        Set<String> gateIds = new LinkedHashSet<>();
        for (Gated g : gate) {
            String id = g.item().itemId();
            gateIds.add(id);
            boolean pass = PolicyCleanupGate.PASS.equals(g.result().result());
            boolean override = overrides.containsKey(id);
            boolean gone = g.ruleId() == null;
            String missing = override && !uploadedLogScope(run).isEmpty() ? missingPlanned(g) : null;
            if (missing != null) {
                return fail(409, missing, "Every planned rule must be present, enabled and unchanged; this cannot be overridden.");
            }
            if (override && gone) {
                return fail(409, "CANDIDATE_NOT_OFFERED", "A rule that is no longer in the policy has nothing to delete.");
            }
            if (PolicyCleanupGate.GROUP_HELD.equals(g.result().reason()) && !heldGroups.contains(g.group())) override = true;
            boolean include = !gone && !excluded.contains(id) && (pass || override) && !leftGroups.contains(g.group())
                    && !heldGroups.contains(g.group());
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("previousItemId", id);
            row.put("number", g.item().storedRuleNumber());
            if (g.group() != null) row.put("group", g.group());
            row.put("result", g.result().result());
            if (g.result().reason() != null) row.put("reason", g.result().reason());
            row.put("included", include);
            row.put("overridden", include && !pass);
            results.add(row);
            if (!include) {
                if (gone) continue;
                if (excluded.contains(id) || leftGroups.contains(g.group())) left++;
                else held++;
                continue;
            }
            List<String> warnings = pass ? List.of() : List.of("GATE_OVERRIDE", g.result().reason());
            items.add(item(g.ruleId(), g.item().findingQueue(), g.item().insightType(), g.item().evidenceGrade(),
                    List.of(flowCode(run.header().flow()), pass ? "GATE_PASS" : "GATE_OVERRIDE"), kind,
                    narrowing ? "BEHAVIOUR_MAY_CHANGE" : "NO_BEHAVIOUR_CHANGE",
                    warnings, pass ? null : overrides.get(id)));
            chosen.put(g.ruleId(), g);
        }
        if (!gateIds.containsAll(overrides.keySet())) {
            return fail(409, "CANDIDATE_NOT_OFFERED", "An override names an item that is not in this stage.");
        }
        if (items.isEmpty()) {
            return fail(409, "NOTHING_TO_APPROVE", "No rule passes the gate and none is overridden; nothing to approve.");
        }
        Answer approved = propose(actor, run, stage, items, body.get("changeTicketRef"), Map.of());
        if (!approved.isOk()) return approved;
        Map<String, ItemView> stored = storedItems(approved.body());
        Map<String, String> newIds = new HashMap<>();
        List<Object> facts = new ArrayList<>();
        for (Gated g : chosen.values()) {
            ItemView item = stored.get(g.ruleId());
            if (item == null) continue;
            newIds.put(g.item().itemId(), item.itemId());
            Map<String, Object> fact = counterFacts(g.current());
            fact.put("itemId", item.itemId());
            fact.put("option", kind);
            facts.add(fact);
        }
        for (Object value : results) {
            @SuppressWarnings("unchecked")
            Map<String, Object> row = (Map<String, Object>) value;
            String newId = newIds.get((String) row.get("previousItemId"));
            if (newId != null) row.put("itemId", newId);
        }
        Map<String, Object> selection = new LinkedHashMap<>();
        selection.put("items", facts);
        selection.put("gate", results);
        selection.put("collectedAt", latest.get().metadata().collectedAt());
        selection.put(PolicyZeroHits.FIELD, PolicyZeroHits.oldestFirstHit(latest.get()));
        Map<String, Object> plan = new LinkedHashMap<>();
        plan.put("options", Map.of(kind, items.size()));
        plan.put("held", held);
        plan.put("excluded", left);
        plan.put("overridden", (int) results.stream().filter(r -> Boolean.TRUE.equals(((Map<?, ?>) r).get("overridden"))).count());
        return appendStage(actor, run, stage, approved, selection, plan);
    }

    Answer appendStage(String actor, Run run, int stage, Answer approved, Map<String, Object> selection,
            Map<String, Object> plan) {
        Instant now = clock.instant();
        String runId = run.header().runId();
        String proposalId = (String) approved.body().get("proposalId");
        plan.put("proposalDigest", approved.body().get("proposalDigest"));
        Optional<Run> saved = runs.append(actor, runId, List.of(
                step(runId, PolicyCleanupRunRepository.KIND_SELECTION, stage, null, selection, actor, now),
                step(runId, PolicyCleanupRunRepository.KIND_ACTION, stage, proposalId, plan, actor, now)),
                PolicyCleanupRunRepository.STAGE_APPROVED, null, now);
        if (saved.isEmpty()) return stateRefusal();
        return ok(wrap(detail(saved.get())));
    }

    Answer propose(String actor, Run run, int stage, List<Map<String, Object>> items, Object ticket,
            Map<String, Object> more) {
        Map<String, Object> body = new LinkedHashMap<>(more);
        body.put("title", "Cleanup run: " + title(run.header().flow())
                + ", stage " + stage + " of " + stageCount(run.header().flow()));
        if (ticket != null && !"".equals(ticket)) body.put("changeTicketRef", ticket);
        body.put("items", items);
        return proposals.proposeAndApproveForRun(actor, run.header().policyId(), body);
    }

    /** Closes a run by hand. Without an approved stage it is cancelled; otherwise it is complete or partial as observed. */
    public Answer close(String actor, String runId, Map<String, Object> body) {
        Optional<Run> found = load(runId);
        if (found.isEmpty()) return notFound();
        Run run = found.get();
        if (closed(run.header())) return stateRefusal();
        Object value = body == null ? null : body.get("reason");
        String reason = value instanceof String s && !s.isBlank() ? s.strip() : null;
        if (value != null && !(value instanceof String) || reason != null && (reason.length() < 10 || reason.length() > 2000)) {
            return fail(400, "CLOSE_REASON_INVALID", "A close reason has 10 to 2000 characters.");
        }
        boolean approved = action(run, 1).isPresent();
        String state = !approved ? PolicyCleanupRunRepository.CANCELLED
                : complete(run) ? PolicyCleanupRunRepository.CLOSED_COMPLETE : PolicyCleanupRunRepository.CLOSED_PARTIAL;
        if (!PolicyCleanupRunRepository.CLOSED_COMPLETE.equals(state) && reason == null) {
            return fail(400, "CLOSE_REASON_REQUIRED", "Cancelling a run, or closing it before every change is observed, needs a reason.");
        }
        Instant now = clock.instant();
        Optional<Run> saved = runs.append(actor, runId,
                List.of(step(runId, PolicyCleanupRunRepository.KIND_CLOSE, null, null, Map.of("state", state), actor, now)),
                state, reason, now);
        return saved.isEmpty() ? stateRefusal() : ok(wrap(detail(saved.get())));
    }

    // -------------------------------------------------------------- reports

    /**
     * What the report of {@code stage} renders: {@code 0} the findings queue before any approval (Report.0), {@code n} the plan
     * of stage n, {@code "final"} the last stage of a closed run. Either a target or a refusal.
     */
    public Target reportTarget(String runId, Object stage) {
        Optional<Run> found = load(runId);
        if (found.isEmpty()) return new Target(null, notFound().refusal());
        Run run = found.get();
        boolean isFinal = "final".equals(stage);
        Integer number = isFinal ? Integer.valueOf(lastStage(run)) : integer(stage, null);
        if (number == null || number < 0 || number > stageCount(run.header().flow())) {
            return new Target(null, new Refusal(400, "CLEANUP_STAGE_INVALID", "No such stage in this flow."));
        }
        if (isFinal && !closed(run.header())) {
            return new Target(null, new Refusal(409, "RUN_NOT_CLOSED", "The final report is made when the run is closed."));
        }
        if (number == 0) {
            String flow = run.header().flow();
            if (PolicyCleanupObjectFlows.handles(flow)) {
                return new Target(new ReportTarget(0, isFinal, PolicyCleanupObjectFlows.anchorPolicyId(run), null,
                        PolicyCleanupObjectFlows.QUEUE, null), null);
            }
            return new Target(new ReportTarget(0, isFinal, run.header().policyId(), null, queue(flow),
                    FLOW_UNUSED.equals(flow) ? run.header().thresholdDays() : null), null);
        }
        Optional<StepRow> action = action(run, number);
        if (action.isEmpty()) {
            return new Target(null, new Refusal(409, "STAGE_NOT_APPROVED", "That stage is not approved yet."));
        }
        String policyId = PolicyCleanupObjectFlows.handles(run.header().flow())
                ? PolicyCleanupObjectFlows.anchorPolicyId(run) : run.header().policyId();
        return new Target(new ReportTarget(number, isFinal, policyId, action.get().proposalId(), null, null), null);
    }

    public record Target(ReportTarget target, Refusal refusal) {
    }

    // -------------------------------------------------------- vendor script

    /**
     * Step 12: the Check Point {@code mgmt_cli} script of the latest approved stage of an open run, checked against the
     * latest stored collection ({@link PolicyCleanupVendorScript}). The text carries rule and object names, so only a caller
     * who may see them gets it (the controller decides). Nothing is stored and nothing is run.
     */
    public Answer vendorScript(String runId, Object stage) {
        Optional<Run> found = load(runId);
        if (found.isEmpty()) return notFound();
        Run run = found.get();
        RunRow h = run.header();
        if (!PolicyCleanupVendorScript.VENDOR.equals(h.vendor())) {
            return fail(409, "VENDOR_SCRIPT_NOT_AVAILABLE",
                    "A script is generated for Check Point only; other vendors have no documentation research record yet.");
        }
        Integer number = integer(stage, null);
        if (number == null || number < 1 || number > stageCount(h.flow())) {
            return fail(400, "CLEANUP_STAGE_INVALID", "No such stage in this flow.");
        }
        Optional<StepRow> action = action(run, number);
        if (closed(h) || action.isEmpty() || number != lastStage(run)) {
            return fail(409, "STAGE_NOT_APPROVED", "A script is made for the latest approved stage of an open run.");
        }
        Optional<Proposal> proposal = ledger.find(action.get().proposalId());
        if (proposal.isEmpty() || !PolicyProposalRepository.APPROVED.equals(proposal.get().header().state())) {
            return fail(409, "STAGE_NOT_APPROVED", "The plan of this stage is not an approved proposal.");
        }
        boolean objectItems = proposal.get().items().stream().anyMatch(i -> i.ruleKey().startsWith("object:"));
        boolean ruleItems = proposal.get().items().stream().anyMatch(i -> !i.ruleKey().startsWith("object:"));
        Optional<PolicyCleanupObjects.Scope> scope = objectItems
                ? evidence.objectScope(proposal.get().header().vendor(), proposal.get().header().sourceId(),
                        proposal.get().header().containerId())
                : Optional.empty();
        if (objectItems && scope.filter(PolicyCleanupObjects.Scope::complete).isEmpty()
                || ruleItems && evidence.find(proposal.get().header().policyId()).filter(PolicySnapshot::ruleComplete).isEmpty()) {
            return fail(409, "SNAPSHOT_NOT_COMPLETE", "A script needs a complete latest collection to check the plan against.");
        }
        Map<String, Map<String, Object>> facts = new HashMap<>();
        if (stepDetail(run, PolicyCleanupRunRepository.KIND_SELECTION, number).get("items") instanceof List<?> rows) {
            for (Object value : rows) {
                if (!(value instanceof Map<?, ?> row) || !(row.get("itemId") instanceof String itemId)) continue;
                Map<String, Object> fact = new LinkedHashMap<>();
                row.forEach((key, v) -> fact.put(String.valueOf(key), v));
                facts.put(itemId, fact);
            }
        }
        PolicyCleanupVendorScript.Script script = PolicyCleanupVendorScript.generate(new PolicyCleanupVendorScript.Input(
                h.runId(), number, proposal.get(), evidence::find, scope, facts));
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("fileName", "cleanup-run-" + h.runId() + "-stage-" + number + "-cp.sh");
        body.put("script", script.text());
        body.put("sha256", sha256(script.text()));
        body.put("commandCount", script.commandCount());
        body.put("keptCount", script.kept());
        body.put("omitted", script.omitted().stream().map(o -> {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("number", o.number());
            row.put("option", o.option());
            row.put("reason", o.reason());
            return row;
        }).toList());
        return ok(body);
    }

    /**
     * Records a generated report as the next link of the chain. A stage that already has its report keeps the first one (the new
     * file is a reprint and is not recorded). Returns true when a link was recorded.
     */
    public boolean recordReport(String actor, String runId, ReportTarget target, ReportRef report) {
        Optional<Run> found = load(runId);
        if (found.isEmpty()) return false;
        Run run = found.get();
        String kind = target.finalReport() ? PolicyCleanupRunRepository.KIND_FINAL_REPORT : PolicyCleanupRunRepository.KIND_REPORT;
        if (reportStep(run, kind, target.stage()).isPresent()) return false;
        String previous = null;
        for (StepRow s : run.steps()) if (s.reportSha256Hex() != null) previous = s.stepId();
        Instant now = clock.instant();
        StepRow row = new StepRow(UUID.randomUUID().toString(), runId, 0, kind, target.stage(), target.proposalId(),
                report.reportRunId(), report.sha256(), report.generatedAt(), report.expiresAt(), previous, "{}", actor, now);
        return runs.append(actor, runId, List.of(row), null, null, now).isPresent();
    }

    /**
     * The "Cleanup run" block of the POL-01 report of one proposal (unmasked; the report projects it), or empty when the
     * proposal is not a stage of a run.
     */
    public Optional<Map<String, Object>> reportBlock(String proposalId) {
        Optional<Run> found = runs.findByProposal(proposalId);
        if (found.isEmpty()) return Optional.empty();
        Run run = found.get();
        RunRow h = run.header();
        int stage = run.steps().stream()
                .filter(s -> PolicyCleanupRunRepository.KIND_ACTION.equals(s.kind()) && proposalId.equals(s.proposalId()))
                .mapToInt(StepRow::stage).findFirst().orElse(1);
        boolean isFinal = closed(h) && stage == lastStage(run);
        boolean reprint = reportStep(run, PolicyCleanupRunRepository.KIND_REPORT, stage).isPresent();
        Map<String, Object> block = new LinkedHashMap<>();
        block.put("runId", h.runId());
        block.put("flow", h.flow());
        block.put("runState", h.state());
        block.put("stage", stage);
        block.put("stageCount", stageCount(h.flow()));
        block.put("label", isFinal ? "Final report" : reprint ? "Reprint of Report." + stage : "Report." + stage);
        block.put("thresholdDays", threshold(h));
        block.put("waitDays", waitDays(h));
        StepRow previous = null;
        for (StepRow s : run.steps()) {
            if (s.reportSha256Hex() != null && (s.stage() == null || s.stage() < stage)) previous = s;
        }
        if (previous != null) {
            Map<String, Object> link = new LinkedHashMap<>();
            link.put("reportRunId", previous.reportRunId());
            link.put("sha256", previous.reportSha256Hex());
            link.put("generatedAt", iso(previous.reportGeneratedAt()));
            link.put("expired", previous.reportExpiresAt() != null && previous.reportExpiresAt().isBefore(clock.instant()));
            block.put("previousReport", link);
        }
        Map<String, Object> selection = stepDetail(run, PolicyCleanupRunRepository.KIND_SELECTION, stage);
        block.put("evidenceCollectedAt", selection.get("collectedAt"));
        if (selection.get(PolicyZeroHits.FIELD) != null) block.put(PolicyZeroHits.FIELD, selection.get(PolicyZeroHits.FIELD));
        block.put("counters", selection.getOrDefault("items", List.of()));
        block.put("gate", selection.getOrDefault("gate", List.of()));
        Map<String, Object> plan = stepDetail(run, PolicyCleanupRunRepository.KIND_ACTION, stage);
        for (String key : List.of("notSelected", "held", "excluded", "overridden", "expiringListed", "scheduleUnknownListed",
                "movePreview")) {
            if (plan.containsKey(key)) block.put(key, plan.get(key));
        }
        if (PolicyCleanupObjectFlows.handles(h.flow())) {
            objects.reportFields(run, stage, block);
            block.put("hasNextStage", stage < stageCount(h.flow()) && !closed(h));
            block.put("statement", W0_STATEMENT);
            return Optional.of(block);
        }
        if (PolicyCleanupLogFlows.handles(h.flow())) logs.reportFields(run, stage, block);
        if (FLOW_CONSOLIDATION.equals(h.flow())) block.put("groups", reportGroups(run));
        if (stage > 1) {
            Map<String, String> observed = new LinkedHashMap<>();
            action(run, stage - 1).flatMap(s -> ledger.find(s.proposalId()))
                    .ifPresent(p -> p.items().forEach(i -> observed.put(i.itemId(), i.itemObservation())));
            block.put("previousObservations", observed);
        }
        // A next stage exists only when this stage disables something.
        Object disables = plan.get("options") instanceof Map<?, ?> options ? options.get(DISABLE) : null;
        boolean more = FLOW_CONSOLIDATION.equals(h.flow()) || PolicyCleanupLogFlows.NARROWING.equals(h.flow())
                || PolicyCleanupLogFlows.LOG_FINDINGS.equals(h.flow()) && !PolicyCleanupLogFlows.selectedObjects(run).isEmpty()
                || number(disables) > 0;
        block.put("hasNextStage", stage < stageCount(h.flow()) && !closed(h) && more);
        block.put("statement", W0_STATEMENT);
        return Optional.of(block);
    }

    // ---------------------------------------------------------- observation

    /** Passive: records what later collections showed for every run that has an approved stage. Returns the runs that moved. */
    public int observeAll() {
        int moved = 0;
        for (String runId : runs.awaitingRunIds()) {
            try {
                if (observe(runId)) moved++;
            } catch (RuntimeException failed) {
                LOG.warn("Cleanup run observation skipped for one run ({})", failed.getClass().getSimpleName());
            }
        }
        return moved;
    }

    boolean observe(String runId) {
        synchronized (locks.computeIfAbsent(runId, k -> new Object())) {
            Optional<Run> found = load(runId);
            if (found.isEmpty() || closed(found.get().header())) return false;
            Run run = found.get();
            if (PolicyCleanupObjectFlows.handles(run.header().flow())) return objects.observe(run);
            Optional<PolicySnapshot> latest = evidence.find(run.header().policyId());
            if (latest.isEmpty() || !latest.get().ruleComplete()) return false;
            Index index = Index.of(latest.get());
            Set<String> recorded = new LinkedHashSet<>(pins(run).keySet());
            Instant now = clock.instant();
            List<StepRow> steps = new ArrayList<>();
            for (StepRow action : run.steps()) {
                if (!PolicyCleanupRunRepository.KIND_ACTION.equals(action.kind())) continue;
                Optional<Proposal> proposal = ledger.find(action.proposalId());
                if (proposal.isEmpty()) continue;
                List<Object> observed = new ArrayList<>();
                for (ItemRow item : proposal.get().items()) {
                    boolean disabled = PolicyProposalRepository.DISABLE_OBSERVED.equals(item.itemObservation());
                    boolean removed = PolicyProposalRepository.REMOVAL_OBSERVED.equals(item.itemObservation());
                    boolean moved = PolicyProposalRepository.REORDER_OBSERVED.equals(item.itemObservation());
                    String key = item.itemId() + "|" + item.itemObservation();
                    if (!disabled && !removed && !moved || recorded.contains(key)) continue;
                    Map<String, Object> pin = new LinkedHashMap<>();
                    pin.put("itemId", item.itemId());
                    pin.put("observation", item.itemObservation());
                    pin.put("observedAt", iso(item.observedAt()));
                    Current current = index.byKey.get(item.ruleKey());
                    if (disabled && current != null && !current.ambiguous()) pin.putAll(disabledPin(latest.get(), current, item));
                    observed.add(pin);
                }
                if (observed.isEmpty()) continue;
                Map<String, Object> detail = new LinkedHashMap<>();
                detail.put("items", observed);
                detail.put("collectedAt", latest.get().metadata().collectedAt());
                steps.add(step(runId, PolicyCleanupRunRepository.KIND_OBSERVATION, action.stage(), action.proposalId(), detail,
                        OBSERVE_ACTOR, now));
            }
            boolean consolidation = FLOW_CONSOLIDATION.equals(run.header().flow());
            if (consolidation) {
                Optional<StepRow> created = observeCreated(run, latest.get(), now);
                created.ifPresent(steps::add);
            }
            if (PolicyCleanupLogFlows.handles(run.header().flow())) logs.observe(run, latest.get(), now).ifPresent(steps::add);
            boolean done = complete(run);
            if (steps.isEmpty() && !done) return consolidation && readyDeletion(run, latest.get());
            if (done) {
                steps.add(step(runId, PolicyCleanupRunRepository.KIND_CLOSE, null, null,
                        Map.of("state", PolicyCleanupRunRepository.CLOSED_COMPLETE), OBSERVE_ACTOR, now));
            }
            boolean appended = runs.append(OBSERVE_ACTOR, runId, steps,
                    done ? PolicyCleanupRunRepository.CLOSED_COMPLETE : null, null, now).isPresent();
            if (appended && consolidation && !done) load(runId).ifPresent(r -> readyDeletion(r, latest.get()));
            return appended;
        }
    }

    /**
     * Q6/Q7: when gate 2 to 3 passes for every disabled member, the stage 3 delete plan is prepared without a new selection.
     * Nothing is executed: an administrator applies it and a later collection verifies it. A held member leaves the choice to
     * the operator.
     */
    private boolean readyDeletion(Run run, PolicySnapshot latest) {
        if (closed(run.header()) || action(run, 2).isEmpty() || action(run, 3).isPresent()) return false;
        List<Gated> gate = gate(run, latest, 3);
        if (gate.isEmpty() || !gate.stream().allMatch(g -> PolicyCleanupGate.PASS.equals(g.result().result()))) return false;
        Answer prepared = approveGated(OBSERVE_ACTOR, run, 3, Map.of());
        if (!prepared.isOk()) LOG.warn("Stage 3 of a consolidation run was not prepared ({})", prepared.refusal().code());
        return prepared.isOk();
    }

    /** Records the merged rules this collection shows for the first time, and marks their stage 1 items as observed. */
    private Optional<StepRow> observeCreated(Run run, PolicySnapshot latest, Instant now) {
        Optional<StepRow> action = action(run, 1);
        Instant collectedAt = instant(latest.metadata().collectedAt());
        Map<String, Object> selection = stepDetail(run, PolicyCleanupRunRepository.KIND_SELECTION, 1);
        Instant selectedAt = instant((String) selection.get("collectedAt"));
        if (action.isEmpty() || collectedAt == null || selectedAt == null || !collectedAt.isAfter(selectedAt)) return Optional.empty();
        Optional<Proposal> proposal = ledger.find(action.get().proposalId());
        if (proposal.isEmpty()) return Optional.empty();
        Map<Integer, Map<String, Object>> seen = createdPins(run);
        Index index = Index.of(latest);
        Map<String, ItemRow> items = new HashMap<>();
        proposal.get().items().forEach(i -> items.put(i.itemId(), i));
        List<Object> created = new ArrayList<>();
        Set<String> observedItems = new LinkedHashSet<>();
        for (Map<String, Object> group : storedGroups(selection)) {
            int number = number(group.get("group"));
            if (seen.containsKey(number)) continue;
            PolicyProposalObservation.GroupMatch match = match(latest, selection, group);
            if (!PolicyProposalObservation.CREATED_OBSERVED.equals(match.observation())) continue;
            RuleVersion version = RuleVersion.compute(latest, match.section(), match.rule());
            Map<String, Object> pin = new LinkedHashMap<>();
            pin.put("group", number);
            pin.put("observation", match.observation());
            pin.put("observedAt", collectedAt.toString());
            pin.put("ruleKey", PolicyProposalObservation.ruleKeyDigest(
                    PolicyDisabledRuleFacts.historyRuleKey(match.section(), match.rule())));
            pin.put("ruleHash", version.ruleHash());
            pin.put("objectsHash", version.objectsHash());
            pin.put("number", match.rule().number());
            List<Object> members = new ArrayList<>();
            for (String itemId : itemIds(group)) {
                ItemRow item = items.get(itemId);
                Current current = item == null ? null : index.byKey.get(item.ruleKey());
                if (current == null || current.ambiguous()) continue;
                Map<String, Object> member = counterFacts(current);
                member.put("itemId", itemId);
                members.add(member);
                observedItems.add(itemId);
            }
            pin.put("members", members);
            created.add(pin);
        }
        if (created.isEmpty()) return Optional.empty();
        List<ObservedItem> marks = proposal.get().items().stream().map(i -> observedItems.contains(i.itemId())
                ? new ObservedItem(i.itemId(), PolicyProposalRepository.MERGE_OBSERVED, collectedAt)
                : new ObservedItem(i.itemId(), i.itemObservation(), i.observedAt())).toList();
        boolean all = marks.stream().allMatch(m -> PolicyProposalRepository.MERGE_OBSERVED.equals(m.itemObservation()));
        ledger.recordObservation(OBSERVE_ACTOR, proposal.get().header().proposalId(),
                all ? PolicyProposalRepository.OBSERVED_COMPLETE : PolicyProposalRepository.OBSERVED_PARTIAL, marks, collectedAt, now);
        Map<String, Object> detail = new LinkedHashMap<>();
        detail.put("created", created);
        detail.put("collectedAt", latest.metadata().collectedAt());
        return Optional.of(step(run.header().runId(), PolicyCleanupRunRepository.KIND_OBSERVATION, 1, action.get().proposalId(),
                detail, OBSERVE_ACTOR, now));
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> storedGroups(Map<String, Object> selection) {
        return selection.get("groups") instanceof List<?> groups ? (List<Map<String, Object>>) groups : List.of();
    }

    private static List<String> itemIds(Map<String, Object> group) {
        return group.get("itemIds") instanceof List<?> ids ? ids.stream().map(String::valueOf).toList() : List.of();
    }

    private static PolicyProposalObservation.GroupMatch match(PolicySnapshot latest, Map<String, Object> selection,
            Map<String, Object> group) {
        Set<String> baseline = new LinkedHashSet<>();
        if (selection.get("baselineKeys") instanceof List<?> keys) keys.forEach(k -> baseline.add(String.valueOf(k)));
        return PolicyProposalObservation.matchGroupRule(latest, (String) group.get("topKey"), baseline,
                new PolicyProposalObservation.GroupPins((String) group.get("sectionHash"), (String) group.get("cellsHash"),
                        (String) group.get("settingsHash")));
    }

    /** The first observation of each group's merged rule, by group number. */
    static Map<Integer, Map<String, Object>> createdPins(Run run) {
        Map<Integer, Map<String, Object>> out = new LinkedHashMap<>();
        for (StepRow s : run.steps()) {
            if (!PolicyCleanupRunRepository.KIND_OBSERVATION.equals(s.kind())) continue;
            if (!(detailOf(s).get("created") instanceof List<?> created)) continue;
            for (Object value : created) {
                @SuppressWarnings("unchecked")
                Map<String, Object> pin = (Map<String, Object>) value;
                out.putIfAbsent(number(pin.get("group")), pin);
            }
        }
        return out;
    }

    /** The merged rule of one group as the latest snapshot has it: null when present, enabled and unchanged. */
    static String mergedReason(PolicySnapshot latest, Map<String, Object> selection, Map<String, Object> group,
            Map<String, Object> pin) {
        if (pin == null) {
            return switch (match(latest, selection, group).observation()) {
                case PolicyProposalObservation.AMBIGUOUS -> PolicyCleanupGate.MERGED_RULE_AMBIGUOUS;
                case PolicyProposalRepository.DRIFTED -> PolicyCleanupGate.MERGED_RULE_DRIFTED;
                default -> PolicyCleanupGate.MERGED_RULE_NOT_OBSERVED;
            };
        }
        for (Section section : latest.sections()) {
            for (Rule rule : section.rules()) {
                if (!PolicyProposalObservation.ruleKeyDigest(PolicyDisabledRuleFacts.historyRuleKey(section, rule))
                        .equals(pin.get("ruleKey"))) continue;
                RuleVersion version = RuleVersion.compute(latest, section, rule);
                return Boolean.TRUE.equals(rule.enabled()) && version.ruleHash().equals(pin.get("ruleHash"))
                        && version.objectsHash().equals(pin.get("objectsHash")) ? null : PolicyCleanupGate.MERGED_RULE_CHANGED;
            }
        }
        return PolicyCleanupGate.MERGED_RULE_CHANGED;
    }

    /** Gate 1 to 2 for every member of every group; a group with one held member holds all of them. */
    private List<Gated> memberGate(Run run, PolicySnapshot latest) {
        Optional<Proposal> proposal = action(run, 1).flatMap(s -> ledger.find(s.proposalId()));
        if (proposal.isEmpty()) return List.of();
        Map<String, ItemRow> items = new HashMap<>();
        proposal.get().items().forEach(i -> items.put(i.itemId(), i));
        Map<String, Object> selection = stepDetail(run, PolicyCleanupRunRepository.KIND_SELECTION, 1);
        Map<Integer, Map<String, Object>> created = createdPins(run);
        Index index = Index.of(latest);
        Instant collectedAt = instant(latest.metadata().collectedAt());
        List<Gated> out = new ArrayList<>();
        for (Map<String, Object> group : storedGroups(selection)) {
            int number = number(group.get("group"));
            Map<String, Object> pin = created.get(number);
            PolicyCleanupGate.Merged merged = new PolicyCleanupGate.Merged(
                    pin == null ? null : instant((String) pin.get("observedAt")), mergedReason(latest, selection, group, pin));
            Map<Object, Map<?, ?>> atObservation = new HashMap<>();
            if (pin != null && pin.get("members") instanceof List<?> members) {
                for (Object value : members) if (value instanceof Map<?, ?> row) atObservation.put(row.get("itemId"), row);
            }
            List<Gated> rows = new ArrayList<>();
            for (String itemId : itemIds(group)) {
                ItemRow item = items.get(itemId);
                if (item == null) continue;
                Current current = index.byKey.get(item.ruleKey());
                Map<?, ?> facts = atObservation.get(itemId);
                PolicyCleanupGate.Pin hits = facts == null ? null : new PolicyCleanupGate.Pin(null, null, false,
                        longValue(facts.get("hits")), (String) facts.get("lastHit"));
                PolicyCleanupGate.Result result = PolicyCleanupGate.evaluateMember(merged, run.header().waitDays(), hits,
                        item.ruleHashHex(), item.objectsHashUnknown() ? RuleVersion.UNKNOWN : item.objectsHashHex(),
                        currentOf(latest, collectedAt, current));
                rows.add(new Gated(item, current == null || current.ambiguous() ? null : current.rule().id(), current, result,
                        number));
            }
            out.addAll(groupAtomic(rows));
        }
        return out;
    }

    private static List<Gated> groupAtomic(List<Gated> rows) {
        if (rows.stream().allMatch(g -> PolicyCleanupGate.PASS.equals(g.result().result()))) return rows;
        return rows.stream().map(g -> PolicyCleanupGate.PASS.equals(g.result().result())
                ? new Gated(g.item(), g.ruleId(), g.current(), PolicyCleanupGate.groupHeld(g.result()), g.group()) : g).toList();
    }

    static PolicyCleanupGate.Current currentOf(PolicySnapshot latest, Instant collectedAt, Current current) {
        if (current == null) {
            return new PolicyCleanupGate.Current(latest.ruleComplete(), collectedAt, false, false, null, null, null, null, null,
                    false, latest.metadata().vendor());
        }
        RuleVersion version = RuleVersion.compute(latest, current.section(), current.rule());
        PolicySnapshot.HitCounts h = current.rule().hitCounts();
        return new PolicyCleanupGate.Current(latest.ruleComplete(), collectedAt, true, current.ambiguous(), current.rule().enabled(),
                version.ruleHash(), version.objectsHash(), h == null ? null : h.hits(), h == null ? null : h.lastHit(),
                PolicyHygiene.targetMissing(latest, h), latest.metadata().vendor());
    }

    /** The groups of a consolidation run for the report: the planned rule and the member definitions of the latest snapshot. */
    private List<Object> reportGroups(Run run) {
        Map<String, Object> selection = stepDetail(run, PolicyCleanupRunRepository.KIND_SELECTION, 1);
        Optional<Proposal> proposal = action(run, 1).flatMap(s -> ledger.find(s.proposalId()));
        Optional<PolicySnapshot> latest = evidence.find(run.header().policyId());
        if (proposal.isEmpty()) return List.of();
        Map<String, ItemRow> items = new HashMap<>();
        proposal.get().items().forEach(i -> items.put(i.itemId(), i));
        Index index = latest.map(Index::of).orElse(null);
        Map<Integer, Map<String, Object>> created = createdPins(run);
        List<Object> out = new ArrayList<>();
        for (Map<String, Object> group : storedGroups(selection)) {
            List<Rule> members = new ArrayList<>();
            String newName = null;
            for (String itemId : itemIds(group)) {
                ItemRow item = items.get(itemId);
                if (item == null || index == null) continue;
                Current current = index.byKey.get(item.ruleKey());
                if (current != null && !current.ambiguous()) members.add(current.rule());
                if (item.decisionReason() != null) newName = item.decisionReason();
            }
            Map<String, Object> row = new LinkedHashMap<>();
            // A member that is already deleted leaves the definition incomplete: nothing is reconstructed from a part.
            if (members.size() == itemIds(group).size() && !members.isEmpty()) {
                row.putAll(PolicyCleanupConsolidation.groupView(latest.get(), members, (String) group.get("differingCell"),
                        newName));
            }
            row.put("group", group.get("group"));
            row.put("groupSize", itemIds(group).size());
            row.put("placement", group.get("placement"));
            row.put("crossedRules", group.get("crossedRules"));
            Map<String, Object> pin = created.get(number(group.get("group")));
            row.put("newRuleObservation", pin == null ? PolicyProposalObservation.NOT_OBSERVED_YET : pin.get("observation"));
            if (pin != null) row.put("createdRuleNumber", pin.get("number"));
            out.add(row);
        }
        return out;
    }

    private static Map<String, Object> disabledPin(PolicySnapshot snapshot, Current current, ItemRow item) {
        Rule rule = current.rule();
        Map<String, Object> pin = new LinkedHashMap<>();
        RuleVersion version = RuleVersion.compute(snapshot, current.section(), rule);
        pin.put("ruleHash", version.ruleHash());
        pin.put("objectsHash", version.objectsHash());
        Rule enabled = new Rule(rule.id(), rule.uuid(), rule.number(), rule.name(), Boolean.TRUE, rule.source(),
                rule.destination(), rule.service(), rule.application(), rule.action(), rule.log(), rule.comment(), rule.extras(),
                rule.hitCounts());
        // Only the enabled flag may differ from what was approved.
        pin.put("changedBeyondDisable",
                !RuleVersion.compute(snapshot, current.section(), enabled).ruleHash().equals(item.ruleHashHex()));
        pin.putAll(counterFacts(current));
        return pin;
    }

    /** Every change of the run is observed and nothing was left behind: then, and only then, the run is complete. */
    private boolean complete(Run run) {
        if (PolicyCleanupObjectFlows.handles(run.header().flow())) return objects.complete(run);
        Optional<StepRow> first = action(run, 1);
        if (first.isEmpty()) return false;
        Optional<Proposal> one = ledger.find(first.get().proposalId());
        if (one.isEmpty()) return false;
        if (FLOW_CONSOLIDATION.equals(run.header().flow())) return consolidationComplete(run);
        if (PolicyCleanupLogFlows.NARROWING.equals(run.header().flow())) {
            return one.get().items().stream().allMatch(i -> KEEP.equals(i.optionKind())) || consolidationComplete(run);
        }
        if (PolicyCleanupLogFlows.LOG_FINDINGS.equals(run.header().flow())) return logs.complete(run, one.get());
        boolean needsDelete = false;
        for (ItemRow item : one.get().items()) {
            if (DISABLE.equals(item.optionKind())) needsDelete = true;
            else if (DELETE.equals(item.optionKind())
                    && !PolicyProposalRepository.REMOVAL_OBSERVED.equals(item.itemObservation())) return false;
            else if (MOVE.equals(item.optionKind())
                    && !PolicyProposalRepository.REORDER_OBSERVED.equals(item.itemObservation())) return false;
        }
        if (!needsDelete) return true;
        Optional<StepRow> second = action(run, 2);
        if (second.isEmpty()) return false;
        Map<String, Object> plan = detailOf(second.get());
        if (number(plan.get("held")) + number(plan.get("excluded")) > 0) return false;
        return ledger.find(second.get().proposalId()).map(p -> p.items().stream()
                .allMatch(i -> PolicyProposalRepository.REMOVAL_OBSERVED.equals(i.itemObservation()))).orElse(false);
    }

    /** Stage 3 approved, every group carried to it, and every member removal observed. */
    private boolean consolidationComplete(Run run) {
        Optional<StepRow> second = action(run, 2), third = action(run, 3);
        if (second.isEmpty() || third.isEmpty()) return false;
        for (StepRow stage : List.of(second.get(), third.get())) {
            Map<String, Object> plan = detailOf(stage);
            if (number(plan.get("held")) + number(plan.get("excluded")) > 0) return false;
        }
        return ledger.find(third.get().proposalId()).map(p -> p.items().stream()
                .allMatch(i -> PolicyProposalRepository.REMOVAL_OBSERVED.equals(i.itemObservation()))).orElse(false);
    }

    // ----------------------------------------------------------------- gate

    /** {@code group} is the consolidation group number; null in every other flow. */
    record Gated(ItemRow item, String ruleId, Current current, PolicyCleanupGate.Result result, Integer group) {
    }

    /** The gate in front of {@code stage} (2, or 3 of a consolidation): one row per rule of the stage before. */
    private List<Gated> gate(Run run, PolicySnapshot latest, int stage) {
        boolean consolidation = FLOW_CONSOLIDATION.equals(run.header().flow());
        if (consolidation && stage == 2) return memberGate(run, latest);
        boolean narrowing = PolicyCleanupLogFlows.NARROWING.equals(run.header().flow());
        if (narrowing && stage == 2) return logs.narrowGate(run, latest);
        if (PolicyCleanupLogFlows.LOG_FINDINGS.equals(run.header().flow())) return List.of();
        Optional<Proposal> proposal = action(run, stage - 1).flatMap(s -> ledger.find(s.proposalId()));
        if (proposal.isEmpty()) return List.of();
        Index index = Index.of(latest);
        Map<String, Map<String, Object>> pins = pins(run);
        Instant collectedAt = instant(latest.metadata().collectedAt());
        Map<String, Object> selection = stepDetail(run, PolicyCleanupRunRepository.KIND_SELECTION, 1);
        Instant selectedAt = instant((String) selection.get("collectedAt"));
        Map<String, Integer> groupOfRule = new HashMap<>();
        Map<Integer, String> mergedReasons = new HashMap<>();
        if (consolidation) {
            Map<Integer, Map<String, Object>> created = createdPins(run);
            Map<String, ItemRow> first = new HashMap<>();
            action(run, 1).flatMap(s -> ledger.find(s.proposalId()))
                    .ifPresent(p -> p.items().forEach(i -> first.put(i.itemId(), i)));
            for (Map<String, Object> group : storedGroups(selection)) {
                int number = number(group.get("group"));
                mergedReasons.put(number, mergedReason(latest, selection, group, created.get(number)));
                for (String itemId : itemIds(group)) {
                    if (first.containsKey(itemId)) groupOfRule.put(first.get(itemId).ruleKey(), number);
                }
            }
        }
        Map<Object, Map<?, ?>> selected = new HashMap<>();
        if (selection.get("items") instanceof List<?> rows) {
            for (Object value : rows) if (value instanceof Map<?, ?> row) selected.put(row.get("itemId"), row);
        }
        List<Gated> out = new ArrayList<>();
        for (ItemRow item : proposal.get().items()) {
            if (!DISABLE.equals(item.optionKind())) continue;
            Current current = index.byKey.get(item.ruleKey());
            Map<String, Object> stored = pins.get(item.itemId() + "|" + PolicyProposalRepository.DISABLE_OBSERVED);
            PolicyCleanupGate.Pin pin = stored == null || stored.get("ruleHash") == null ? null
                    : new PolicyCleanupGate.Pin((String) stored.get("ruleHash"), (String) stored.get("objectsHash"),
                            Boolean.TRUE.equals(stored.get("changedBeyondDisable")), longValue(stored.get("hits")),
                            (String) stored.get("lastHit"));
            PolicyCleanupGate.Current now;
            if (current == null) {
                now = new PolicyCleanupGate.Current(latest.ruleComplete(), collectedAt, false, false, null, null, null, null, null,
                        false, latest.metadata().vendor());
            } else {
                RuleVersion version = RuleVersion.compute(latest, current.section(), current.rule());
                PolicySnapshot.HitCounts h = current.rule().hitCounts();
                now = new PolicyCleanupGate.Current(latest.ruleComplete(), collectedAt, true, current.ambiguous(),
                        current.rule().enabled(), version.ruleHash(), version.objectsHash(), h == null ? null : h.hits(),
                        h == null ? null : h.lastHit(), PolicyHygiene.targetMissing(latest, h), latest.metadata().vendor());
            }
            // The first observation time is the one the waiting period counts from.
            Instant observedAt = stored == null ? item.observedAt() : instant((String) stored.get("observedAt"));
            String observation = stored == null ? item.itemObservation() : PolicyProposalRepository.DISABLE_OBSERVED;
            PolicyCleanupGate.Result result = PolicyCleanupGate.evaluate(observation, observedAt, run.header().waitDays(), pin, now);
            Map<?, ?> facts = selected.get(item.itemId());
            if (FLOW_SHADOWED.equals(run.header().flow()) && facts != null && !PARTIAL.equals(facts.get("category"))) {
                result = PolicyCleanupGate.shadowedButHit(result, longValue(facts.get("hits")), selectedAt, now);
            }
            if (narrowing) result = logs.narrowDeleteGate(run, latest, item, current, result, observedAt);
            Integer group = groupOfRule.get(item.ruleKey());
            if (group != null) result = PolicyCleanupGate.withMergedRule(result, mergedReasons.get(group));
            out.add(new Gated(item, current == null || current.ambiguous() ? null : current.rule().id(), current, result, group));
        }
        if (!consolidation) return out;
        Map<Integer, List<Gated>> groups = new LinkedHashMap<>();
        out.forEach(g -> groups.computeIfAbsent(g.group(), k -> new ArrayList<>()).add(g));
        return groups.values().stream().flatMap(rows -> groupAtomic(rows).stream()).toList();
    }

    /** The observation facts recorded so far, by {@code itemId|observation}. */
    private static Map<String, Map<String, Object>> pins(Run run) {
        Map<String, Map<String, Object>> out = new LinkedHashMap<>();
        for (StepRow s : run.steps()) {
            if (!PolicyCleanupRunRepository.KIND_OBSERVATION.equals(s.kind())) continue;
            if (detailOf(s).get("items") instanceof List<?> items) {
                for (Object value : items) {
                    @SuppressWarnings("unchecked")
                    Map<String, Object> pin = (Map<String, Object>) value;
                    out.putIfAbsent(pin.get("itemId") + "|" + pin.get("observation"), pin);
                }
            }
        }
        return out;
    }

    // ----------------------------------------------------------- candidates

    record Candidate(String ruleId, int number, String ruleName, String type, String grade, List<String> options,
            String defaultOption, boolean preselected, List<String> warnings, Map<String, Object> evidence) {
        String targetRuleId() {
            return (String) evidence.get("moveTargetRuleId");
        }

        Map<String, Object> view() {
            Map<String, Object> v = new LinkedHashMap<>();
            v.put("ruleId", ruleId);
            v.put("number", number);
            v.put("ruleName", ruleName);
            v.put("options", options);
            v.put("defaultOption", defaultOption);
            v.put("preselected", preselected);
            v.put("warnings", warnings);
            v.putAll(evidence);
            return v;
        }

        /** What the run stores about the rule: closed words, dates and numbers only, never a name. */
        Map<String, Object> facts() {
            Map<String, Object> v = new LinkedHashMap<>(evidence);
            v.remove("lastModifier");
            v.put("warnings", warnings);
            return v;
        }
    }

    record Candidates(List<Candidate> rows, Map<String, Integer> excluded, Instant countersCollectedAt, int offered) {
        Candidates(List<Candidate> rows, Map<String, Integer> excluded, Instant countersCollectedAt) {
            this(rows, excluded, countersCollectedAt, rows.size());
        }
    }

    private Candidates candidates(PolicySnapshot snapshot, String policyId, String flow, int thresholdDays) {
        if (FLOW_TIMED.equals(flow)) return timedCandidates(snapshot, thresholdDays);
        if (FLOW_SHADOWED.equals(flow)) return shadowedCandidates(snapshot);
        boolean unused = FLOW_UNUSED.equals(flow);
        PolicyInsights.Report report = evidence.insights(snapshot, unused ? thresholdDays : evidence.unusedDays());
        Map<String, Rule> rules = new HashMap<>();
        for (Section section : snapshot.sections()) for (Rule rule : section.rules()) rules.put(rule.id(), rule);
        List<PolicyInsights.Insight> found = report.insights().stream()
                .filter(i -> i.type().equals(unused ? "I10" : "I8") && !i.rules().isEmpty()).toList();
        Map<String, String> logs = unused
                ? evidence.logWords(policyId, found.stream().map(i -> i.rules().get(0).ruleId()).toList()) : Map.of();
        List<Candidate> rows = new ArrayList<>();
        Map<String, Integer> excluded = new LinkedHashMap<>();
        Instant counters = null;
        int timed = 0, younger = 0, unknownAge = 0;
        for (PolicyInsights.Insight insight : found) {
            var ref = insight.rules().get(0);
            Rule rule = rules.get(ref.ruleId());
            if (rule == null) continue;
            Map<String, Object> counter = insight.counter();
            Map<String, Object> facts = new LinkedHashMap<>();
            List<String> warnings = new ArrayList<>();
            boolean preselected = true;
            if (unused) {
                if (timed(snapshot, rule)) {
                    timed++;
                    continue;
                }
                for (String key : List.of("hits", "lastHit", "hitSource", "hitsCollectedAt", "observedDays", "unusedBasis", "createdAt",
                        "modifiedAt")) {
                    facts.put(key, counter.get(key));
                }
                for (String key : List.of("referenceAt", "referenceKind", "referenceOrEarlier", "recentMark", "changeHistory")) {
                    if (counter.get(key) != null) facts.put(key, counter.get(key));
                }
                // PO 2026-12-25: a rule added or changed within 90 days is not a removal candidate yet; it is never pre-selected.
                if (counter.get("recentMark") != null) {
                    warnings.add(RECENTLY_ADDED_OR_CHANGED);
                    preselected = false;
                }
                if (counter.get("changeHistory") != null) {
                    warnings.add(CHANGE_HISTORY_UNREADABLE);
                    preselected = false;
                }
                // PO 2026-12-23: a rule with no hit recorded is its own sub-list and is never pre-selected.
                if (noHit(facts)) {
                    warnings.add(NO_HIT_RECORDED);
                    preselected = false;
                }
                String log = logs.getOrDefault(rule.id(), LOGS_UNKNOWN);
                facts.put("logWord", log);
                if (SEEN_IN_LOGS.equals(log)) {
                    warnings.add(SEEN_IN_LOGS);
                    preselected = false;
                }
                if ("CP".equals(snapshot.metadata().vendor()) && !SEEN_IN_LOGS.equals(log)) warnings.add("CP_LOG_RETENTION");
                Instant at = instant(counter.get("hitsCollectedAt") instanceof String s ? s : null);
                if (at != null && (counters == null || at.isBefore(counters))) counters = at;
                rows.add(new Candidate(rule.id(), ref.number(), ref.name(), "I10", insight.grade(), List.of(DISABLE, DELETE, KEEP),
                        DISABLE, preselected, List.copyOf(warnings), facts));
                continue;
            }
            Object state = counter.get("disabledSinceState");
            if ("OBSERVED".equals(state)) {
                if (!(counter.get("observedDisabledDays") instanceof Number days)) {
                    unknownAge++;
                    continue;
                }
                if (days.longValue() < thresholdDays) {
                    younger++;
                    continue;
                }
            } else if ("FIRST_COLLECTION".equals(state)) {
                warnings.add("FIRST_COLLECTION");
                preselected = false;
            } else {
                unknownAge++;
                continue;
            }
            for (String key : List.of("disabledSinceState", "observedDisabledSince", "observedDisabledDays", "attributionState")) {
                facts.put(key, counter.get(key));
            }
            facts.put("lastModifier", counter.get("actorName"));
            rows.add(new Candidate(rule.id(), ref.number(), ref.name(), "I8", insight.grade(), List.of(DELETE, KEEP), DELETE,
                    preselected, List.copyOf(warnings), facts));
        }
        if (unused) {
            var observation = report.unusedObservation();
            excluded.put("TIMED_RULE", timed);
            excluded.put("UNDER_OBSERVATION", observation == null ? 0 : observation.underObservation());
            excluded.put("OBSERVATION_UNKNOWN", observation == null ? 0 : observation.unproven());
            excluded.put("NO_COUNTER", report.counts().hitsMissing());
            excluded.put("DISABLED_RULE", report.counts().disabledRules());
        } else {
            excluded.put("YOUNGER_THAN_THRESHOLD", younger);
            excluded.put("DISABLED_SINCE_UNKNOWN", unknownAge);
        }
        // Rule order: the screen splits the listed rules into its two sub-lists, so the list cap never hides one group behind the other.
        rows.sort(java.util.Comparator.comparingInt(Candidate::number).thenComparing(Candidate::ruleId));
        return new Candidates(rows, excluded, counters);
    }

    private static boolean noHit(Map<String, Object> facts) {
        return !(facts.get("lastHit") instanceof String last) || last.isBlank();
    }

    /** The display order of a timed run: what is ready for cleanup first, what cannot be read last. */
    private static final List<String> TIMED_ORDER = List.of(PolicyInsights.EXPIRED, PolicyInsights.EXPIRING_14D,
            PolicyInsights.BOUNDED, PolicyInsights.OPEN_ENDED, PolicyInsights.SCHEDULE_UNKNOWN);

    /**
     * Flow 6: the timed rules of the Expired queue and its read-only inventory. Only an expired rule is pre-selected. The run's
     * own horizon decides which rules that have not ended yet are "expiring"; the end date is the stored schedule's.
     */
    private Candidates timedCandidates(PolicySnapshot snapshot, int horizonDays) {
        PolicyInsights.Report report = evidence.insights(snapshot, evidence.unusedDays());
        Map<String, Rule> rules = rulesById(snapshot);
        Instant horizon = clock.instant().plus(Duration.ofDays(horizonDays));
        List<PolicyInsights.Insight> found = new ArrayList<>(report.insights());
        found.addAll(report.timedInventory());
        Map<String, Candidate> byRule = new LinkedHashMap<>();
        Set<String> disabled = new LinkedHashSet<>();
        Instant counters = null;
        for (PolicyInsights.Insight insight : found) {
            if (!"I9".equals(insight.type()) || insight.rules().isEmpty()) continue;
            var ref = insight.rules().get(0);
            Rule rule = rules.get(ref.ruleId());
            if (rule == null) continue;
            if (Boolean.FALSE.equals(rule.enabled())) {
                disabled.add(rule.id());
                continue;
            }
            Map<String, Object> counter = insight.counter();
            String subKind = String.valueOf(counter.get("scheduleSubKind"));
            Instant end = instant(counter.get("scheduleEnd") instanceof String s ? s : null);
            if (end != null && (PolicyInsights.BOUNDED.equals(subKind) || PolicyInsights.EXPIRING_14D.equals(subKind))) {
                subKind = end.isAfter(horizon) ? PolicyInsights.BOUNDED : PolicyInsights.EXPIRING_14D;
            }
            Map<String, Object> facts = new LinkedHashMap<>();
            facts.put("scheduleSubKind", subKind);
            for (String key : List.of("scheduleBound", "scheduleEnd", "timezoneKnown", "expiryMarginHours", "usedByRules", "hits",
                    "lastHit", "hitSource", "hitsCollectedAt")) {
                facts.put(key, counter.get(key));
            }
            Instant at = instant(counter.get("hitsCollectedAt") instanceof String s ? s : null);
            if (at != null && (counters == null || at.isBefore(counters))) counters = at;
            boolean expired = PolicyInsights.EXPIRED.equals(subKind);
            List<String> warnings = switch (subKind) {
                case PolicyInsights.EXPIRED -> List.of();
                case PolicyInsights.EXPIRING_14D -> List.of("SCHEDULE_NOT_ENDED");
                case PolicyInsights.SCHEDULE_UNKNOWN -> List.of("SCHEDULE_UNKNOWN");
                default -> List.of("SCHEDULE_ACTIVE");
            };
            Candidate candidate = new Candidate(rule.id(), ref.number(), ref.name(), "I9", insight.grade(), List.of(DISABLE, DELETE, KEEP),
                    expired ? DISABLE : KEEP, expired, warnings, facts);
            Candidate first = byRule.get(rule.id());
            if (first == null || TIMED_ORDER.indexOf(subKind) < TIMED_ORDER.indexOf(first.evidence().get("scheduleSubKind"))) {
                byRule.put(rule.id(), candidate);
            }
        }
        List<Candidate> rows = new ArrayList<>(byRule.values());
        rows.sort(java.util.Comparator.<Candidate>comparingInt(c -> TIMED_ORDER.indexOf(c.evidence().get("scheduleSubKind")))
                .thenComparingInt(Candidate::number).thenComparing(Candidate::ruleId));
        Map<String, Integer> excluded = new LinkedHashMap<>();
        excluded.put("DISABLED_RULE", disabled.size());
        return new Candidates(rows, excluded, counters);
    }

    /**
     * Flow 2: the proven rows of the Shadowed queue (I1, I2, I3 fully shadowed; I4 partly). Delete now is the default for a
     * redundant rule, disable then delete for a conflict or a partial shadow. Move above defaults to the first covering rule; a
     * partly shadowed rule is offered a move only where the engine proved one (I7).
     */
    private Candidates shadowedCandidates(PolicySnapshot snapshot) {
        PolicyInsights.Report report = evidence.insights(snapshot, evidence.unusedDays());
        Map<String, Rule> rules = rulesById(snapshot);
        Map<String, PolicyInsights.Insight> moves = new HashMap<>();
        for (PolicyInsights.Insight i : report.insights()) {
            if ("I7".equals(i.type()) && PolicyInsights.PROVEN.equals(i.grade()) && i.rules().size() > 1) {
                moves.put(i.rules().get(0).ruleId(), i);
            }
        }
        Map<String, Candidate> byRule = new LinkedHashMap<>();
        Set<String> disabled = new LinkedHashSet<>();
        Set<String> notEvaluable = new LinkedHashSet<>();
        Instant counters = null;
        // Report order is I1, I2, I3, I4: the first finding of a rule wins.
        for (PolicyInsights.Insight insight : report.insights()) {
            if (!Set.of("I1", "I2", "I3", "I4").contains(insight.type()) || insight.rules().isEmpty()) continue;
            var ref = insight.rules().get(0);
            Rule rule = rules.get(ref.ruleId());
            if (rule == null || byRule.containsKey(ref.ruleId())) continue;
            if (Boolean.FALSE.equals(rule.enabled())) {
                disabled.add(rule.id());
                continue;
            }
            if (!PolicyInsights.PROVEN.equals(insight.grade())) {
                notEvaluable.add(rule.id());
                continue;
            }
            String category = switch (insight.type()) {
                case "I1" -> REDUNDANT;
                case "I2" -> CONFLICT;
                case "I4" -> PARTIAL;
                default -> PolicyUnionCover.DIFFERENT.equals(insight.counter().get("coverAction"))
                        || PolicyUnionCover.INLINE_LAYER.equals(insight.counter().get("coverAction")) ? CONFLICT : REDUNDANT;
            };
            var covering = insight.rules().stream().skip(1).toList();
            Map<String, Object> facts = new LinkedHashMap<>();
            facts.put("category", category);
            facts.put("covering", covering.stream().limit(MAX_COVERING).map(PolicyInsights.RuleRef::number).toList());
            int unlisted = Math.max(0, covering.size() - MAX_COVERING)
                    + (insight.counter().get("moreOverlapping") instanceof Number n ? n.intValue() : 0);
            facts.put("moreCovering", unlisted);
            PolicySnapshot.HitCounts h = rule.hitCounts();
            facts.put("hits", h == null ? null : h.hits());
            facts.put("lastHit", h == null ? null : h.lastHit());
            facts.put("hitSource", h == null ? null : h.source());
            facts.put("hitsCollectedAt", h == null ? null : h.collectedAt());
            Instant at = instant(h == null ? null : h.collectedAt());
            if (at != null && (counters == null || at.isBefore(counters))) counters = at;
            PolicyInsights.RuleRef target = null;
            if (PARTIAL.equals(category)) {
                PolicyInsights.Insight move = moves.get(rule.id());
                if (move != null) {
                    target = move.rules().get(1);
                    facts.put("moveResult", move.counter().get("reorderResult"));
                }
            } else {
                target = covering.stream().filter(c -> rules.containsKey(c.ruleId()))
                        .min(java.util.Comparator.comparingInt(PolicyInsights.RuleRef::number)).orElse(null);
            }
            List<String> options = new ArrayList<>(List.of(DELETE, DISABLE));
            if (target != null) {
                facts.put("moveTargetRuleId", target.ruleId());
                facts.put("moveTargetNumber", target.number());
                options.add(MOVE);
            }
            options.add(KEEP);
            List<String> warnings = new ArrayList<>();
            if (CONFLICT.equals(category)) warnings.add("CONFLICT_INTENT");
            if (PARTIAL.equals(category)) warnings.add("PARTIAL_OVERLAP");
            // A fully shadowed rule cannot be hit in stored intent; a partly shadowed one can.
            if (!PARTIAL.equals(category) && h != null && h.hits() != null && h.hits() > 0) warnings.add(SHADOWED_BUT_HIT);
            byRule.put(rule.id(), new Candidate(rule.id(), ref.number(), ref.name(), insight.type(), insight.grade(),
                    List.copyOf(options), REDUNDANT.equals(category) ? DELETE : DISABLE,
                    REDUNDANT.equals(category) && !warnings.contains(SHADOWED_BUT_HIT), List.copyOf(warnings), facts));
        }
        List<Candidate> rows = new ArrayList<>(byRule.values());
        rows.sort(java.util.Comparator.comparingInt(Candidate::number).thenComparing(Candidate::ruleId));
        notEvaluable.removeAll(byRule.keySet());
        Map<String, Integer> excluded = new LinkedHashMap<>();
        excluded.put("NOT_EVALUABLE", notEvaluable.size());
        excluded.put("DISABLED_RULE", disabled.size());
        return new Candidates(rows, excluded, counters);
    }

    /** The existing stacked preview over the ticked partly-shadowed moves: each accepted move is applied before the next. */
    private static Map<String, Object> stackedPreview(PolicySnapshot snapshot, List<String> ruleIds) {
        Map<String, Object> fields = PolicyProposalView.computePreview(snapshot, ruleIds, List.of(), false).fields();
        Set<String> unproven = new LinkedHashSet<>(ruleIds);
        if (fields.get("steps") instanceof List<?> steps) {
            for (Object value : steps) {
                if (value instanceof Map<?, ?> step && Boolean.TRUE.equals(step.get("accepted"))
                        && step.get("subject") instanceof Map<?, ?> subject) {
                    unproven.remove(subject.get("ruleId"));
                }
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("packageVerdict", fields.get("packageVerdict"));
        out.put("moves", ruleIds.size());
        out.put("notProven", unproven.size());
        out.put("unprovenRuleIds", unproven);
        return out;
    }

    static Map<String, Rule> rulesById(PolicySnapshot snapshot) {
        Map<String, Rule> rules = new HashMap<>();
        for (Section section : snapshot.sections()) for (Rule rule : section.rules()) rules.put(rule.id(), rule);
        return rules;
    }

    private static int subKindCount(Candidates candidates, String subKind) {
        return (int) candidates.rows().stream().filter(c -> subKind.equals(c.evidence().get("scheduleSubKind"))).count();
    }

    private static String queue(String flow) {
        return switch (flow) {
            case FLOW_UNUSED -> "unused";
            case FLOW_TIMED -> "expired";
            case FLOW_SHADOWED -> "shadowed";
            case FLOW_CONSOLIDATION -> "reorder";
            case PolicyCleanupLogFlows.LOG_FINDINGS, PolicyCleanupLogFlows.NARROWING -> "broad";
            default -> "disabled";
        };
    }

    static String flowCode(String flow) {
        return "CLEANUP_" + flow;
    }

    private static String title(String flow) {
        return switch (flow) {
            case FLOW_UNUSED -> "unused rules";
            case FLOW_TIMED -> "timed rules";
            case FLOW_SHADOWED -> "shadowed rules";
            case FLOW_CONSOLIDATION -> "rule consolidation";
            case PolicyCleanupLogFlows.LOG_FINDINGS -> "unused members from logs";
            case PolicyCleanupLogFlows.NARROWING -> "catch-all narrowing";
            default -> "long-disabled rules";
        };
    }

    private static String effect(String flow, Candidate c, String option) {
        if (KEEP.equals(option)) return "NO_BEHAVIOUR_CHANGE";
        return switch (flow) {
            case FLOW_UNUSED -> "BEHAVIOUR_MAY_CHANGE";
            // An expired rule matches no new session in stored intent; any other schedule still may.
            case FLOW_TIMED -> PolicyInsights.EXPIRED.equals(c.evidence().get("scheduleSubKind"))
                    ? "NO_BEHAVIOUR_CHANGE" : "BEHAVIOUR_MAY_CHANGE";
            case FLOW_SHADOWED -> {
                Object category = c.evidence().get("category");
                if (!MOVE.equals(option)) yield PARTIAL.equals(category) ? "BEHAVIOUR_MAY_CHANGE" : "NO_BEHAVIOUR_CHANGE";
                if (CONFLICT.equals(category)) yield "BEHAVIOUR_MAY_CHANGE";
                yield PARTIAL.equals(category) && PolicyReorder.SAFE.equals(c.evidence().get("moveResult"))
                        ? "NO_BEHAVIOUR_CHANGE" : "VERDICT_SAFE_INSPECTION_CHANGES";
            }
            default -> "NO_BEHAVIOUR_CHANGE";
        };
    }

    static boolean timed(PolicySnapshot snapshot, Rule rule) {
        List<String> refs = new ArrayList<>(rule.extras().getOrDefault("time", List.of()));
        refs.addAll(rule.extras().getOrDefault("schedule", List.of()));
        if (refs.isEmpty()) return false;
        return refs.stream().noneMatch(id -> {
            PolicyObject o = snapshot.objects().get(id);
            return o != null && "any".equals(o.type());
        });
    }

    // ---------------------------------------------------------------- views

    private Map<String, Object> detail(Run run) {
        return detail(run, null);
    }

    private Map<String, Object> detail(Run run, Page page) {
        RunRow h = run.header();
        if (PolicyCleanupObjectFlows.handles(h.flow())) return objects.detail(run);
        Map<String, Object> view = headerView(h);
        boolean disabledOff = FLOW_LONG_DISABLED.equals(h.flow()) && !settings.get().disabledEnabled();
        view.put("flowEnabled", !disabledOff);
        view.put("stageCount", stageCount(h.flow()));
        view.put("steps", stepViews(run));
        String phase = h.state();
        if (!closed(h)) {
            Optional<PolicySnapshot> latest = evidence.find(h.policyId());
            boolean usable = latest.isPresent() && latest.get().ruleComplete();
            view.put("evidenceCollectedAt", latest.map(s -> s.metadata().collectedAt()).orElse(null));
            view.put("evidenceComplete", usable);
            if (action(run, 1).isEmpty()) {
                phase = "SELECTION";
                Map<String, Object> uploaded = uploadedLogScope(run);
                if (usable && !uploaded.isEmpty()) {
                    PolicyCleanupUploadedLog.selectionView(latest.get(), uploadedChoices, uploaded, view);
                } else if (usable && PolicyCleanupLogFlows.handles(h.flow())) {
                    logs.selectionView(latest.get(), h.flow(), view);
                } else if (usable && FLOW_CONSOLIDATION.equals(h.flow())) {
                    view.putAll(PolicyCleanupConsolidation.selectionView(latest.get()));
                } else if (usable && !disabledOff) {
                    // Without a page the list is always computed again, and what it found serves the pages read after it.
                    Candidates candidates = listed(latest.get(), h, page != null);
                    if (page == null) {
                        view.put("candidates", candidates.rows().stream().limit(PolicyProposalService.MAX_ITEMS).map(Candidate::view).toList());
                        view.put("candidatesTotal", candidates.rows().size());
                    } else {
                        pageView(h.flow(), candidates.rows(), page, view);
                    }
                    view.put("excluded", candidates.excluded());
                }
            } else {
                phase = "WAITING_OBSERVATION";
                int next = lastStage(run) + 1;
                Map<String, Object> uploadedRun = uploadedLogScope(run);
                if (!uploadedRun.isEmpty()) logs.uploadedPlanView(run, latest, uploadedChoices, uploadedRun, view);
                if (PolicyCleanupLogFlows.LOG_FINDINGS.equals(h.flow())) {
                    String objectPhase = next == 2 && latest.isPresent() ? logs.objectGateView(run, latest.get(), view) : null;
                    if (objectPhase != null) phase = objectPhase;
                } else if (next <= stageCount(h.flow()) && latest.isPresent()) {
                    List<Gated> gate = gate(run, latest.get(), next);
                    if (!gate.isEmpty()) {
                        view.put("gateStage", next);
                        boolean fromLog = !uploadedLogScope(run).isEmpty();
                        view.put("gate", gate.stream().map(g -> {
                            Map<String, Object> gateRow = gateView(g);
                            if (fromLog && missingPlanned(g) != null) gateRow.put("overridable", false);
                            return gateRow;
                        }).toList());
                        boolean unobserved = gate.stream().anyMatch(g -> PolicyCleanupGate.NOT_OBSERVED_YET.equals(g.result().reason())
                                || PolicyCleanupGate.MERGED_RULE_NOT_OBSERVED.equals(g.result().reason()));
                        boolean waiting = gate.stream().anyMatch(g -> g.result().checks().stream()
                                .anyMatch(c -> PolicyCleanupGate.WAITING_PERIOD.equals(c.reason())));
                        phase = !usable || unobserved ? "WAITING_OBSERVATION" : waiting ? "WAITING_PERIOD" : "GATE_READY";
                    }
                }
            }
        }
        view.put("phase", phase);
        view.put("statement", W0_STATEMENT);
        return view;
    }

    private record CachedCandidates(WeakReference<PolicySnapshot> snapshot, Instant at, Candidates candidates) {
    }

    /**
     * The candidates a run lists. A page click reuses the last computation while the stored snapshot is the same instance and it
     * is younger than five minutes; an approval never reads this, it computes again. The age covers what changes without a new
     * collection (usage ledger, the clock of a timed run).
     */
    private Candidates listed(PolicySnapshot snapshot, RunRow h, boolean reuse) {
        String key = h.policyId() + "|" + h.flow() + "|" + h.thresholdDays();
        Instant now = clock.instant();
        if (reuse) {
            synchronized (candidateCache) {
                CachedCandidates hit = candidateCache.get(key);
                if (hit != null && hit.snapshot().get() == snapshot
                        && Duration.between(hit.at(), now).abs().compareTo(CANDIDATE_CACHE_AGE) < 0) {
                    return hit.candidates();
                }
            }
        }
        // ponytail: two first requests at once both compute; the heavy bulkhead bounds them. Single flight if that is measured.
        Candidates computed = candidates(snapshot, h.policyId(), h.flow(), h.thresholdDays());
        synchronized (candidateCache) {
            candidateCache.put(key, new CachedCandidates(new WeakReference<>(snapshot), now, computed));
            if (candidateCache.size() > CANDIDATE_CACHE_ENTRIES) candidateCache.remove(candidateCache.keySet().iterator().next());
        }
        return computed;
    }

    /** One page of the candidates: the order and every count are over all of them, the filters only narrow what is paged. */
    private static void pageView(String flow, List<Candidate> all, Page page, Map<String, Object> view) {
        boolean unused = FLOW_UNUSED.equals(flow);
        List<Candidate> ordered = new ArrayList<>(all);
        // Rules with an old last hit first, then rules with no hit recorded; the sort is stable, so each keeps its rule order.
        if (unused) ordered.sort(Comparator.comparing((Candidate c) -> c.warnings().contains(NO_HIT_RECORDED)));
        String text = page.text().toLowerCase(Locale.ROOT);
        String number = text.startsWith("#") ? text.substring(1) : text;
        List<Candidate> filtered = ordered.stream()
                .filter(c -> !unused || page.lastHit() == null
                        || c.warnings().contains(NO_HIT_RECORDED) == NO_LAST_HIT.equals(page.lastHit()))
                .filter(c -> text.isEmpty() || !number.isEmpty() && String.valueOf(c.number()).contains(number)
                        || !page.numberOnly() && c.ruleName() != null && c.ruleName().toLowerCase(Locale.ROOT).contains(text))
                .toList();
        view.put("candidates", filtered.stream().skip(page.offset()).limit(page.limit()).map(Candidate::view).toList());
        view.put("candidatesTotal", all.size());
        view.put("candidatesFiltered", filtered.size());
        view.put("candidatesOffset", page.offset());
        view.put("candidatesLimit", page.limit());
        view.put("candidatesFilterScope", page.numberOnly() ? "NUMBER" : "NUMBER_AND_NAME");
        if (unused) {
            long noHit = all.stream().filter(c -> c.warnings().contains(NO_HIT_RECORDED)).count();
            view.put("candidatesOldLastHit", all.size() - noHit);
            view.put("candidatesNoHit", noHit);
        }
        if (FLOW_TIMED.equals(flow)) {
            Map<String, Integer> subKinds = new LinkedHashMap<>();
            for (Candidate c : all) subKinds.merge(String.valueOf(c.evidence().get("scheduleSubKind")), 1, Integer::sum);
            view.put("candidatesBySubKind", subKinds);
        }
        if (page.preselected()) {
            view.put("preselectedCandidates", ordered.stream().filter(Candidate::preselected).map(Candidate::view).toList());
        }
    }

    /** The ledger steps of a run as the body lists them: the chain, with the counts of the scope and of each approval. */
    static List<Object> stepViews(Run run) {
        List<Object> steps = new ArrayList<>();
        for (StepRow s : run.steps()) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("seq", s.seq());
            row.put("kind", s.kind());
            row.put("stage", s.stage());
            row.put("proposalId", s.proposalId());
            row.put("reportRunId", s.reportRunId());
            row.put("reportSha256", s.reportSha256Hex());
            row.put("reportExpiresAt", iso(s.reportExpiresAt()));
            row.put("actor", s.actor());
            row.put("occurredAt", iso(s.occurredAt()));
            if (PolicyCleanupRunRepository.KIND_SCOPE.equals(s.kind()) || PolicyCleanupRunRepository.KIND_ACTION.equals(s.kind())) {
                Map<String, Object> summary = new LinkedHashMap<>(detailOf(s));
                summary.remove("proposalDigest");
                row.put("summary", summary);
            }
            steps.add(row);
        }
        return steps;
    }

    /** The closed word of a planned rule that is missing or changed; null when all are there. */
    private static String missingPlanned(Gated g) {
        return g.result().checks().stream().map(PolicyCleanupGate.Check::reason)
                .filter(r -> r != null && r.startsWith("MERGED_RULE_")).findFirst().orElse(null);
    }

    private static Map<String, Object> gateView(Gated g) {
        Map<String, Object> v = new LinkedHashMap<>();
        v.put("itemId", g.item().itemId());
        if (g.group() != null) v.put("group", g.group());
        v.put("number", g.item().storedRuleNumber());
        v.put("ruleName", g.item().storedRuleName());
        v.put("result", g.result().result());
        v.put("reason", g.result().reason());
        v.put("note", g.result().note());
        v.put("earliestNextStage", iso(g.result().earliestNextStage()));
        v.put("overridable", g.ruleId() != null);
        v.put("checks", g.result().checks().stream().map(c -> {
            Map<String, Object> check = new LinkedHashMap<>();
            check.put("check", c.check());
            check.put("result", c.result());
            check.put("reason", c.reason());
            return check;
        }).toList());
        if (g.current() != null) v.putAll(counterFacts(g.current()));
        return v;
    }

    private static boolean hasThreshold(String flow) {
        return !FLOW_SHADOWED.equals(flow) && !FLOW_CONSOLIDATION.equals(flow) && !PolicyCleanupObjectFlows.handles(flow)
                && !PolicyCleanupLogFlows.handles(flow);
    }

    /** An object run has no waiting period: its gate is the observed change itself. */
    private static Integer waitDays(RunRow h) {
        return PolicyCleanupObjectFlows.handles(h.flow()) ? null : h.waitDays();
    }

    private static Integer threshold(RunRow h) {
        return hasThreshold(h.flow()) ? h.thresholdDays() : null;
    }

    static Map<String, Object> headerView(RunRow h) {
        Map<String, Object> v = new LinkedHashMap<>();
        v.put("runId", h.runId());
        v.put("correlationId", h.correlationId());
        v.put("policyId", h.policyId());
        v.put("vendor", h.vendor());
        v.put("flow", h.flow());
        v.put("thresholdDays", threshold(h));
        v.put("waitDays", waitDays(h));
        v.put("snapshotCollectedAt", iso(h.snapshotCollectedAt()));
        v.put("countersCollectedAt", iso(h.countersCollectedAt()));
        v.put("runState", h.state());
        v.put("closeReason", h.closeReason());
        v.put("createdBy", h.createdBy());
        v.put("createdAt", iso(h.createdAt()));
        v.put("closedBy", h.closedBy());
        v.put("closedAt", iso(h.closedAt()));
        return v;
    }

    // ----------------------------------------------------------- internals

    /** One rule of the latest snapshot by history rule key. */
    record Current(Section section, Rule rule, boolean ambiguous) {
    }

    record Index(Map<String, Current> byKey) {
        static Index of(PolicySnapshot snapshot) {
            Map<String, Current> byKey = new HashMap<>();
            for (Section section : snapshot.sections()) {
                for (Rule rule : section.rules()) {
                    byKey.merge(PolicyDisabledRuleFacts.historyRuleKey(section, rule), new Current(section, rule, false),
                            (first, second) -> new Current(first.section(), first.rule(), true));
                }
            }
            return new Index(byKey);
        }
    }

    static Map<String, Object> counterFacts(Current current) {
        PolicySnapshot.HitCounts h = current.rule().hitCounts();
        Map<String, Object> v = new LinkedHashMap<>();
        v.put("hits", h == null ? null : h.hits());
        v.put("lastHit", h == null ? null : h.lastHit());
        v.put("hitSource", h == null ? null : h.source());
        v.put("hitsCollectedAt", h == null ? null : h.collectedAt());
        return v;
    }

    static Map<String, Object> item(String ruleId, String queue, String type, String grade, List<String> codes,
            String option, String effect, List<String> warnings, Object reason) {
        Map<String, Object> item = new LinkedHashMap<>();
        item.put("ruleId", ruleId);
        item.put("findingQueue", queue);
        item.put("insightType", type);
        item.put("evidenceGrade", grade);
        item.put("evidenceCodes", codes);
        item.put("optionKind", option);
        item.put("changeEffect", effect);
        item.put("policyWarnings", warnings);
        if (reason != null) item.put("decisionReason", reason);
        return item;
    }

    record ItemView(String itemId, String option) {
    }

    static Map<String, ItemView> storedItems(Map<String, Object> proposal) {
        Map<String, ItemView> out = new HashMap<>();
        for (Object value : (List<?>) proposal.get("items")) {
            Map<?, ?> row = (Map<?, ?>) value;
            out.put((String) row.get("ruleId"), new ItemView((String) row.get("itemId"), (String) row.get("optionKind")));
        }
        return out;
    }

    static int stageCount(String flow) {
        if (PolicyCleanupObjectFlows.handles(flow)) return PolicyCleanupObjectFlows.stageCount(flow);
        return FLOW_CONSOLIDATION.equals(flow) || PolicyCleanupLogFlows.NARROWING.equals(flow) ? 3
                : FLOW_LONG_DISABLED.equals(flow) ? 1 : 2;
    }

    static int lastStage(Run run) {
        return run.steps().stream().filter(s -> PolicyCleanupRunRepository.KIND_ACTION.equals(s.kind()))
                .mapToInt(StepRow::stage).max().orElse(0);
    }

    static Optional<StepRow> action(Run run, int stage) {
        return reportStep(run, PolicyCleanupRunRepository.KIND_ACTION, stage);
    }

    private static Optional<StepRow> reportStep(Run run, String kind, int stage) {
        return run.steps().stream().filter(s -> kind.equals(s.kind()) && s.stage() != null && s.stage() == stage).findFirst();
    }

    static Map<String, Object> stepDetail(Run run, String kind, int stage) {
        return reportStep(run, kind, stage).map(PolicyCleanupRunService::detailOf).orElse(Map.of());
    }

    @SuppressWarnings("unchecked")
    static Map<String, Object> detailOf(StepRow step) {
        try {
            return JSON.readValue(step.detailJson() == null ? "{}" : step.detailJson(), LinkedHashMap.class);
        } catch (JsonProcessingException unreadable) {
            throw new IllegalStateException("A stored cleanup step is not readable", unreadable);
        }
    }

    static StepRow step(String runId, String kind, Integer stage, String proposalId, Map<String, Object> detail,
            String actor, Instant at) {
        try {
            return new StepRow(UUID.randomUUID().toString(), runId, 0, kind, stage, proposalId, null, null, null, null, null,
                    JSON.writeValueAsString(detail), actor, at);
        } catch (JsonProcessingException unwritable) {
            throw new IllegalStateException("A cleanup step cannot be written", unwritable);
        }
    }

    private static String versionLines(PolicySnapshot snapshot) {
        StringBuilder lines = new StringBuilder();
        for (Section section : snapshot.sections()) {
            for (Rule rule : section.rules()) {
                RuleVersion version = RuleVersion.compute(snapshot, section, rule);
                lines.append(rule.id()).append('|').append(version.ruleHash()).append('|').append(version.objectsHash()).append('\n');
            }
        }
        return lines.toString();
    }

    static String sha256(String text) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(text.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException impossible) {
            throw new IllegalStateException(impossible);
        }
    }

    private int defaultUnusedThreshold() {
        return Math.min(MAX_THRESHOLD_DAYS, Math.max(PolicyInsights.UNUSED_MINIMUM_DAYS, evidence.unusedDays()));
    }

    private Optional<Run> load(String runId) {
        try {
            return runId == null || runId.length() != 36 || !UUID.fromString(runId).toString().equals(runId)
                    ? Optional.empty() : runs.find(runId);
        } catch (IllegalArgumentException notAnId) {
            return Optional.empty();
        }
    }

    static boolean closed(RunRow header) {
        return !PolicyCleanupRunRepository.OPEN.equals(header.state())
                && !PolicyCleanupRunRepository.STAGE_APPROVED.equals(header.state());
    }

    static Integer integer(Object value, Integer fallback) {
        if (value == null) return fallback;
        return value instanceof Integer i ? i : null;
    }

    static int number(Object value) {
        return value instanceof Number n ? n.intValue() : 0;
    }

    private static Long longValue(Object value) {
        return value instanceof Number n ? n.longValue() : null;
    }

    static Instant instant(String text) {
        try {
            return text == null ? null : Instant.parse(text);
        } catch (RuntimeException unreadable) {
            return null;
        }
    }

    static String iso(Instant at) {
        return at == null ? null : at.toString();
    }

    private static boolean validId(String id) {
        return id != null && !id.isEmpty() && id.length() <= 200 && id.chars().noneMatch(Character::isISOControl);
    }

    static Map<String, Object> wrap(Map<String, Object> run) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("cleanupRun", Objects.requireNonNull(run));
        return body;
    }

    private static Answer flowDisabled() {
        return fail(409, "FLOW_DISABLED", "Cleanup of long-disabled rules is switched off in the policy settings.");
    }

    static Answer stateRefusal() {
        return fail(409, "CLEANUP_STATE_NOT_ALLOWED", "This run is not in a state that allows that step.");
    }

    private static Answer notFound() {
        return fail(404, "CLEANUP_RUN_NOT_FOUND", "No such cleanup run.");
    }

    static Answer ok(Map<String, Object> body) {
        return new Answer(body, null);
    }

    static Answer fail(int status, String code, String message) {
        return new Answer(null, new Refusal(status, code, message));
    }
}
