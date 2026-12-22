package com.securityexpert.nexus.ui2.service.policy;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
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
 * delete) and Flow 7 (long-disabled rules: one delete stage). Every stage is approved as an ordinary change proposal; the run
 * links the proposals and the report digests. <b>W0: nothing here contacts a device</b>: an administrator applies each plan by
 * hand and a later policy collection verifies it. Candidates come from the insights the screen already shows.
 */
public class PolicyCleanupRunService {
    public static final String FLOW_UNUSED = "UNUSED";
    public static final String FLOW_LONG_DISABLED = "LONG_DISABLED";
    public static final String OBSERVE_ACTOR = "system:policy-cleanup-observer";
    public static final String W0_STATEMENT = "Overwatch has not changed any firewall or management server. The administrator "
            + "applies this plan; Overwatch verifies it from the next complete policy collection.";
    static final int MAX_THRESHOLD_DAYS = 3650;

    private static final String DISABLE = "DISABLE_RULE", DELETE = "DELETE_RULE", KEEP = "KEEP_WITH_REASON";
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
    }

    /** One report link of the chain, as the report service produced it. */
    public record ReportRef(String reportRunId, String sha256, Instant generatedAt, Instant expiresAt) {
    }

    /** What the report of one stage renders: a queue report (stage 0) or one proposal. */
    public record ReportTarget(int stage, boolean finalReport, String policyId, String proposalId, String findingQueue,
            Integer unusedDays) {
    }

    private final PolicyCleanupRunRepository runs;
    private final PolicyProposalService proposals;
    private final PolicyProposalRepository ledger;
    private final Evidence evidence;
    private final Supplier<PolicyScheduleSettingsService.Cleanup> settings;
    private final Clock clock;
    private final Map<String, Object> locks = new ConcurrentHashMap<>();

    PolicyCleanupRunService(PolicyCleanupRunRepository runs, PolicyProposalService proposals, PolicyProposalRepository ledger,
            Evidence evidence, Supplier<PolicyScheduleSettingsService.Cleanup> settings, Clock clock) {
        this.runs = runs;
        this.proposals = proposals;
        this.ledger = ledger;
        this.evidence = evidence;
        this.settings = settings;
        this.clock = clock;
    }

    // ---------------------------------------------------------------- reads

    public Answer list(String policyId) {
        if (!validId(policyId)) return fail(400, "CLEANUP_POLICY_INVALID", "The policy id is not valid.");
        List<Object> rows = new ArrayList<>();
        for (RunRow row : runs.list(policyId)) rows.add(headerView(row));
        PolicyScheduleSettingsService.Cleanup cleanup = settings.get();
        Map<String, Object> defaults = new LinkedHashMap<>();
        defaults.put("unusedThresholdDays", defaultUnusedThreshold());
        defaults.put("minimumUnusedDays", PolicyInsights.UNUSED_MINIMUM_DAYS);
        defaults.put("waitDays", cleanup.waitDays());
        defaults.put("disabledCleanupEnabled", cleanup.disabledEnabled());
        defaults.put("disabledCleanupDays", cleanup.disabledDays());
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("cleanupRuns", rows);
        body.put("cleanupRunDefaults", defaults);
        body.put("cleanupRunsNote", rows.size() >= PolicyCleanupRunRepository.MAX_LIST
                ? "Newest " + PolicyCleanupRunRepository.MAX_LIST + " cleanup runs of this policy; older ones are not listed."
                : "All stored cleanup runs of this policy.");
        return ok(body);
    }

    public Answer get(String runId) {
        Optional<Run> found = load(runId);
        if (found.isEmpty()) return notFound();
        return ok(wrap(detail(found.get())));
    }

    // --------------------------------------------------------------- writes

    /** A new OPEN run: the scope (policy, flow, threshold, waiting days) and what was eligible and excluded at that collection. */
    public Answer create(String actor, String policyId, Map<String, Object> body) {
        if (!validId(policyId)) return fail(400, "CLEANUP_POLICY_INVALID", "The policy id is not valid.");
        Object flowValue = body == null ? null : body.get("flow");
        if (!FLOW_UNUSED.equals(flowValue) && !FLOW_LONG_DISABLED.equals(flowValue)) {
            return fail(400, "CLEANUP_FLOW_INVALID", "The flow is UNUSED or LONG_DISABLED.");
        }
        String flow = (String) flowValue;
        PolicyScheduleSettingsService.Cleanup cleanup = settings.get();
        if (FLOW_LONG_DISABLED.equals(flow) && !cleanup.disabledEnabled()) return flowDisabled();
        Integer threshold = integer(body.get("thresholdDays"),
                FLOW_UNUSED.equals(flow) ? defaultUnusedThreshold() : cleanup.disabledDays());
        if (threshold == null || threshold < 1 || threshold > MAX_THRESHOLD_DAYS) {
            return fail(400, "CLEANUP_THRESHOLD_INVALID", "The threshold is 1 to " + MAX_THRESHOLD_DAYS + " days.");
        }
        if (FLOW_UNUSED.equals(flow) && threshold < PolicyInsights.UNUSED_MINIMUM_DAYS) {
            return fail(400, "THRESHOLD_BELOW_MINIMUM", "Unused rules are offered only after at least "
                    + PolicyInsights.UNUSED_MINIMUM_DAYS + " observed days.");
        }
        Integer wait = integer(body.get("waitDays"), cleanup.waitDays());
        if (wait == null || wait < 1 || wait > 90) return fail(400, "CLEANUP_WAIT_INVALID", "The waiting period is 1 to 90 days.");
        Optional<PolicySnapshot> latest = evidence.find(policyId);
        if (latest.isEmpty()) return fail(404, "CLEANUP_POLICY_NOT_FOUND", "No stored snapshot of this policy.");
        PolicySnapshot snapshot = latest.get();
        PolicySnapshot.Metadata meta = snapshot.metadata();
        if (!RuleVersion.VENDORS.contains(meta.vendor())) {
            return fail(400, "CLEANUP_VENDOR_UNSUPPORTED", "Cleanup runs are recorded for Check Point and Palo Alto packages only.");
        }
        Instant collectedAt = instant(meta.collectedAt());
        if (!snapshot.ruleComplete() || collectedAt == null) {
            return fail(409, "SNAPSHOT_NOT_COMPLETE", "The stored policy snapshot is not complete; a cleanup run needs a complete snapshot.");
        }
        Candidates candidates = candidates(snapshot, policyId, flow, threshold);
        Instant now = clock.instant();
        String runId = UUID.randomUUID().toString();
        RunRow header = new RunRow(runId, UUID.randomUUID().toString(), flow, policyId, meta.sourceId(), meta.containerId(),
                meta.vendor(), threshold, wait, collectedAt, true, sha256(versionLines(snapshot)), candidates.countersCollectedAt(),
                PolicyCleanupRunRepository.OPEN, null, actor, now, now, null, null);
        Map<String, Object> scope = new LinkedHashMap<>();
        scope.put("candidates", candidates.rows().size());
        scope.put("excluded", candidates.excluded());
        scope.put("collectedAt", collectedAt.toString());
        Run created = runs.create(actor, header,
                List.of(step(runId, PolicyCleanupRunRepository.KIND_SCOPE, null, null, scope, actor, now)));
        return ok(wrap(detail(created)));
    }

    /**
     * Approves one stage: stage 1 from the eligible candidates of the latest collection, stage 2 (unused rules only) from the
     * rules stage 1 disabled, through the gate. A held item is left out unless the operator overrides it with a reason.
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
            return stage == 1 ? approveFirst(actor, run, body) : approveDelete(actor, run, body);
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
        if (!(body.get("selections") instanceof List<?> selections) || selections.isEmpty()
                || selections.size() > PolicyProposalService.MAX_ITEMS) {
            return fail(400, "CLEANUP_SELECTION_INVALID", "A stage needs 1 to " + PolicyProposalService.MAX_ITEMS + " selected rules.");
        }
        List<Map<String, Object>> items = new ArrayList<>();
        Map<String, Candidate> chosen = new LinkedHashMap<>();
        for (Object value : selections) {
            if (!(value instanceof Map<?, ?> selection) || !(selection.get("ruleId") instanceof String ruleId)) {
                return fail(400, "CLEANUP_SELECTION_INVALID", "Every selection names a rule and an option.");
            }
            Candidate c = byRule.get(ruleId);
            if (c == null || chosen.put(ruleId, c) != null) {
                return fail(409, "CANDIDATE_NOT_OFFERED", "A selected rule is not offered by the latest stored collection, or is selected twice.");
            }
            String option = selection.get("option") instanceof String s ? s : c.defaultOption();
            if (!c.options().contains(option)) return fail(400, "CLEANUP_SELECTION_INVALID", "That option is not offered for this flow.");
            boolean unused = FLOW_UNUSED.equals(run.header().flow());
            String effect = KEEP.equals(option) || !unused ? "NO_BEHAVIOUR_CHANGE" : "BEHAVIOUR_MAY_CHANGE";
            items.add(item(ruleId, unused ? "unused" : "disabled", unused ? "I10" : "I8", c.grade(),
                    List.of(unused ? "CLEANUP_UNUSED" : "CLEANUP_LONG_DISABLED"), option, effect, c.warnings(), selection.get("reason")));
        }
        Answer approved = propose(actor, run, 1, items, body.get("changeTicketRef"));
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
        Map<String, Object> plan = new LinkedHashMap<>();
        plan.put("options", options);
        plan.put("notSelected", candidates.rows().size() - chosen.size());
        return appendStage(actor, run, 1, approved, selection, plan);
    }

    private Answer approveDelete(String actor, Run run, Map<String, Object> body) {
        Optional<PolicySnapshot> latest = evidence.find(run.header().policyId());
        if (latest.isEmpty() || !latest.get().ruleComplete()) {
            return fail(409, "SNAPSHOT_NOT_COMPLETE", "The latest stored policy snapshot is not complete; an approval needs a complete snapshot.");
        }
        List<Gated> gate = gate(run, latest.get());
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
            if (override && gone) {
                return fail(409, "CANDIDATE_NOT_OFFERED", "A rule that is no longer in the policy has nothing to delete.");
            }
            boolean include = !gone && !excluded.contains(id) && (pass || override);
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("previousItemId", id);
            row.put("number", g.item().storedRuleNumber());
            row.put("result", g.result().result());
            if (g.result().reason() != null) row.put("reason", g.result().reason());
            row.put("included", include);
            row.put("overridden", include && !pass);
            results.add(row);
            if (!include) {
                if (gone) continue;
                if (excluded.contains(id)) left++;
                else held++;
                continue;
            }
            List<String> warnings = pass ? List.of() : List.of("GATE_OVERRIDE", g.result().reason());
            items.add(item(g.ruleId(), "unused", "I10", g.item().evidenceGrade(),
                    List.of("CLEANUP_UNUSED", pass ? "GATE_PASS" : "GATE_OVERRIDE"), DELETE, "NO_BEHAVIOUR_CHANGE", warnings,
                    pass ? null : overrides.get(id)));
            chosen.put(g.ruleId(), g);
        }
        if (!gateIds.containsAll(overrides.keySet())) {
            return fail(409, "CANDIDATE_NOT_OFFERED", "An override names an item that is not in this stage.");
        }
        if (items.isEmpty()) {
            return fail(409, "NOTHING_TO_APPROVE", "No rule passes the gate and none is overridden; nothing to approve.");
        }
        Answer approved = propose(actor, run, 2, items, body.get("changeTicketRef"));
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
            fact.put("option", DELETE);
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
        Map<String, Object> plan = new LinkedHashMap<>();
        plan.put("options", Map.of(DELETE, items.size()));
        plan.put("held", held);
        plan.put("excluded", left);
        plan.put("overridden", (int) results.stream().filter(r -> Boolean.TRUE.equals(((Map<?, ?>) r).get("overridden"))).count());
        return appendStage(actor, run, 2, approved, selection, plan);
    }

    private Answer appendStage(String actor, Run run, int stage, Answer approved, Map<String, Object> selection,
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

    private Answer propose(String actor, Run run, int stage, List<Map<String, Object>> items, Object ticket) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("title", "Cleanup run: " + (FLOW_UNUSED.equals(run.header().flow()) ? "unused rules" : "long-disabled rules")
                + ", stage " + stage + " of " + stageCount(run.header().flow()));
        if (ticket != null && !"".equals(ticket)) body.put("changeTicketRef", ticket);
        body.put("items", items);
        return proposals.proposeAndApprove(actor, run.header().policyId(), body);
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
            boolean unused = FLOW_UNUSED.equals(run.header().flow());
            return new Target(new ReportTarget(0, isFinal, run.header().policyId(), null, unused ? "unused" : "disabled",
                    unused ? run.header().thresholdDays() : null), null);
        }
        Optional<StepRow> action = action(run, number);
        if (action.isEmpty()) {
            return new Target(null, new Refusal(409, "STAGE_NOT_APPROVED", "That stage is not approved yet."));
        }
        return new Target(new ReportTarget(number, isFinal, run.header().policyId(), action.get().proposalId(), null, null), null);
    }

    public record Target(ReportTarget target, Refusal refusal) {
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
        block.put("thresholdDays", h.thresholdDays());
        block.put("waitDays", h.waitDays());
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
        block.put("counters", selection.getOrDefault("items", List.of()));
        block.put("gate", selection.getOrDefault("gate", List.of()));
        Map<String, Object> plan = stepDetail(run, PolicyCleanupRunRepository.KIND_ACTION, stage);
        for (String key : List.of("notSelected", "held", "excluded", "overridden")) {
            if (plan.containsKey(key)) block.put(key, plan.get(key));
        }
        if (stage > 1) {
            Map<String, String> observed = new LinkedHashMap<>();
            action(run, stage - 1).flatMap(s -> ledger.find(s.proposalId()))
                    .ifPresent(p -> p.items().forEach(i -> observed.put(i.itemId(), i.itemObservation())));
            block.put("previousObservations", observed);
        }
        block.put("hasNextStage", stage < stageCount(h.flow()) && !closed(h));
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
                    String key = item.itemId() + "|" + item.itemObservation();
                    if (!disabled && !removed || recorded.contains(key)) continue;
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
            boolean done = complete(run);
            if (steps.isEmpty() && !done) return false;
            if (done) {
                steps.add(step(runId, PolicyCleanupRunRepository.KIND_CLOSE, null, null,
                        Map.of("state", PolicyCleanupRunRepository.CLOSED_COMPLETE), OBSERVE_ACTOR, now));
            }
            return runs.append(OBSERVE_ACTOR, runId, steps, done ? PolicyCleanupRunRepository.CLOSED_COMPLETE : null, null, now)
                    .isPresent();
        }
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
        Optional<StepRow> first = action(run, 1);
        if (first.isEmpty()) return false;
        Optional<Proposal> one = ledger.find(first.get().proposalId());
        if (one.isEmpty()) return false;
        boolean needsDelete = false;
        for (ItemRow item : one.get().items()) {
            if (DISABLE.equals(item.optionKind())) needsDelete = true;
            else if (DELETE.equals(item.optionKind())
                    && !PolicyProposalRepository.REMOVAL_OBSERVED.equals(item.itemObservation())) return false;
        }
        if (!needsDelete) return true;
        Optional<StepRow> second = action(run, 2);
        if (second.isEmpty()) return false;
        Map<String, Object> plan = detailOf(second.get());
        if (number(plan.get("held")) + number(plan.get("excluded")) > 0) return false;
        return ledger.find(second.get().proposalId()).map(p -> p.items().stream()
                .allMatch(i -> PolicyProposalRepository.REMOVAL_OBSERVED.equals(i.itemObservation()))).orElse(false);
    }

    // ----------------------------------------------------------------- gate

    private record Gated(ItemRow item, String ruleId, Current current, PolicyCleanupGate.Result result) {
    }

    private List<Gated> gate(Run run, PolicySnapshot latest) {
        Optional<Proposal> proposal = action(run, 1).flatMap(s -> ledger.find(s.proposalId()));
        if (proposal.isEmpty()) return List.of();
        Index index = Index.of(latest);
        Map<String, Map<String, Object>> pins = pins(run);
        Instant collectedAt = instant(latest.metadata().collectedAt());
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
            out.add(new Gated(item, current == null || current.ambiguous() ? null : current.rule().id(), current,
                    PolicyCleanupGate.evaluate(observation, observedAt, run.header().waitDays(), pin, now)));
        }
        return out;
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

    private record Candidate(String ruleId, int number, String ruleName, String grade, List<String> options, String defaultOption,
            boolean preselected, List<String> warnings, Map<String, Object> evidence) {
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

    private record Candidates(List<Candidate> rows, Map<String, Integer> excluded, Instant countersCollectedAt) {
    }

    private Candidates candidates(PolicySnapshot snapshot, String policyId, String flow, int thresholdDays) {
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
                for (String key : List.of("hits", "lastHit", "hitSource", "hitsCollectedAt", "observedDays")) {
                    facts.put(key, counter.get(key));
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
                rows.add(new Candidate(rule.id(), ref.number(), ref.name(), insight.grade(), List.of(DISABLE, DELETE, KEEP), DISABLE,
                        preselected, List.copyOf(warnings), facts));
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
            rows.add(new Candidate(rule.id(), ref.number(), ref.name(), insight.grade(), List.of(DELETE, KEEP), DELETE,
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
        rows.sort(java.util.Comparator.comparingInt(Candidate::number).thenComparing(Candidate::ruleId));
        return new Candidates(rows, excluded, counters);
    }

    private static boolean timed(PolicySnapshot snapshot, Rule rule) {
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
        RunRow h = run.header();
        Map<String, Object> view = headerView(h);
        boolean disabledOff = FLOW_LONG_DISABLED.equals(h.flow()) && !settings.get().disabledEnabled();
        view.put("flowEnabled", !disabledOff);
        view.put("stageCount", stageCount(h.flow()));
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
        view.put("steps", steps);
        String phase = h.state();
        if (!closed(h)) {
            Optional<PolicySnapshot> latest = evidence.find(h.policyId());
            boolean usable = latest.isPresent() && latest.get().ruleComplete();
            view.put("evidenceCollectedAt", latest.map(s -> s.metadata().collectedAt()).orElse(null));
            view.put("evidenceComplete", usable);
            if (action(run, 1).isEmpty()) {
                phase = "SELECTION";
                if (usable && !disabledOff) {
                    Candidates candidates = candidates(latest.get(), h.policyId(), h.flow(), h.thresholdDays());
                    view.put("candidates", candidates.rows().stream().limit(PolicyProposalService.MAX_ITEMS).map(Candidate::view).toList());
                    view.put("candidatesTotal", candidates.rows().size());
                    view.put("excluded", candidates.excluded());
                }
            } else {
                phase = "WAITING_OBSERVATION";
                if (action(run, 2).isEmpty() && stageCount(h.flow()) == 2 && latest.isPresent()) {
                    List<Gated> gate = gate(run, latest.get());
                    if (!gate.isEmpty()) {
                        view.put("gate", gate.stream().map(g -> gateView(g)).toList());
                        boolean unobserved = gate.stream().anyMatch(g -> PolicyCleanupGate.NOT_OBSERVED_YET.equals(g.result().reason()));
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

    private static Map<String, Object> gateView(Gated g) {
        Map<String, Object> v = new LinkedHashMap<>();
        v.put("itemId", g.item().itemId());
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

    private static Map<String, Object> headerView(RunRow h) {
        Map<String, Object> v = new LinkedHashMap<>();
        v.put("runId", h.runId());
        v.put("correlationId", h.correlationId());
        v.put("policyId", h.policyId());
        v.put("vendor", h.vendor());
        v.put("flow", h.flow());
        v.put("thresholdDays", h.thresholdDays());
        v.put("waitDays", h.waitDays());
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
    private record Current(Section section, Rule rule, boolean ambiguous) {
    }

    private record Index(Map<String, Current> byKey) {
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

    private static Map<String, Object> counterFacts(Current current) {
        PolicySnapshot.HitCounts h = current.rule().hitCounts();
        Map<String, Object> v = new LinkedHashMap<>();
        v.put("hits", h == null ? null : h.hits());
        v.put("lastHit", h == null ? null : h.lastHit());
        v.put("hitSource", h == null ? null : h.source());
        v.put("hitsCollectedAt", h == null ? null : h.collectedAt());
        return v;
    }

    private static Map<String, Object> item(String ruleId, String queue, String type, String grade, List<String> codes,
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

    private record ItemView(String itemId, String option) {
    }

    private static Map<String, ItemView> storedItems(Map<String, Object> proposal) {
        Map<String, ItemView> out = new HashMap<>();
        for (Object value : (List<?>) proposal.get("items")) {
            Map<?, ?> row = (Map<?, ?>) value;
            out.put((String) row.get("ruleId"), new ItemView((String) row.get("itemId"), (String) row.get("optionKind")));
        }
        return out;
    }

    private static int stageCount(String flow) {
        return FLOW_UNUSED.equals(flow) ? 2 : 1;
    }

    private static int lastStage(Run run) {
        return run.steps().stream().filter(s -> PolicyCleanupRunRepository.KIND_ACTION.equals(s.kind()))
                .mapToInt(StepRow::stage).max().orElse(0);
    }

    private static Optional<StepRow> action(Run run, int stage) {
        return reportStep(run, PolicyCleanupRunRepository.KIND_ACTION, stage);
    }

    private static Optional<StepRow> reportStep(Run run, String kind, int stage) {
        return run.steps().stream().filter(s -> kind.equals(s.kind()) && s.stage() != null && s.stage() == stage).findFirst();
    }

    private static Map<String, Object> stepDetail(Run run, String kind, int stage) {
        return reportStep(run, kind, stage).map(PolicyCleanupRunService::detailOf).orElse(Map.of());
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> detailOf(StepRow step) {
        try {
            return JSON.readValue(step.detailJson() == null ? "{}" : step.detailJson(), LinkedHashMap.class);
        } catch (JsonProcessingException unreadable) {
            throw new IllegalStateException("A stored cleanup step is not readable", unreadable);
        }
    }

    private static StepRow step(String runId, String kind, Integer stage, String proposalId, Map<String, Object> detail,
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

    private static String sha256(String text) {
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

    private static boolean closed(RunRow header) {
        return !PolicyCleanupRunRepository.OPEN.equals(header.state())
                && !PolicyCleanupRunRepository.STAGE_APPROVED.equals(header.state());
    }

    private static Integer integer(Object value, Integer fallback) {
        if (value == null) return fallback;
        return value instanceof Integer i ? i : null;
    }

    private static int number(Object value) {
        return value instanceof Number n ? n.intValue() : 0;
    }

    private static Long longValue(Object value) {
        return value instanceof Number n ? n.longValue() : null;
    }

    private static Instant instant(String text) {
        try {
            return text == null ? null : Instant.parse(text);
        } catch (RuntimeException unreadable) {
            return null;
        }
    }

    private static String iso(Instant at) {
        return at == null ? null : at.toString();
    }

    private static boolean validId(String id) {
        return id != null && !id.isEmpty() && id.length() <= 200 && id.chars().noneMatch(Character::isISOControl);
    }

    private static Map<String, Object> wrap(Map<String, Object> run) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("cleanupRun", Objects.requireNonNull(run));
        return body;
    }

    private static Answer flowDisabled() {
        return fail(409, "FLOW_DISABLED", "Cleanup of long-disabled rules is switched off in the policy settings.");
    }

    private static Answer stateRefusal() {
        return fail(409, "CLEANUP_STATE_NOT_ALLOWED", "This run is not in a state that allows that step.");
    }

    private static Answer notFound() {
        return fail(404, "CLEANUP_RUN_NOT_FOUND", "No such cleanup run.");
    }

    private static Answer ok(Map<String, Object> body) {
        return new Answer(body, null);
    }

    private static Answer fail(int status, String code, String message) {
        return new Answer(null, new Refusal(status, code, message));
    }
}
