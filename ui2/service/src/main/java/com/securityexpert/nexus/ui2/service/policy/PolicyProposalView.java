package com.securityexpert.nexus.ui2.service.policy;

import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import static com.securityexpert.nexus.ui2.policy.PolicySnapshot.*;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.Semaphore;

/**
 * Read-only view and per-snapshot single-flight cache over {@link PolicyProposal}
 * (POLICY_INSIGHTS_DESIGN_2026_11_24.md, FROZEN, sections 6.1, 6.4, 7 Check Point and Palo Alto, 8 item 4, 9 phase P2
 * "Check Point, then Palo Alto"; PO_DECISION_RECORD_2026_11_24_POLICY_INSIGHTS.md Q2, Q3, Q7, Q8, Q9; phase P2 step c-2c).
 *
 * <p>Check Point and Palo Alto packages: exactly the vendors of {@link PolicyUnionCover#SUPPORTED_VENDORS}, the engines'
 * own list. Any other vendor (Cisco ASA, FortiGate, ...) answers {@code supported=false} with no analysis and no cache
 * entry. Palo Alto semantics are the engines' (design section 7): a rule never moves between pre, local and post or
 * between device groups (each is its own section, so such a step is refused {@link PolicyReorder#CROSSES_SECTION});
 * application, user, schedule and targeted rules are anchors; profile group and log setting are part of the effect
 * signature, and an unreadable one is never proven equal.
 * Calls {@link PolicyProposal#allOfferedMoves(PolicySnapshot)} up to {@link #MAX_SUBJECTS} candidates in rule order
 * (and {@link PolicyProposal#propose(PolicySnapshot, List, int, int)} on the first {@link #MAX_SUBJECTS} when a package
 * has more, reporting {@code candidatesTotal}, {@code tried}, {@code notTried}, {@code truncated} and
 * {@code notTriedNote} so a truncated run is never presented as the whole package). Runs I5 merges on that proposal
 * in the same cached computation. Stores nothing, contacts nothing and generates no command text (Q7).
 */
public final class PolicyProposalView {

    /** Maximum candidate subjects tried in one proposal request, in stored rule order. */
    public static final int MAX_SUBJECTS = 25;
    /** Maximum selected move subjects tried in one stateless interactive subset preview request (Part R, lane R-3). */
    public static final int MAX_PREVIEW_SUBJECTS = 100;
    /** Maximum rule identifiers returned per changed section in {@code order}; remaining rules are counted as "+N more". */
    public static final int MAX_ORDER_RULES = 200;
    /** Maximum merge attempts shown in {@code merges}; counts include all attempts and {@code mergesNote} marks the cap. */
    public static final int MAX_MERGE_STEPS = 25;
    /** Maximum per-step crossed-rule proofs listed before {@code moreCrossed} counts the remainder. */
    public static final int MAX_CROSSED_PROOF = 10;
    static final int MAX_CACHED = 4;
    private static final int DAYS = 90;

    /** Fixed caveat string required on every supported proposal response, either vendor (design 3.1, 6.1, 6.4; Q2, Q7). */
    public static final String CAVEAT =
            "Moves are stacked in the order shown: each accepted move is applied before proving the next. "
            + "The label \"no behaviour change\" is only ever given to an EQUIVALENT package of SAFE steps. "
            + "Install state is not verified (INSTALL_STATE_NOT_VERIFIED): results hold for stored management intent only, "
            + "and no device command is generated.";

    static final Set<String> LABELS = Set.of(PolicyProposal.LABEL_NO_CHANGE, PolicyProposal.LABEL_INSPECTION_CHANGES);
    static final Set<String> EMPTY_REASONS = Set.of(
            PolicyProposal.UNSUPPORTED_VENDOR, PolicyProposal.INCOMPLETE, PolicyProposal.NO_SUBJECT);
    static final Set<String> STEP_RESULTS;
    static {
        Set<String> results = new LinkedHashSet<>(PolicyReorder.OFFERED);
        results.addAll(PolicyProposal.REFUSALS);
        STEP_RESULTS = Collections.unmodifiableSet(results);
    }

    record Computed(Map<String, Object> fields) {}
    private record Cached(PolicySnapshot snapshot, CompletableFuture<Computed> result) {}

    @FunctionalInterface
    interface Computer {
        Computed compute(PolicySnapshot snapshot);
    }
    /** The section-crossing mode of the proposal (Q9): the operator's explicit choice; the default compute is {@link Computer}'s. */
    @FunctionalInterface
    interface CrossingComputer {
        Computed compute(PolicySnapshot snapshot, boolean allowSectionCrossing);
    }

    private final Map<String, Cached> cache = new LinkedHashMap<>(8, 0.75f, true);
    private final Semaphore slots;
    private volatile Computer computer = PolicyProposalView::compute;
    private volatile CrossingComputer crossingComputer = PolicyProposalView::compute;

    public PolicyProposalView() {
        this(new Semaphore(2, true));
    }

    PolicyProposalView(Semaphore slots) {
        this.slots = Objects.requireNonNull(slots, "slots");
    }

    void setComputer(Computer computer) {
        this.computer = Objects.requireNonNull(computer, "computer");
    }

    void setCrossingComputer(CrossingComputer computer) {
        this.crossingComputer = Objects.requireNonNull(computer, "computer");
    }

    int cacheSize() {
        synchronized (cache) {
            return cache.size();
        }
    }

    /**
     * Read-only proposal response for {@code snapshot}. A vendor outside {@link PolicyUnionCover#SUPPORTED_VENDORS}
     * answers {@code supported=false} without running or caching an analysis.
     */
    public PolicyResponse response(PolicySnapshot snapshot, int days) { return response(snapshot, days, false); }

    /**
     * {@code acrossSections}: the operator's explicit choice (decision record Q9) to also see the moves that leave a Check
     * Point section. False (the default) is the proposal as before; the answer states the mode it was computed in, so a stored
     * screenshot is never ambiguous. The flag changes nothing for another vendor: a Palo Alto phase or device group is never
     * crossed. Both modes are cached, each per snapshot.
     */
    public PolicyResponse response(PolicySnapshot snapshot, int days, boolean acrossSections) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("vendor", snapshot.metadata().vendor());
        if (!supported(snapshot)) {
            body.put("supported", false);
            return new PolicyResponse(body);
        }
        Computed computed = cached(snapshot, acrossSections);
        body.put("supported", true);
        body.put("acrossSections", acrossSections);
        body.put("days", days);
        body.put("collectedAt", snapshot.metadata().collectedAt());
        body.put("complete", snapshot.failures().isEmpty());
        body.putAll(computed.fields());
        return new PolicyResponse(body);
    }

    /**
     * Stateless interactive subset reorder and merge preview (POLICY_INSIGHTS_ACTIONABLE_DESIGN_2026_12_07.md section 2.3 item 2,
     * section 4.1 row R-3): runs {@link PolicyProposal} over the ticked {@code moveRuleIds} (capped at
     * {@link #MAX_PREVIEW_SUBJECTS} with {@code truncated = true} and {@code "+N more not tried"}) followed by
     * {@link PolicyProposalMerges} filtered to {@code mergeSurvivingRuleIds}. Stores nothing, caches nothing, contacts no device
     * and generates no command text.
     */
    public PolicyResponse preview(PolicySnapshot snapshot, List<String> moveRuleIds, List<String> mergeSurvivingRuleIds,
            boolean acrossSections, int days) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("vendor", snapshot.metadata().vendor());
        if (!supported(snapshot)) {
            body.put("supported", false);
            return new PolicyResponse(body);
        }
        Computed computed = computePreview(snapshot, moveRuleIds, mergeSurvivingRuleIds, acrossSections);
        body.put("supported", true);
        body.put("acrossSections", acrossSections);
        body.put("days", days);
        body.put("collectedAt", snapshot.metadata().collectedAt());
        body.put("complete", snapshot.failures().isEmpty());
        body.putAll(computed.fields());
        return new PolicyResponse(body);
    }

    /** The engines' own vendor list ({@link PolicyUnionCover#SUPPORTED_VENDORS}), never a second one. */
    static boolean supported(PolicySnapshot snapshot) {
        return PolicyUnionCover.SUPPORTED_VENDORS.contains(snapshot.metadata().vendor());
    }

    private Computed cached(PolicySnapshot snapshot, boolean acrossSections) {
        // The default mode keeps the snapshot id as its key; the crossing mode is its own entry, never a shared one.
        String id = acrossSections ? snapshot.metadata().id() + "#acrossSections" : snapshot.metadata().id();
        Cached entry;
        boolean run = false;
        synchronized (cache) {
            entry = cache.get(id);
            if (entry == null || entry.snapshot() != snapshot) {
                entry = new Cached(snapshot, new CompletableFuture<>());
                run = true;
                cache.put(id, entry);
                if (cache.size() > MAX_CACHED) {
                    cache.remove(cache.keySet().iterator().next());
                }
            }
        }
        if (run) {
            slots.acquireUninterruptibly();
            try {
                entry.result().complete(acrossSections ? crossingComputer.compute(snapshot, true) : computer.compute(snapshot));
            } catch (RuntimeException | Error failed) {
                entry.result().completeExceptionally(failed);
                synchronized (cache) {
                    cache.remove(id, entry);
                }
            } finally {
                slots.release();
            }
        }
        try {
            return entry.result().join();
        } catch (CompletionException failed) {
            if (failed.getCause() instanceof RuntimeException cause) throw cause;
            if (failed.getCause() instanceof Error cause) throw cause;
            throw failed;
        }
    }

    static Computed compute(PolicySnapshot stored) { return compute(stored, false); }

    static Computed compute(PolicySnapshot stored, boolean allowSectionCrossing) {
        return compute(stored, MAX_SUBJECTS, MAX_ORDER_RULES, PolicyProposal.TOTAL_WORK, PolicyProposal.RULE_WORK, allowSectionCrossing);
    }

    static Computed compute(PolicySnapshot stored, int maxSubjects, int maxOrderRules, int workLimit, int ruleLimit) {
        return compute(stored, maxSubjects, maxOrderRules, workLimit, ruleLimit, false);
    }

    static Computed compute(PolicySnapshot stored, int maxSubjects, int maxOrderRules, int workLimit, int ruleLimit, boolean allowSectionCrossing) {
        return compute(stored, maxSubjects, maxOrderRules, workLimit, ruleLimit,
                PolicyProposalMerges.TOTAL_WORK, PolicyProposalMerges.RULE_WORK, allowSectionCrossing);
    }

    static Computed compute(PolicySnapshot stored, int maxSubjects, int maxOrderRules, int workLimit, int ruleLimit,
            int mergeWorkLimit, int mergeRuleLimit) {
        return compute(stored, maxSubjects, maxOrderRules, workLimit, ruleLimit, mergeWorkLimit, mergeRuleLimit, false);
    }

    static Computed compute(PolicySnapshot stored, int maxSubjects, int maxOrderRules, int workLimit, int ruleLimit,
            int mergeWorkLimit, int mergeRuleLimit, boolean allowSectionCrossing) {
        int cap = Math.max(1, maxSubjects);
        int orderCap = Math.max(1, maxOrderRules);
        List<String> candidates = !supported(stored) || !stored.failures().isEmpty()
                ? List.of()
                : candidateIds(stored);
        int candidatesTotal = candidates.size();
        PolicyProposal.Result result;
        if (candidatesTotal <= cap) {
            result = allowSectionCrossing ? PolicyProposal.allOfferedMoves(stored, workLimit, ruleLimit, true)
                    : workLimit == PolicyProposal.TOTAL_WORK && ruleLimit == PolicyProposal.RULE_WORK
                    ? PolicyProposal.allOfferedMoves(stored)
                    : PolicyProposal.allOfferedMoves(stored, workLimit, ruleLimit);
        } else {
            result = allowSectionCrossing ? PolicyProposal.propose(stored, candidates.subList(0, cap), workLimit, ruleLimit, true)
                    : PolicyProposal.propose(stored, candidates.subList(0, cap), workLimit, ruleLimit);
        }
        var merges = PolicyProposalMerges.allOfferedMerges(result, mergeWorkLimit, mergeRuleLimit);
        return buildComputed(stored, result, merges, cap, orderCap, candidatesTotal);
    }

    static Computed computePreview(PolicySnapshot stored, List<String> moveRuleIds, List<String> mergeSurvivingRuleIds,
            boolean allowSectionCrossing) {
        return computePreview(stored, moveRuleIds, mergeSurvivingRuleIds, MAX_PREVIEW_SUBJECTS, MAX_ORDER_RULES,
                PolicyProposal.TOTAL_WORK, PolicyProposal.RULE_WORK,
                PolicyProposalMerges.TOTAL_WORK, PolicyProposalMerges.RULE_WORK, allowSectionCrossing);
    }

    static Computed computePreview(PolicySnapshot stored, List<String> moveRuleIds, List<String> mergeSurvivingRuleIds,
            int maxSubjects, int maxOrderRules, int workLimit, int ruleLimit,
            int mergeWorkLimit, int mergeRuleLimit, boolean allowSectionCrossing) {
        int cap = Math.max(1, maxSubjects);
        int orderCap = Math.max(1, maxOrderRules);
        List<String> requestedMoves = moveRuleIds == null ? List.of() : List.copyOf(moveRuleIds);
        List<String> requestedMerges = mergeSurvivingRuleIds == null ? List.of() : List.copyOf(mergeSurvivingRuleIds);
        if (!supported(stored) || !stored.failures().isEmpty()) {
            var emptyResult = PolicyProposal.propose(stored, List.of(), workLimit, ruleLimit, allowSectionCrossing);
            var emptyMerges = PolicyProposalMerges.propose(emptyResult, List.of(), mergeWorkLimit, mergeRuleLimit);
            return buildComputed(stored, emptyResult, emptyMerges, cap, orderCap, 0);
        }
        int candidatesTotal = requestedMoves.size();
        List<String> triedMoves = candidatesTotal <= cap ? requestedMoves : requestedMoves.subList(0, cap);
        PolicyProposal.Result result = PolicyProposal.propose(stored, triedMoves, workLimit, ruleLimit, allowSectionCrossing);
        List<PolicyProposalMerges.Candidate> mergeCandidates = filterMergeCandidates(stored, result.snapshot(), requestedMerges);
        PolicyProposalMerges.Result merges = PolicyProposalMerges.propose(result, mergeCandidates, mergeWorkLimit, mergeRuleLimit);
        return buildComputed(stored, result, merges, cap, orderCap, candidatesTotal);
    }

    private static List<PolicyProposalMerges.Candidate> filterMergeCandidates(PolicySnapshot stored, PolicySnapshot postMove,
            List<String> mergeSurvivingRuleIds) {
        if (mergeSurvivingRuleIds.isEmpty()) return List.of();
        Map<String, String> postMoveNext = nextEnabledByRuleId(postMove);
        Map<String, String> storedNext = null;
        List<PolicyProposalMerges.Candidate> out = new ArrayList<>(mergeSurvivingRuleIds.size());
        for (String survivingId : mergeSurvivingRuleIds) {
            String nextId = postMoveNext.get(survivingId);
            if (nextId == null) {
                if (storedNext == null) storedNext = nextEnabledByRuleId(stored);
                nextId = storedNext.get(survivingId);
            }
            out.add(new PolicyProposalMerges.Candidate(survivingId, nextId));
        }
        return List.copyOf(out);
    }

    private static Map<String, String> nextEnabledByRuleId(PolicySnapshot snapshot) {
        Map<String, String> next = new HashMap<>();
        var meta = snapshot.metadata();
        for (Section section : snapshot.sections()) {
            if (PolicySnapshot.outsideSecurityEvaluation(meta, section)) continue;
            String prev = null;
            for (Rule rule : section.rules()) {
                if (Boolean.FALSE.equals(rule.enabled())) continue;
                if (prev != null) next.put(prev, rule.id());
                prev = rule.id();
            }
        }
        return next;
    }

    private static Computed buildComputed(PolicySnapshot stored, PolicyProposal.Result result,
            PolicyProposalMerges.Result merges, int cap, int orderCap, int candidatesTotal) {
        var combined = PolicyProposalMerges.combine(result, merges);
        int tried = result.steps().size();
        int notTried = Math.max(0, candidatesTotal - tried);
        boolean truncated = notTried > 0;
        Map<String, Rule> byId = new HashMap<>();
        Map<String, Section> sectionsById = new HashMap<>();
        for (Section section : stored.sections()) {
            sectionsById.put(section.id(), section);
            for (Rule rule : section.rules()) {
                byId.put(rule.id(), rule);
            }
        }
        List<Map<String, Object>> steps = result.steps().stream().map(step -> stepView(step, byId, sectionsById)).toList();
        Map<String, List<Rule>> sectionRulesOf = new HashMap<>();
        for (Section section : result.snapshot().sections()) {
            for (Rule rule : section.rules()) sectionRulesOf.put(rule.id(), section.rules());
        }
        Set<String> involved = new HashSet<>();
        List<Map<String, Object>> mergeSteps = new ArrayList<>();
        for (var step : merges.steps()) {
            if (mergeSteps.size() >= MAX_MERGE_STEPS) break;
            mergeSteps.add(mergeView(step, byId, sectionRulesOf, stored.metadata().vendor(), involved));
        }
        int moreMerges = merges.steps().size() - mergeSteps.size();
        List<Map<String, Object>> order = sectionOrders(stored, combined.snapshot(), orderCap);
        Map<String, Object> fields = new LinkedHashMap<>();
        fields.put("packageVerdict", combined.packageVerdict());
        fields.put("label", combined.label());
        fields.put("accepted", result.accepted());
        fields.put("refused", result.refused());
        fields.put("inspectionChanges", combined.inspectionChanges());
        fields.put("budgetStopped", combined.budgetStopped());
        fields.put("emptyReason", result.emptyReason());
        fields.put("maxSubjects", cap);
        fields.put("candidatesTotal", candidatesTotal);
        fields.put("tried", tried);
        fields.put("notTried", notTried);
        fields.put("truncated", truncated);
        fields.put("notTriedNote", truncated ? "+" + notTried + " more not tried" : null);
        fields.put("steps", steps);
        fields.put("merges", mergeSteps);
        fields.put("mergesNote", moreMerges > 0 ? "+" + moreMerges + " more" : null);
        fields.put("consolidation", consolidationView(stored, byId));
        fields.put("mergesAccepted", merges.accepted());
        fields.put("mergesRefused", merges.refused());
        fields.put("mergesBudgetStopped", merges.budgetStopped());
        fields.put("mergesEmptyReason", merges.emptyReason());
        fields.put("order", order);
        fields.put("caveat", CAVEAT);
        fields.put("insightCaveats", List.of(PolicyInsights.INSTALL_STATE_NOT_VERIFIED));
        return new Computed(Collections.unmodifiableMap(fields));
    }

    private static List<String> candidateIds(PolicySnapshot stored) {
        var hygiene = PolicyHygiene.analyze(stored, DAYS, Instant.EPOCH, PolicyHygiene.TOTAL_WORK);
        var partial = PolicyPartialShadow.analyze(stored, hygiene, PolicyUnionCover.analyze(stored, hygiene));
        List<String> ids = new ArrayList<>();
        partial.rules().forEach((id, p) -> {
            if (PolicyPartialShadow.PARTIAL.equals(p.status()) && p.sameAction() && !p.overlapping().isEmpty()) {
                ids.add(id);
            }
        });
        return ids;
    }

    private static Map<String, Object> stepView(PolicyProposal.Step step, Map<String, Rule> byId, Map<String, Section> sectionsById) {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("subject", ruleRef(step.subject(), byId));
        row.put("above", ruleRef(step.above(), byId));
        row.put("result", step.result());
        row.put("reason", step.reason());
        row.put("accepted", step.accepted());
        row.put("equivalence", step.equivalence());
        row.put("crossedRules", step.crossedRules());
        row.put("inspectionChanges", step.inspectionChanges());
        if (!step.crossedProof().isEmpty()) {
            int shown = Math.min(MAX_CROSSED_PROOF, step.crossedProof().size());
            List<Map<String, Object>> proofs = new ArrayList<>(shown);
            for (int i = 0; i < shown; i++) {
                var cp = step.crossedProof().get(i);
                Rule crossedRule = byId.get(cp.ruleId());
                Map<String, Object> proofRow = new LinkedHashMap<>();
                proofRow.put("ruleId", crossedRule != null ? crossedRule.id() : "UNKNOWN");
                proofRow.put("ruleName", crossedRule != null ? crossedRule.name() : "UNKNOWN");
                proofRow.put("ruleNumber", crossedRule != null ? crossedRule.number() : 0);
                proofRow.put("crossedReason", cp.crossedReason());
                proofRow.put("inspectionChanges", cp.inspectionChanges());
                proofs.add(Collections.unmodifiableMap(proofRow));
            }
            row.put("crossedProof", List.copyOf(proofs));
            int moreCrossed = step.crossedProof().size() - shown;
            if (moreCrossed > 0) row.put("moreCrossed", moreCrossed);
        }
        // Only a step the operator's choice let leave a section carries the marker and the two sections: the default rows are as before.
        if (step.crossesSection()) {
            row.put("crossesSection", true);
            row.put("leavesSection", sectionRef(step.fromSection(), sectionsById));
            row.put("entersSection", sectionRef(step.intoSection(), sectionsById));
        }
        return Collections.unmodifiableMap(row);
    }

    private static Map<String, Object> sectionRef(String sectionId, Map<String, Section> sectionsById) {
        Section section = sectionsById.get(sectionId);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("sectionId", sectionId);
        out.put("sectionName", section != null && section.name() != null ? section.name() : "UNKNOWN");
        return Collections.unmodifiableMap(out);
    }

    /**
     * One merge row. {@code shape} (S12, design section 8) is the shared {@link PolicyMergeShape}: a chained merge (a member
     * already part of an earlier accepted merge of this pass) is {@code NOT_EVALUABLE}, because its cells are no longer the stored ones.
     */
    private static Map<String, Object> mergeView(PolicyProposalMerges.Step step, Map<String, Rule> byId,
            Map<String, List<Rule>> sectionRulesOf, String vendor, Set<String> involved) {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("surviving", ruleRef(step.surviving(), byId));
        row.put("merged", ruleRef(step.merged(), byId));
        row.put("differingCell", step.differingCell());
        row.put("result", step.result());
        row.put("reason", step.reason());
        row.put("accepted", step.accepted());
        row.put("equivalence", step.equivalence());
        if (step.accepted()) {
            boolean chained = involved.contains(step.surviving()) || involved.contains(step.merged());
            involved.add(step.surviving());
            involved.add(step.merged());
            row.put("shape", chained ? PolicyMergeShape.refused(PolicyMergeShape.CHAINED_MERGE)
                : PolicyMergeShape.of(vendor, byId.get(step.surviving()), byId.get(step.merged()),
                    sectionRulesOf.get(step.surviving()) == sectionRulesOf.get(step.merged()) ? sectionRulesOf.get(step.surviving()) : null,
                    step.differingCell()));
        }
        return Collections.unmodifiableMap(row);
    }

    static final int MAX_CONSOLIDATION_GROUPS = 25, MAX_GROUP_MEMBERS = 50;

    /**
     * The read-only consolidation discovery of the stored package (cleanup workflows step 4, {@link PolicyConsolidation}):
     * counts, the closed exclusion words, and up to {@link #MAX_CONSOLIDATION_GROUPS} groups with "+N more". Every group
     * states its exact member count; every member list is capped and says "+N more".
     */
    private static Map<String, Object> consolidationView(PolicySnapshot stored, Map<String, Rule> byId) {
        var result = PolicyConsolidation.analyze(stored);
        List<Map<String, Object>> groups = new ArrayList<>();
        for (var group : result.groups()) {
            if (groups.size() >= MAX_CONSOLIDATION_GROUPS) break;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("groupId", group.id());
            row.put("sectionId", group.sectionId());
            row.put("differingCell", group.differingCell());
            row.put("identityBased", group.identityBased());
            row.put("status", group.status());
            row.put("reason", group.reason());
            row.put("memberCount", group.members().size());
            int shown = Math.min(MAX_GROUP_MEMBERS, group.members().size());
            row.put("members", group.members().subList(0, shown).stream().map(m -> ruleRef(m.rule().id(), byId)).toList());
            row.put("membersNote", group.members().size() > shown ? "+" + (group.members().size() - shown) + " more" : null);
            row.put("placement", group.placement());
            row.put("crossedRules", group.crossedRules());
            row.put("droppedMembers", group.droppedMembers());
            row.put("narrowedMembers", group.narrowedMembers());
            row.put("competingGroups", group.competing());
            if (group.shape() != null) row.put("shape", group.shape());
            groups.add(Collections.unmodifiableMap(row));
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("offered", result.offered());
        out.put("notEvaluable", result.notEvaluable());
        out.put("evaluatedRules", result.evaluatedRules());
        out.put("excluded", result.excluded());
        out.put("budgetStopped", result.budgetStopped());
        out.put("emptyReason", result.emptyReason());
        out.put("groups", List.copyOf(groups));
        int more = result.groups().size() - groups.size();
        out.put("groupsNote", more > 0 ? "+" + more + " more" : null);
        return Collections.unmodifiableMap(out);
    }

    private static Map<String, Object> ruleRef(String ruleId, Map<String, Rule> byId) {
        if (ruleId == null) return null;
        Rule rule = byId.get(ruleId);
        Map<String, Object> out = new LinkedHashMap<>();
        // Never echo an unknown caller-supplied string under the opaque ruleId key.
        out.put("ruleId", rule != null ? rule.id() : "UNKNOWN");
        out.put("ruleName", rule != null ? rule.name() : "UNKNOWN");
        out.put("ruleNumber", rule != null ? rule.number() : 0);
        return Collections.unmodifiableMap(out);
    }

    private static List<Map<String, Object>> sectionOrders(PolicySnapshot stored, PolicySnapshot proposed, int orderCap) {
        if (stored == proposed) return List.of();
        List<Map<String, Object>> out = new ArrayList<>();
        List<Section> beforeSections = stored.sections();
        List<Section> afterSections = proposed.sections();
        int count = Math.min(beforeSections.size(), afterSections.size());
        for (int s = 0; s < count; s++) {
            Section beforeSec = beforeSections.get(s);
            Section afterSec = afterSections.get(s);
            if (beforeSec == afterSec) continue;
            List<String> beforeAll = beforeSec.rules().stream().map(Rule::id).toList();
            List<String> afterAll = afterSec.rules().stream().map(Rule::id).toList();
            if (beforeAll.equals(afterAll)) continue;
            int total = beforeAll.size();
            int firstDiff = 0;
            int sharedSize = Math.min(total, afterAll.size());
            while (firstDiff < sharedSize && beforeAll.get(firstDiff).equals(afterAll.get(firstDiff))) {
                firstDiff++;
            }
            int offset = total <= orderCap || firstDiff < orderCap ? 0 : firstDiff;
            int end = Math.min(total, offset + orderCap);
            int moreRules = total - (end - offset);
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("sectionId", beforeSec.id());
            row.put("offset", offset);
            row.put("totalRules", total);
            row.put("before", List.copyOf(beforeAll.subList(offset, end)));
            // A move across sections lengthens this section by one rule: the window follows it, never cuts the new last rule.
            row.put("after", List.copyOf(afterAll.subList(offset, Math.min(Math.max(end, end + afterAll.size() - total), afterAll.size()))));
            row.put("moreRules", moreRules);
            row.put("more", moreRules > 0 ? "+" + moreRules + " more" : null);
            out.add(Collections.unmodifiableMap(row));
        }
        return List.copyOf(out);
    }

    /** Closed-vocabulary AIView projection for {@code refused}: only {@link PolicyProposal#REFUSALS} keys pass. */
    static Map<String, Object> maskRefused(Map<?, ?> refused) {
        Map<String, Object> out = new LinkedHashMap<>();
        for (String word : PolicyProposal.REFUSALS) {
            out.put(word, refused.get(word) instanceof Number n ? n : 0);
        }
        return out;
    }

    /**
     * Closed-structure AIView projection for {@code order}: section and rule ids, counts and "+N more" only. Any other key
     * (a section, device-group or zone name) is dropped; the ids are the mapper's opaque hashed references.
     */
    static List<Map<String, Object>> maskOrder(List<?> sections) {
        List<Map<String, Object>> out = new ArrayList<>(sections.size());
        for (Object item : sections) {
            if (!(item instanceof Map<?, ?> s)) continue;
            Map<String, Object> row = new LinkedHashMap<>();
            if (s.get("sectionId") instanceof String id) row.put("sectionId", id);
            row.put("offset", s.get("offset") instanceof Number n ? n : 0);
            row.put("totalRules", s.get("totalRules") instanceof Number n ? n : 0);
            row.put("before", s.get("before") instanceof List<?> b
                    ? b.stream().filter(String.class::isInstance).map(String.class::cast).toList() : List.of());
            row.put("after", s.get("after") instanceof List<?> a
                    ? a.stream().filter(String.class::isInstance).map(String.class::cast).toList() : List.of());
            row.put("moreRules", s.get("moreRules") instanceof Number n ? n : 0);
            row.put("more", s.get("more") instanceof String m && m.matches("\\+[0-9]+ more") ? m : null);
            out.add(row);
        }
        return List.copyOf(out);
    }
}
