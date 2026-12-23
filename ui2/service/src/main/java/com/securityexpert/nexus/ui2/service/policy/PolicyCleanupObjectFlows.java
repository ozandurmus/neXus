package com.securityexpert.nexus.ui2.service.policy;

import static com.securityexpert.nexus.ui2.service.policy.PolicyCleanupRunService.action;
import static com.securityexpert.nexus.ui2.service.policy.PolicyCleanupRunService.closed;
import static com.securityexpert.nexus.ui2.service.policy.PolicyCleanupRunService.detailOf;
import static com.securityexpert.nexus.ui2.service.policy.PolicyCleanupRunService.fail;
import static com.securityexpert.nexus.ui2.service.policy.PolicyCleanupRunService.instant;
import static com.securityexpert.nexus.ui2.service.policy.PolicyCleanupRunService.iso;
import static com.securityexpert.nexus.ui2.service.policy.PolicyCleanupRunService.lastStage;
import static com.securityexpert.nexus.ui2.service.policy.PolicyCleanupRunService.number;
import static com.securityexpert.nexus.ui2.service.policy.PolicyCleanupRunService.sha256;
import static com.securityexpert.nexus.ui2.service.policy.PolicyCleanupRunService.stateRefusal;
import static com.securityexpert.nexus.ui2.service.policy.PolicyCleanupRunService.step;
import static com.securityexpert.nexus.ui2.service.policy.PolicyCleanupRunService.stepDetail;

import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyCleanupRunRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyCleanupRunRepository.Run;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyCleanupRunRepository.RunRow;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyCleanupRunRepository.StepRow;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyProposalRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyProposalRepository.HeaderRow;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyProposalRepository.ItemRow;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyProposalRepository.ObservedItem;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyProposalRepository.Proposal;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.service.policy.PolicyCleanupObjects.Cluster;
import com.securityexpert.nexus.ui2.service.policy.PolicyCleanupObjects.Obj;
import com.securityexpert.nexus.ui2.service.policy.PolicyCleanupObjects.Ref;
import com.securityexpert.nexus.ui2.service.policy.PolicyCleanupObjects.Scope;
import com.securityexpert.nexus.ui2.service.policy.PolicyCleanupObjects.ScopeRef;
import com.securityexpert.nexus.ui2.service.policy.PolicyProposalService.Answer;

/**
 * The two object flows of the cleanup runs (design POLICY_INSIGHTS_CLEANUP_WORKFLOWS_DESIGN_2026_12_18.md sections 7, 12.2 and
 * 16 step 10), on the same run and proposal ledgers as the rule flows:
 * <ul>
 *   <li>Flow 4, unused objects: each stage removes the objects nothing refers to; when a later collection shows the removals, the
 *       members a removed group released are offered in the next stage, until a stage finds nothing new.</li>
 *   <li>Flow 8, duplicate objects: stage 1 replaces the references of the duplicates by one canonical object, stage 2 deletes the
 *       duplicates once a later collection shows no reference left.</li>
 * </ul>
 * A decision is pinned to the object's version ({@code objectHash}); a consolidation also pins every referencing rule and group.
 * There is no waiting period: the gate is the observation itself. <b>W0: nothing here contacts a device.</b>
 */
final class PolicyCleanupObjectFlows {
    static final String UNUSED_OBJECTS = "UNUSED_OBJECTS", DUPLICATE_OBJECTS = "DUPLICATE_OBJECTS";
    /** The step ledger holds stages 0 to 9; a cascade that needs more goes into a new run. */
    static final int MAX_CASCADE_STAGES = 9;
    static final String QUEUE = "objects";
    static final String REMOVE = "REMOVE_OBJECT", CONSOLIDATE = "CONSOLIDATE_OBJECT", KEEP = "KEEP_WITH_REASON";
    static final String UNCOUNTED_REFERENCES = "UNCOUNTED_REFERENCES", STILL_REFERENCED = "STILL_REFERENCED",
            CANONICAL_CHANGED = "CANONICAL_CHANGED", OBJECT_CHANGED = "OBJECT_CHANGED";
    static final String MANUAL_CHECK = "Before deleting, check by hand every place Overwatch does not collect; the list of those "
            + "places is shown with this plan.";
    static final int MAX_CLUSTERS_SHOWN = 100, MAX_REFERENCES_SHOWN = 200;
    private static final int MAX_DETAIL_CHARS = 1_800_000;
    private static final Pattern TICKET = Pattern.compile("[A-Za-z0-9._:/#-]{1,64}");
    private static final ObjectMapper JSON = new ObjectMapper();

    private final PolicyCleanupRunRepository runs;
    private final PolicyProposalRepository ledger;
    private final PolicyCleanupRunService.Evidence evidence;
    private final Clock clock;

    PolicyCleanupObjectFlows(PolicyCleanupRunRepository runs, PolicyProposalRepository ledger,
            PolicyCleanupRunService.Evidence evidence, Clock clock) {
        this.runs = runs;
        this.ledger = ledger;
        this.evidence = evidence;
        this.clock = clock;
    }

    static boolean handles(String flow) {
        return UNUSED_OBJECTS.equals(flow) || DUPLICATE_OBJECTS.equals(flow);
    }

    static int stageCount(String flow) {
        return UNUSED_OBJECTS.equals(flow) ? MAX_CASCADE_STAGES : 2;
    }

    private Optional<Scope> scope(RunRow h) {
        return evidence.objectScope(h.vendor(), h.sourceId(), h.containerId());
    }

    private static Answer notComplete() {
        return fail(409, "OBJECT_EVIDENCE_NOT_COMPLETE",
                "The stored object inventory and rulebases of this scope are not complete; an object cleanup needs both.");
    }

    // ---------------------------------------------------------------- create

    Answer create(String actor, String policyId, String flow, Object askedScope, int waitDays) {
        Optional<PolicySnapshot> latest = evidence.find(policyId);
        if (latest.isEmpty()) return fail(404, "CLEANUP_POLICY_NOT_FOUND", "No stored snapshot of this policy.");
        PolicySnapshot snapshot = latest.get();
        if (!RuleVersion.VENDORS.contains(snapshot.metadata().vendor())) {
            return fail(400, "CLEANUP_VENDOR_UNSUPPORTED", "Cleanup runs are recorded for Check Point and Palo Alto packages only.");
        }
        List<ScopeRef> scopes = evidence.objectScopes(snapshot);
        if (scopes.isEmpty()) return notComplete();
        // Without a choice the run is on the package's own device group or domain.
        ScopeRef ref = askedScope == null
                ? scopes.stream().filter(s -> s.containerId().equals(snapshot.metadata().containerId())).findFirst()
                        .orElse(scopes.get(scopes.size() - 1))
                : scopes.stream().filter(s -> s.containerId().equals(askedScope)).findFirst().orElse(null);
        if (ref == null) return fail(400, "CLEANUP_SCOPE_INVALID", "That object scope does not belong to this policy.");
        Optional<Scope> read = evidence.objectScope(ref.vendor(), ref.sourceId(), ref.containerId());
        if (read.isEmpty() || !read.get().complete()) return notComplete();
        Scope scope = read.get();
        Instant now = clock.instant();
        String runId = UUID.randomUUID().toString();
        // No age threshold and no waiting period: the NOT NULL columns hold values that are never shown.
        RunRow header = new RunRow(runId, UUID.randomUUID().toString(), flow, scope.scopeId(), scope.sourceId(), scope.containerId(),
                scope.vendor(), 1, waitDays, scope.collectedAt(), true, sha256(scope.versionLines()), null,
                PolicyCleanupRunRepository.OPEN, null, actor, now, now, null, null);
        Map<String, Object> detail = new LinkedHashMap<>();
        detail.put("candidates", UNUSED_OBJECTS.equals(flow) ? scope.unused().size() : scope.duplicates().size());
        detail.put("excluded", scope.excluded());
        detail.put("collectedAt", scope.collectedAt().toString());
        detail.put("anchorPolicyId", policyId);
        detail.put("objectCount", scope.objects().size());
        Run created = runs.create(actor, header,
                List.of(step(runId, PolicyCleanupRunRepository.KIND_SCOPE, null, null, detail, actor, now)));
        return PolicyCleanupRunService.ok(PolicyCleanupRunService.wrap(view(created)));
    }

    /** The package the run was started from: what its findings report (Report.0) renders. */
    static String anchorPolicyId(Run run) {
        return run.steps().stream().filter(s -> PolicyCleanupRunRepository.KIND_SCOPE.equals(s.kind())).findFirst()
                .map(s -> String.valueOf(detailOf(s).get("anchorPolicyId"))).orElse(run.header().policyId());
    }

    /** The run body; the service builds the common part. */
    private Map<String, Object> view(Run run) {
        Map<String, Object> view = PolicyCleanupRunService.headerView(run.header());
        view.put("flowEnabled", true);
        view.put("stageCount", stageCount(run.header().flow()));
        view.put("steps", PolicyCleanupRunService.stepViews(run));
        view.put("phase", describe(run, view));
        view.put("statement", PolicyCleanupRunService.W0_STATEMENT);
        return view;
    }

    Map<String, Object> detail(Run run) {
        return view(run);
    }

    /** Puts the object part of the run body into {@code view} and returns the phase. */
    private String describe(Run run, Map<String, Object> view) {
        RunRow h = run.header();
        Map<String, Object> started = run.steps().stream()
                .filter(s -> PolicyCleanupRunRepository.KIND_SCOPE.equals(s.kind())).findFirst()
                .map(PolicyCleanupRunService::detailOf).orElse(Map.of());
        view.put("objectCountBefore", started.get("objectCount"));
        Optional<Scope> read = scope(h);
        Map<String, Obj> objects = read.map(Scope::objects).orElse(Map.of());
        read.ifPresent(s -> {
            view.put("scopeKind", s.kind());
            view.put("scopeName", s.name());
            view.put("evidenceCollectedAt", iso(s.collectedAt()));
            view.put("objectCount", s.objects().size());
            view.put("uncounted", s.uncounted());
        });
        boolean usable = read.isPresent() && read.get().complete();
        view.put("evidenceComplete", usable);
        view.put("objectItems", approvedItems(run));
        if (closed(h)) return h.state();
        boolean unused = UNUSED_OBJECTS.equals(h.flow());
        if (action(run, 1).isEmpty()) {
            if (usable && unused) {
                putCandidates(view, read.get(), read.get().unused());
                view.put("excluded", read.get().excluded());
            } else if (usable) {
                List<Cluster> clusters = read.get().duplicates();
                view.put("clusters", clusters.stream().limit(MAX_CLUSTERS_SHOWN).map(c -> clusterView(read.get(), c)).toList());
                view.put("clustersTotal", clusters.size());
                view.put("excluded", read.get().excluded());
            }
            return "SELECTION";
        }
        int next = lastStage(run) + 1;
        if (unused) {
            if (next > MAX_CASCADE_STAGES || !usable || !gatePassed(run, read.get(), next - 1)) return "WAITING_OBSERVATION";
            List<String> released = released(run, read.get());
            if (released.isEmpty()) return "WAITING_OBSERVATION";
            view.put("gateStage", next);
            putCandidates(view, read.get(), released);
            return "GATE_READY";
        }
        if (next != 2 || read.isEmpty()) return "WAITING_OBSERVATION";
        List<Gated> gate = gate(run, read.get());
        if (gate.isEmpty()) return "WAITING_OBSERVATION";
        view.put("gateStage", 2);
        view.put("gate", gate.stream().map(g -> gateView(g, objects)).toList());
        return !usable || gate.stream().anyMatch(g -> PolicyCleanupGate.NOT_OBSERVED_YET.equals(g.reason()))
                ? "WAITING_OBSERVATION" : "GATE_READY";
    }

    private static void putCandidates(Map<String, Object> view, Scope scope, List<String> ids) {
        List<Obj> rows = ids.stream().map(id -> scope.objects().get(id))
                .sorted(Comparator.comparing((Obj o) -> !PolicyInsights.PROVEN.equals(o.grade()))
                        .thenComparing(Obj::name).thenComparing(Obj::id))
                .toList();
        view.put("objects", rows.stream().limit(PolicyProposalService.MAX_ITEMS).map(o -> {
            Map<String, Object> row = objectView(o);
            row.put("grade", o.grade());
            row.put("ruleCount", o.ruleCount());
            row.put("groupCount", o.groupCount());
            // Q: only a management-confirmed object is ticked in advance; an inferred one is the operator's decision.
            row.put("preselected", PolicyInsights.PROVEN.equals(o.grade()));
            row.put("warnings", warnings(o.grade()));
            return row;
        }).toList());
        view.put("objectsTotal", rows.size());
    }

    private static Map<String, Object> objectView(Obj object) {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("objectId", object.id());
        row.put("objectName", object.name());
        row.put("objectType", object.type());
        return row;
    }

    private static List<String> warnings(String grade) {
        return PolicyInsights.PROVEN.equals(grade) ? List.of() : List.of(UNCOUNTED_REFERENCES);
    }

    private static Map<String, Object> clusterView(Scope scope, Cluster cluster) {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("clusterId", cluster.id());
        row.put("objectType", cluster.type());
        row.put("canonicalId", canonical(scope, cluster));
        row.put("members", cluster.memberIds().stream().map(id -> {
            Map<String, Object> member = objectView(scope.objects().get(id));
            member.put("referenceCount", scope.references(id).size());
            return member;
        }).toList());
        return row;
    }

    /** The default canonical object of a set: the most referenced one; a tie goes to the first name. */
    static String canonical(Scope scope, Cluster cluster) {
        return cluster.memberIds().stream()
                .min(Comparator.comparingInt((String id) -> -scope.references(id).size())
                        .thenComparing(id -> scope.objects().get(id).name()).thenComparing(id -> id))
                .orElseThrow();
    }

    // --------------------------------------------------------------- approve

    Answer approve(String actor, Run run, int stage, Map<String, Object> body) {
        Optional<Scope> read = scope(run.header());
        if (read.isEmpty() || !read.get().complete()) return notComplete();
        Object ticket = body.get("changeTicketRef");
        if (ticket != null && !"".equals(ticket) && !(ticket instanceof String t && TICKET.matcher(t).matches())) {
            return fail(400, "CHANGE_TICKET_INVALID", "A change ticket reference is 1 to 64 letters, digits or . _ : / # -.");
        }
        String reference = "".equals(ticket) ? null : (String) ticket;
        if (UNUSED_OBJECTS.equals(run.header().flow())) return removal(actor, run, stage, body, read.get(), reference);
        return stage == 1 ? consolidation(actor, run, body, read.get(), reference)
                : deletion(actor, run, body, read.get(), reference);
    }

    private Answer removal(String actor, Run run, int stage, Map<String, Object> body, Scope scope, String ticket) {
        if (stage > 1 && !gatePassed(run, scope, stage - 1)) {
            return fail(409, "GATE_NOT_PASSED",
                    "No removal of the stage before is observed in a newer complete collection yet.");
        }
        Set<String> candidates = new LinkedHashSet<>(stage == 1 ? scope.unused() : released(run, scope));
        if (!(body.get("selections") instanceof List<?> selections) || selections.isEmpty()
                || selections.size() > PolicyProposalService.MAX_ITEMS) {
            return fail(400, "CLEANUP_SELECTION_INVALID",
                    "A stage needs 1 to " + PolicyProposalService.MAX_ITEMS + " selected objects.");
        }
        String proposalId = UUID.randomUUID().toString();
        List<ItemRow> items = new ArrayList<>();
        List<Object> facts = new ArrayList<>();
        Set<String> chosen = new LinkedHashSet<>();
        Map<String, Integer> options = new LinkedHashMap<>();
        for (Object value : selections) {
            if (!(value instanceof Map<?, ?> selection) || !(selection.get("objectId") instanceof String id)) {
                return fail(400, "CLEANUP_SELECTION_INVALID", "Every selection names an object and an option.");
            }
            if (!candidates.contains(id) || !chosen.add(id)) {
                return fail(409, "CANDIDATE_NOT_OFFERED",
                        "A selected object is not offered by the latest stored collection, or is selected twice.");
            }
            String option = selection.get("option") instanceof String s ? s : REMOVE;
            if (!REMOVE.equals(option) && !KEEP.equals(option)) {
                return fail(400, "CLEANUP_SELECTION_INVALID", "An unused object is removed or kept with a reason.");
            }
            String reason = reason(selection.get("reason"));
            if (KEEP.equals(option) && reason == null) return keepReason();
            Obj object = scope.objects().get(id);
            ItemRow item = item(proposalId, items.size() + 1, scope, object, "I11", object.grade(), List.of(UNUSED_OBJECTS), option,
                    null, warnings(object.grade()), reason);
            items.add(item);
            options.merge(option, 1, Integer::sum);
            facts.add(fact(item, scope, object));
        }
        Map<String, Object> selection = new LinkedHashMap<>();
        selection.put("items", facts);
        selection.put("offered", List.copyOf(candidates));
        selection.put("collectedAt", scope.collectedAt().toString());
        Map<String, Object> plan = new LinkedHashMap<>();
        plan.put("options", options);
        plan.put("notSelected", candidates.size() - chosen.size());
        return store(actor, run, stage, proposalId, scope, items, ticket, selection, plan);
    }

    /** Stage 1 of Flow 8: for every ticked set, the references of each duplicate move to the canonical object. */
    private Answer consolidation(String actor, Run run, Map<String, Object> body, Scope scope, String ticket) {
        if (!(body.get("clusters") instanceof List<?> selections) || selections.isEmpty()) {
            return fail(400, "CLEANUP_SELECTION_INVALID", "Stage 1 needs at least one set of duplicate objects.");
        }
        Map<String, Cluster> offered = new HashMap<>();
        scope.duplicates().forEach(c -> offered.put(c.id(), c));
        String proposalId = UUID.randomUUID().toString();
        List<ItemRow> items = new ArrayList<>();
        List<Object> facts = new ArrayList<>();
        Set<String> chosen = new LinkedHashSet<>(), objects = new LinkedHashSet<>();
        Map<String, Integer> options = new LinkedHashMap<>();
        int group = 0;
        for (Object value : selections) {
            if (!(value instanceof Map<?, ?> selection) || !(selection.get("clusterId") instanceof String clusterId)) {
                return fail(400, "CLEANUP_SELECTION_INVALID", "Every selection names a set of duplicate objects.");
            }
            Cluster cluster = offered.get(clusterId);
            if (cluster == null || !chosen.add(clusterId)) {
                return fail(409, "CANDIDATE_NOT_OFFERED",
                        "A selected set is not offered by the latest stored collection, or is selected twice.");
            }
            String option = selection.get("option") instanceof String s ? s : CONSOLIDATE;
            if (!CONSOLIDATE.equals(option) && !KEEP.equals(option)) {
                return fail(400, "CLEANUP_SELECTION_INVALID", "A set is consolidated or kept with a reason.");
            }
            String reason = reason(selection.get("reason"));
            if (KEEP.equals(option) && reason == null) return keepReason();
            String canonicalId = selection.get("canonicalId") instanceof String s ? s : canonical(scope, cluster);
            if (!cluster.memberIds().contains(canonicalId)) {
                return fail(400, "CLEANUP_SELECTION_INVALID", "The canonical object is a member of its set.");
            }
            List<String> drops = new ArrayList<>(cluster.memberIds());
            drops.remove(canonicalId);
            if (CONSOLIDATE.equals(option) && selection.get("dropObjectIds") instanceof List<?> asked) {
                if (asked.isEmpty() || !drops.containsAll(asked)) {
                    return fail(400, "CLEANUP_SELECTION_INVALID", "A replaced object is a member of its set other than the canonical one.");
                }
                drops.retainAll(asked);
            }
            group++;
            Obj canonical = scope.objects().get(canonicalId);
            for (String id : drops) {
                Obj object = scope.objects().get(id);
                if (!objects.add(id) || objects.size() > PolicyProposalService.MAX_ITEMS) {
                    return fail(400, "CLEANUP_SELECTION_INVALID",
                            "A stage holds at most " + PolicyProposalService.MAX_ITEMS + " objects, each once.");
                }
                ItemRow item = item(proposalId, items.size() + 1, scope, object, "I12", PolicyInsights.PROVEN,
                        List.of(DUPLICATE_OBJECTS, "GROUP_" + group), option, CONSOLIDATE.equals(option) ? canonical : null,
                        List.of(UNCOUNTED_REFERENCES), reason);
                items.add(item);
                options.merge(option, 1, Integer::sum);
                Map<String, Object> fact = fact(item, scope, object);
                fact.put("group", group);
                fact.put("canonicalId", canonicalId);
                fact.put("references", CONSOLIDATE.equals(option) ? scope.references(id).stream().map(PolicyCleanupObjectFlows::pin)
                        .toList() : List.of());
                facts.add(fact);
            }
        }
        Map<String, Object> selection = new LinkedHashMap<>();
        selection.put("items", facts);
        selection.put("collectedAt", scope.collectedAt().toString());
        Map<String, Object> plan = new LinkedHashMap<>();
        plan.put("options", options);
        plan.put("groups", group);
        plan.put("notSelected", scope.duplicates().size() - chosen.size());
        return store(actor, run, 1, proposalId, scope, items, ticket, selection, plan);
    }

    /** Stage 2 of Flow 8: delete the duplicates that pass the gate, or that the operator overrides with a reason. */
    private Answer deletion(String actor, Run run, Map<String, Object> body, Scope scope, String ticket) {
        Map<String, String> overrides = new HashMap<>();
        if (body.get("overrides") instanceof List<?> list) {
            for (Object value : list) {
                String reason = value instanceof Map<?, ?> o ? reason(o.get("reason")) : null;
                if (reason == null || !(((Map<?, ?>) value).get("itemId") instanceof String id)) {
                    return fail(400, "OVERRIDE_REASON_REQUIRED", "An override needs a held item and a reason of 10 to 2000 characters.");
                }
                overrides.put(id, reason);
            }
        }
        Set<Object> excluded = new LinkedHashSet<>(body.get("excludeItemIds") instanceof List<?> list ? list : List.of());
        String proposalId = UUID.randomUUID().toString();
        List<ItemRow> items = new ArrayList<>();
        List<Object> facts = new ArrayList<>(), results = new ArrayList<>();
        Set<String> gateIds = new LinkedHashSet<>();
        int held = 0, left = 0, overridden = 0;
        for (Gated g : gate(run, scope)) {
            String id = g.item().itemId();
            gateIds.add(id);
            boolean pass = PolicyCleanupGate.PASS.equals(g.result()), override = overrides.containsKey(id), gone = g.object() == null;
            if (override && gone) {
                return fail(409, "CANDIDATE_NOT_OFFERED", "An object that is no longer in the inventory has nothing to delete.");
            }
            boolean include = !gone && !excluded.contains(id) && (pass || override);
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("previousItemId", id);
            row.put("number", g.item().storedRuleNumber());
            row.put("result", g.result());
            if (g.reason() != null) row.put("reason", g.reason());
            row.put("included", include);
            row.put("overridden", include && !pass);
            results.add(row);
            if (!include) {
                if (gone) continue;
                if (excluded.contains(id)) left++;
                else held++;
                continue;
            }
            if (!pass) overridden++;
            List<String> warnings = new ArrayList<>(List.of(UNCOUNTED_REFERENCES));
            if (!pass) warnings.addAll(List.of("GATE_OVERRIDE", g.reason()));
            ItemRow item = item(proposalId, items.size() + 1, scope, g.object(), "I12", g.item().evidenceGrade(),
                    List.of(DUPLICATE_OBJECTS, pass ? "GATE_PASS" : "GATE_OVERRIDE"), REMOVE, null, warnings,
                    pass ? null : overrides.get(id));
            items.add(item);
            row.put("itemId", item.itemId());
            Map<String, Object> fact = fact(item, scope, g.object());
            fact.put("references", scope.references(g.object().id()).stream().map(PolicyCleanupObjectFlows::pin).toList());
            facts.add(fact);
        }
        if (!gateIds.containsAll(overrides.keySet())) {
            return fail(409, "CANDIDATE_NOT_OFFERED", "An override names an item that is not in this stage.");
        }
        if (items.isEmpty()) {
            return fail(409, "NOTHING_TO_APPROVE", "No object passes the gate and none is overridden; nothing to approve.");
        }
        Map<String, Object> selection = new LinkedHashMap<>();
        selection.put("items", facts);
        selection.put("gate", results);
        selection.put("collectedAt", scope.collectedAt().toString());
        Map<String, Object> plan = new LinkedHashMap<>();
        plan.put("options", Map.of(REMOVE, items.size()));
        plan.put("held", held);
        plan.put("excluded", left);
        plan.put("overridden", overridden);
        return store(actor, run, 2, proposalId, scope, items, ticket, selection, plan);
    }

    /** Records the approved proposal of one stage and appends its SELECTION and ACTION steps. */
    private Answer store(String actor, Run run, int stage, String proposalId, Scope scope, List<ItemRow> items, String ticket,
            Map<String, Object> selection, Map<String, Object> plan) {
        try {
            if (JSON.writeValueAsString(selection).length() > MAX_DETAIL_CHARS) {
                return fail(409, "CLEANUP_SELECTION_TOO_LARGE",
                        "The references of this selection are too many for one stage; select fewer objects.");
            }
        } catch (JsonProcessingException unwritable) {
            throw new IllegalStateException("A cleanup step cannot be written", unwritable);
        }
        Instant now = clock.instant();
        RunRow h = run.header();
        boolean proven = items.stream().allMatch(i -> PolicyInsights.PROVEN.equals(i.evidenceGrade()));
        String title = UNUSED_OBJECTS.equals(h.flow()) ? "Cleanup run: unused objects, stage " + stage
                : "Cleanup run: duplicate objects, stage " + stage + " of 2";
        HeaderRow draft = new HeaderRow(proposalId, UUID.randomUUID().toString(), h.policyId(), h.sourceId(), h.containerId(),
                h.vendor(), title, ticket, null, scope.collectedAt(), true, sha256(scope.versionLines()), null, false,
                proven ? "EQUIVALENT" : "NOT_PROVEN", PolicyProposalRepository.DRAFT, PolicyProposalRepository.NOT_APPLICABLE, null,
                actor, now, null, null, null, null, null, null, null, null, null, null);
        Proposal approved = ledger.createApproved(actor, draft, items, PolicyProposalDigest::of, now);
        plan.put("proposalDigest", approved.header().proposalDigestHex());
        Optional<Run> saved = runs.append(actor, h.runId(), List.of(
                step(h.runId(), PolicyCleanupRunRepository.KIND_SELECTION, stage, null, selection, actor, now),
                step(h.runId(), PolicyCleanupRunRepository.KIND_ACTION, stage, proposalId, plan, actor, now)),
                PolicyCleanupRunRepository.STAGE_APPROVED, null, now);
        if (saved.isEmpty()) return stateRefusal();
        return PolicyCleanupRunService.ok(PolicyCleanupRunService.wrap(view(saved.get())));
    }

    private static ItemRow item(String proposalId, int order, Scope scope, Obj object, String insight, String grade,
            List<String> codes, String option, Obj target, List<String> warnings, String reason) {
        String name = object.name().length() > 500 ? object.name().substring(0, 500) : object.name();
        return new ItemRow(UUID.randomUUID().toString(), proposalId, order, "object:" + object.id(), object.id(), "", false, order,
                name, "", 1, object.hash(), referenceHash(scope, object.id()), false, QUEUE, insight, grade, codes, option,
                target == null ? null : "object:" + target.id(), target == null ? null : target.hash(), null, "NO_BEHAVIOUR_CHANGE",
                warnings, reason, PolicyProposalRepository.ITEM_PENDING, null);
    }

    private static String referenceHash(Scope scope, String objectId) {
        return sha256(String.join("\n", scope.references(objectId).stream().map(Ref::line).sorted().toList()));
    }

    /** What a step stores about one object: ids, closed words and counts, never a name or a value. */
    private static Map<String, Object> fact(ItemRow item, Scope scope, Obj object) {
        Map<String, Object> fact = new LinkedHashMap<>();
        fact.put("itemId", item.itemId());
        fact.put("objectId", object.id());
        fact.put("objectType", object.type());
        fact.put("option", item.optionKind());
        fact.put("ruleCount", (int) scope.references(object.id()).stream().filter(r -> r.groupId() == null)
                .map(r -> r.policyId() + "|" + r.ruleId()).distinct().count());
        fact.put("groupCount", (int) scope.references(object.id()).stream().filter(r -> r.groupId() != null).count());
        return fact;
    }

    private static Map<String, Object> pin(Ref ref) {
        Map<String, Object> pin = new LinkedHashMap<>();
        if (ref.groupId() != null) {
            pin.put("groupId", ref.groupId());
            pin.put("groupHash", ref.groupHash());
        } else {
            pin.put("policyId", ref.policyId());
            pin.put("ruleId", ref.ruleId());
            pin.put("number", ref.ruleNumber());
            pin.put("cell", ref.cell());
            pin.put("ruleHash", ref.ruleHash());
            pin.put("objectsHash", ref.objectsHash());
        }
        return pin;
    }

    private static String reason(Object value) {
        return value instanceof String s && s.strip().length() >= 10 && s.length() <= 2000 ? s : null;
    }

    private static Answer keepReason() {
        return fail(400, "KEEP_REASON_REQUIRED", "Keeping an object needs a reason of 10 to 2000 characters.");
    }

    // ------------------------------------------------------------------ gate

    /** True when the stage's removal is observed in a complete collection newer than the one it was selected on. */
    private boolean gatePassed(Run run, Scope scope, int stage) {
        if (!scope.complete() || !newer(run, scope, stage)) return false;
        return action(run, stage).flatMap(s -> ledger.find(s.proposalId()))
                .map(p -> p.items().stream().anyMatch(i -> REMOVE.equals(i.optionKind())
                        && !scope.objects().containsKey(i.ruleId())))
                .orElse(false);
    }

    private static boolean newer(Run run, Scope scope, int stage) {
        Instant selected = instant((String) stepDetail(run, PolicyCleanupRunRepository.KIND_SELECTION, stage).get("collectedAt"));
        return selected != null && scope.collectedAt() != null && scope.collectedAt().isAfter(selected);
    }

    /** The unused objects no earlier stage of this run offered: what the removals released. */
    private static List<String> released(Run run, Scope scope) {
        Set<String> offered = new LinkedHashSet<>();
        for (StepRow s : run.steps()) {
            if (!PolicyCleanupRunRepository.KIND_SELECTION.equals(s.kind())) continue;
            if (detailOf(s).get("offered") instanceof List<?> ids) ids.forEach(id -> offered.add(String.valueOf(id)));
        }
        return scope.unused().stream().filter(id -> !offered.contains(id)).toList();
    }

    /** {@code object} is null when it is no longer in the inventory. */
    private record Gated(ItemRow item, ItemRow first, Obj object, String result, String reason, int references) {
    }

    /** The gate in front of the delete stage of Flow 8: one row per replaced duplicate. */
    private List<Gated> gate(Run run, Scope scope) {
        Optional<Proposal> proposal = action(run, 1).flatMap(s -> ledger.find(s.proposalId()));
        if (proposal.isEmpty()) return List.of();
        List<Gated> out = new ArrayList<>();
        for (ItemRow item : proposal.get().items()) {
            if (!CONSOLIDATE.equals(item.optionKind())) continue;
            Obj object = scope.objects().get(item.ruleId());
            Obj canonical = scope.objects().get(item.targetRuleKey().substring("object:".length()));
            int references = scope.references(item.ruleId()).size();
            String reason = !scope.complete() ? PolicyCleanupGate.INCOMPLETE_COLLECTION
                    : object == null ? PolicyCleanupGate.ALREADY_REMOVED
                    : !newer(run, scope, 1) ? PolicyCleanupGate.NOT_OBSERVED_YET
                    : canonical == null || !canonical.hash().equals(item.targetRuleHashHex()) ? CANONICAL_CHANGED
                    : !object.hash().equals(item.ruleHashHex()) ? OBJECT_CHANGED
                    : references > 0 ? STILL_REFERENCED : null;
            out.add(new Gated(item, item, object, reason == null ? PolicyCleanupGate.PASS : PolicyCleanupGate.HOLD, reason,
                    references));
        }
        return out;
    }

    private static Map<String, Object> gateView(Gated g, Map<String, Obj> objects) {
        Map<String, Object> v = new LinkedHashMap<>();
        v.put("itemId", g.item().itemId());
        v.put("number", g.item().storedRuleNumber());
        v.put("objectName", g.item().storedRuleName());
        Obj canonical = objects.get(g.item().targetRuleKey().substring("object:".length()));
        v.put("canonicalName", canonical == null ? "UNKNOWN" : canonical.name());
        v.put("result", g.result());
        v.put("reason", g.reason());
        v.put("referenceCount", g.references());
        v.put("overridable", g.object() != null);
        return v;
    }

    // ----------------------------------------------------------- observation

    /** Records what a newer complete collection shows for every approved item; closes the run when nothing is left. */
    boolean observe(Run run) {
        Optional<Scope> read = scope(run.header());
        if (read.isEmpty() || !read.get().complete()) return false;
        Scope scope = read.get();
        String runId = run.header().runId();
        Instant now = clock.instant();
        List<StepRow> steps = new ArrayList<>();
        for (StepRow action : run.steps()) {
            if (!PolicyCleanupRunRepository.KIND_ACTION.equals(action.kind()) || !newer(run, scope, action.stage())) continue;
            Optional<Proposal> proposal = ledger.find(action.proposalId());
            if (proposal.isEmpty()) continue;
            List<ObservedItem> marks = new ArrayList<>();
            List<Object> changed = new ArrayList<>();
            boolean all = true;
            for (ItemRow item : proposal.get().items()) {
                String observed = observation(scope, item);
                boolean moved = !observed.equals(item.itemObservation());
                Instant at = moved ? scope.collectedAt() : item.observedAt();
                marks.add(new ObservedItem(item.itemId(), observed, at));
                all &= !PolicyProposalRepository.ITEM_PENDING.equals(observed) && !PolicyProposalRepository.DRIFTED.equals(observed);
                if (moved) {
                    Map<String, Object> pin = new LinkedHashMap<>();
                    pin.put("itemId", item.itemId());
                    pin.put("observation", observed);
                    pin.put("observedAt", iso(at));
                    changed.add(pin);
                }
            }
            if (changed.isEmpty()) continue;
            ledger.recordObservation(PolicyCleanupRunService.OBSERVE_ACTOR, proposal.get().header().proposalId(),
                    all ? PolicyProposalRepository.OBSERVED_COMPLETE : PolicyProposalRepository.OBSERVED_PARTIAL, marks,
                    scope.collectedAt(), now);
            Map<String, Object> detail = new LinkedHashMap<>();
            detail.put("items", changed);
            detail.put("collectedAt", scope.collectedAt().toString());
            detail.put("objectCount", scope.objects().size());
            steps.add(step(runId, PolicyCleanupRunRepository.KIND_OBSERVATION, action.stage(), action.proposalId(), detail,
                    PolicyCleanupRunService.OBSERVE_ACTOR, now));
        }
        boolean done = complete(run, scope);
        if (steps.isEmpty() && !done) return false;
        if (done) {
            steps.add(step(runId, PolicyCleanupRunRepository.KIND_CLOSE, null, null,
                    Map.of("state", PolicyCleanupRunRepository.CLOSED_COMPLETE), PolicyCleanupRunService.OBSERVE_ACTOR, now));
        }
        return runs.append(PolicyCleanupRunService.OBSERVE_ACTOR, runId, steps,
                done ? PolicyCleanupRunRepository.CLOSED_COMPLETE : null, null, now).isPresent();
    }

    /** A later collection never takes back what was observed, except that a replaced duplicate may then also be removed. */
    private static String observation(Scope scope, ItemRow item) {
        String before = item.itemObservation();
        Obj object = scope.objects().get(item.ruleId());
        boolean same = object != null && object.hash().equals(item.ruleHashHex());
        if (KEEP.equals(item.optionKind())) {
            return same ? PolicyProposalRepository.KEPT_VALID : PolicyProposalRepository.KEPT_INVALIDATED;
        }
        if (PolicyProposalRepository.REMOVAL_OBSERVED.equals(before)) return before;
        if (object == null) return PolicyProposalRepository.REMOVAL_OBSERVED;
        if (PolicyProposalRepository.REPLACE_OBSERVED.equals(before)) return before;
        boolean consolidate = CONSOLIDATE.equals(item.optionKind());
        Obj canonical = consolidate ? scope.objects().get(item.targetRuleKey().substring("object:".length())) : null;
        if (!same || consolidate && (canonical == null || !canonical.hash().equals(item.targetRuleHashHex()))) {
            return PolicyProposalRepository.DRIFTED;
        }
        return consolidate && scope.references(item.ruleId()).isEmpty() ? PolicyProposalRepository.REPLACE_OBSERVED
                : PolicyProposalRepository.ITEM_PENDING;
    }

    /** Every removal is observed and nothing is left to do; evidence that cannot be read is never complete. */
    boolean complete(Run run) {
        Optional<Scope> read = scope(run.header());
        return read.isPresent() && read.get().complete() && complete(run, read.get());
    }

    private boolean complete(Run run, Scope scope) {
        Optional<Proposal> first = action(run, 1).flatMap(s -> ledger.find(s.proposalId()));
        if (first.isEmpty()) return false;
        if (DUPLICATE_OBJECTS.equals(run.header().flow())) {
            if (first.get().items().stream().noneMatch(i -> CONSOLIDATE.equals(i.optionKind()))) return true;
            Optional<StepRow> second = action(run, 2);
            if (second.isEmpty()) return false;
            Map<String, Object> plan = detailOf(second.get());
            if (number(plan.get("held")) + number(plan.get("excluded")) > 0) return false;
            return ledger.find(second.get().proposalId()).map(p -> p.items().stream()
                    .allMatch(i -> PolicyProposalRepository.REMOVAL_OBSERVED.equals(i.itemObservation()))).orElse(false);
        }
        for (int stage = 1; stage <= lastStage(run); stage++) {
            Optional<Proposal> proposal = action(run, stage).flatMap(s -> ledger.find(s.proposalId()));
            if (proposal.isEmpty() || !proposal.get().items().stream().filter(i -> REMOVE.equals(i.optionKind()))
                    .allMatch(i -> PolicyProposalRepository.REMOVAL_OBSERVED.equals(i.itemObservation()))) return false;
        }
        return released(run, scope).isEmpty();
    }

    // ---------------------------------------------------------------- report

    /** The approved items of every stage with their latest observation (names unmasked; the caller projects them). */
    private List<Object> approvedItems(Run run) {
        List<Object> out = new ArrayList<>();
        for (int stage = 1; stage <= lastStage(run); stage++) {
            Optional<Proposal> proposal = action(run, stage).flatMap(s -> ledger.find(s.proposalId()));
            if (proposal.isEmpty()) continue;
            for (ItemRow item : proposal.get().items()) {
                if (out.size() >= PolicyProposalService.MAX_ITEMS) return out;
                Map<String, Object> row = new LinkedHashMap<>();
                row.put("stage", stage);
                row.put("itemId", item.itemId());
                row.put("objectName", item.storedRuleName());
                row.put("option", item.optionKind());
                row.put("observation", item.itemObservation());
                row.put("observedAt", iso(item.observedAt()));
                out.add(row);
            }
        }
        return out;
    }

    /** The object part of the "Cleanup run" block of one stage's report (unmasked; the report projects it). */
    void reportFields(Run run, int stage, Map<String, Object> block) {
        RunRow h = run.header();
        Optional<Scope> read = scope(h);
        read.ifPresent(s -> {
            block.put("scopeKind", s.kind());
            block.put("scopeName", s.name());
            block.put("objectCount", s.objects().size());
            block.put("uncounted", s.uncounted());
        });
        block.put("vendor", h.vendor());
        // The rule flows' counter evidence does not exist here; the reference pins reach the report as named lines below.
        block.remove("counters");
        run.steps().stream().filter(s -> PolicyCleanupRunRepository.KIND_SCOPE.equals(s.kind())).findFirst()
                .ifPresent(s -> block.put("objectCountBefore", detailOf(s).get("objectCount")));
        List<Object> removed = new ArrayList<>();
        for (int n = 1; n <= lastStage(run); n++) {
            Optional<Proposal> proposal = action(run, n).flatMap(s -> ledger.find(s.proposalId()));
            if (proposal.isEmpty()) continue;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("stage", n);
            row.put("selected", proposal.get().items().size());
            row.put("removed", proposal.get().items().stream()
                    .filter(i -> PolicyProposalRepository.REMOVAL_OBSERVED.equals(i.itemObservation())).count());
            row.put("kept", proposal.get().items().stream().filter(i -> KEEP.equals(i.optionKind())).count());
            removed.add(row);
        }
        block.put("removedByStage", removed);
        block.put("objects", reportObjects(run, stage, read.orElse(null)));
        if (DUPLICATE_OBJECTS.equals(h.flow())) block.put("manualCheck", MANUAL_CHECK);
    }

    private List<Object> reportObjects(Run run, int stage, Scope scope) {
        Optional<Proposal> proposal = action(run, stage).flatMap(s -> ledger.find(s.proposalId()));
        if (proposal.isEmpty()) return List.of();
        Map<Object, Map<?, ?>> facts = new HashMap<>();
        if (stepDetail(run, PolicyCleanupRunRepository.KIND_SELECTION, stage).get("items") instanceof List<?> rows) {
            for (Object value : rows) if (value instanceof Map<?, ?> row) facts.put(row.get("itemId"), row);
        }
        Map<String, String> groupNames = new HashMap<>();
        if (scope != null) {
            scope.objects().values().forEach(o -> groupNames.put(o.id(), o.name()));
            scope.references().values().forEach(refs -> refs.stream().filter(r -> r.groupId() != null)
                    .forEach(r -> groupNames.put(r.groupId(), r.groupName())));
        }
        Map<String, Optional<PolicySnapshot>> policies = new HashMap<>();
        Map<String, Map<String, PolicySnapshot.Rule>> rules = new HashMap<>();
        List<Object> out = new ArrayList<>();
        for (ItemRow item : proposal.get().items()) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("number", item.storedRuleNumber());
            row.put("objectId", item.ruleId());
            row.put("objectName", item.storedRuleName());
            row.put("grade", item.evidenceGrade());
            row.put("option", item.optionKind());
            row.put("observation", item.itemObservation());
            row.put("warnings", item.policyWarnings());
            Map<?, ?> fact = facts.getOrDefault(item.itemId(), Map.of());
            row.put("objectType", fact.get("objectType"));
            row.put("ruleCount", fact.get("ruleCount"));
            row.put("groupCount", fact.get("groupCount"));
            if (item.targetRuleKey() != null) {
                Obj canonical = scope == null ? null : scope.objects().get(item.targetRuleKey().substring("object:".length()));
                row.put("canonicalName", canonical == null ? "UNKNOWN" : canonical.name());
            }
            if (fact.get("references") instanceof List<?> references) {
                List<Object> lines = new ArrayList<>();
                for (Object value : references) {
                    if (!(value instanceof Map<?, ?> ref)) continue;
                    Map<String, Object> line = new LinkedHashMap<>();
                    if (ref.get("groupId") instanceof String groupId) {
                        line.put("groupName", groupNames.getOrDefault(groupId, "UNKNOWN"));
                    } else {
                        String policyId = String.valueOf(ref.get("policyId"));
                        Optional<PolicySnapshot> policy = policies.computeIfAbsent(policyId, evidence::find);
                        PolicySnapshot.Rule rule = rules.computeIfAbsent(policyId, k -> {
                            Map<String, PolicySnapshot.Rule> byId = new HashMap<>();
                            policy.ifPresent(p -> p.sections().forEach(s -> s.rules().forEach(r -> byId.put(r.id(), r))));
                            return byId;
                        }).get(String.valueOf(ref.get("ruleId")));
                        line.put("policyName", policy.map(p -> p.metadata().name()).orElse("UNKNOWN"));
                        line.put("number", ref.get("number"));
                        line.put("ruleName", rule == null || rule.name() == null ? "UNKNOWN" : rule.name());
                        line.put("cell", ref.get("cell"));
                    }
                    lines.add(line);
                }
                row.put("references", lines);
            }
            out.add(row);
        }
        return out;
    }
}
