package com.securityexpert.nexus.ui2.service.policy;

import static com.securityexpert.nexus.ui2.service.policy.PolicyCleanupRunService.action;
import static com.securityexpert.nexus.ui2.service.policy.PolicyCleanupRunService.counterFacts;
import static com.securityexpert.nexus.ui2.service.policy.PolicyCleanupRunService.fail;
import static com.securityexpert.nexus.ui2.service.policy.PolicyCleanupRunService.instant;
import static com.securityexpert.nexus.ui2.service.policy.PolicyCleanupRunService.sha256;
import static com.securityexpert.nexus.ui2.service.policy.PolicyCleanupRunService.stepDetail;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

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
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Cell;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.PolicyObject;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Section;
import com.securityexpert.nexus.ui2.service.policy.PolicyCleanupRunService.Candidates;
import com.securityexpert.nexus.ui2.service.policy.PolicyCleanupRunService.Current;
import com.securityexpert.nexus.ui2.service.policy.PolicyCleanupRunService.Gated;
import com.securityexpert.nexus.ui2.service.policy.PolicyCleanupRunService.Index;
import com.securityexpert.nexus.ui2.service.policy.PolicyInsightsObservedNarrower.Dimension;
import com.securityexpert.nexus.ui2.service.policy.PolicyInsightsObservedNarrower.Range;
import com.securityexpert.nexus.ui2.service.policy.PolicyProposalService.Answer;

/**
 * The two log-backed cleanup flows (design POLICY_INSIGHTS_CLEANUP_WORKFLOWS_DESIGN_2026_12_18.md sections 8, 12.3 and 16
 * step 11), on the run and proposal ledgers of the rule flows:
 * <ul>
 *   <li>Flow 5: stage 1 removes members the usage ledger did not see (I13) from their rule cells; stage 2 deletes the
 *       objects (ledger I11) that are then referenced nowhere. The last member of a cell is never offered (Q17).</li>
 *   <li>Flow 9b: stage 1 writes a narrower rule directly above a broad rule (I14) and keeps the broad rule as a logged
 *       catch-all; stage 2 disables it, stage 3 deletes it, each only after no hit and no logged flow on it (Q31).</li>
 * </ul>
 * <b>W0: nothing here contacts a device</b>: an administrator applies each plan and a later collection verifies it.
 */
final class PolicyCleanupLogFlows {
    static final String LOG_FINDINGS = "LOG_FINDINGS", NARROWING = "NARROWING";
    static final String REMOVE_MEMBER = "REMOVE_MEMBER", NARROW = "NARROW_RULE", KEEP = "KEEP_WITH_REASON";
    static final String NOT_PROOF = "NOT_PROOF_OF_UNUSED";
    static final String MAY_ALLOW_UNOBSERVED = "MAY_ALLOW_UNOBSERVED_COMBINATIONS";
    private static final int MAX_REASON = 2000;
    private static final Map<String, String> CELL_WORD = Map.of("S", "source", "D", "destination", "V", "service");
    private static final List<String> CELLS = List.of("S", "D", "V");

    private final PolicyCleanupRunService service;

    PolicyCleanupLogFlows(PolicyCleanupRunService service) {
        this.service = service;
    }

    static boolean handles(String flow) {
        return LOG_FINDINGS.equals(flow) || NARROWING.equals(flow);
    }

    // ------------------------------------------------------------ candidates

    private record Unseen(int notSeenDays, int coveredDays, String from, String to) {
    }

    /** {@code cells}: cell letter to the members of that cell the ledger did not see, never every member of the cell. */
    private record MemberRow(Section section, Rule rule, Map<String, Map<String, Unseen>> cells) {
    }

    /** {@code needs}: rule id to cell letter to the references that must be removed before the object is unreferenced. */
    private record ObjectRow(String uid, String name, Map<String, Map<String, List<String>>> needs) {
    }

    private record Members(Map<String, MemberRow> rules, Map<String, ObjectRow> objects, Map<String, Integer> excluded) {
    }

    private record CellPlan(List<String> objectIds, List<String> entries, String digest) {
    }

    private record NarrowRow(Section section, Rule rule, Map<Dimension, CellPlan> cells, Object observedDays,
            boolean mayAllowUnobserved) {
    }

    private record Narrows(Map<String, NarrowRow> rules, Map<String, Integer> excluded) {
    }

    Candidates summary(PolicySnapshot snapshot, String flow) {
        if (NARROWING.equals(flow)) {
            Narrows narrows = narrows(snapshot);
            return new Candidates(List.of(), narrows.excluded(), null, narrows.rules().size());
        }
        Members members = members(snapshot);
        return new Candidates(List.of(), members.excluded(), null, members.rules().size());
    }

    private static Cell cellOf(Rule rule, String cell) {
        return "S".equals(cell) ? rule.source() : "D".equals(cell) ? rule.destination() : rule.service();
    }

    private Members members(PolicySnapshot snapshot) {
        PolicyInsights.Report report = service.evidence.insights(snapshot, service.evidence.unusedDays());
        Map<String, Rule> rules = PolicyCleanupRunService.rulesById(snapshot);
        Map<String, Map<String, Map<String, Unseen>>> found = new LinkedHashMap<>();
        for (PolicyInsights.Insight i : report.insights()) {
            if (!"I13".equals(i.type()) || i.rules().isEmpty() || i.objectIds().isEmpty()) continue;
            String cell = switch (String.valueOf(i.counter().get("dimension"))) {
                case "source" -> "S";
                case "destination" -> "D";
                case "service" -> "V";
                default -> null;
            };
            if (cell == null) continue;
            found.computeIfAbsent(i.rules().get(0).ruleId(), k -> new LinkedHashMap<>())
                    .computeIfAbsent(cell, k -> new LinkedHashMap<>())
                    .put(i.objectIds().get(0), new Unseen(PolicyCleanupRunService.number(i.counter().get("notSeenCoveredDays")),
                            PolicyCleanupRunService.number(i.counter().get("coveredDays")),
                            (String) i.counter().get("rangeStart"), (String) i.counter().get("rangeEnd")));
        }
        Map<String, Integer> excluded = new LinkedHashMap<>();
        Map<String, MemberRow> out = new LinkedHashMap<>();
        for (Section section : snapshot.sections()) {
            for (Rule rule : section.rules()) {
                Map<String, Map<String, Unseen>> cells = found.get(rule.id());
                if (cells == null || Boolean.FALSE.equals(rule.enabled())) continue;
                Map<String, Map<String, Unseen>> offered = new LinkedHashMap<>();
                for (String cell : CELLS) {
                    Map<String, Unseen> unseen = cells.get(cell);
                    Cell stored = cellOf(rule, cell);
                    if (unseen == null || stored.negated()) continue;
                    Map<String, Unseen> present = new LinkedHashMap<>(unseen);
                    present.keySet().retainAll(stored.refs());
                    if (present.isEmpty()) continue;
                    // Q17: what an empty cell means to the vendor is not known.
                    if (present.size() == new LinkedHashSet<>(stored.refs()).size()) {
                        excluded.merge("LAST_MEMBER", 1, Integer::sum);
                        continue;
                    }
                    offered.put(cell, present);
                }
                if (!offered.isEmpty()) out.put(rule.id(), new MemberRow(section, rule, offered));
            }
        }
        return new Members(out, objects(snapshot, report, rules, out, excluded), excluded);
    }

    /** The ledger I11 objects whose every reference is an offered member removal. */
    private static Map<String, ObjectRow> objects(PolicySnapshot snapshot, PolicyInsights.Report report, Map<String, Rule> rules,
            Map<String, MemberRow> offered, Map<String, Integer> excluded) {
        Map<String, ObjectRow> out = new LinkedHashMap<>();
        for (PolicyInsights.Insight i : report.insights()) {
            if (!"I11".equals(i.type()) || !"ledger".equals(i.counter().get("source")) || i.objectIds().isEmpty()) continue;
            String uid = i.objectIds().get(0);
            String alias = PolicySnapshot.ref(snapshot.metadata().id(), "object", uid);
            Map<String, Map<String, List<String>>> needs = new LinkedHashMap<>();
            String name = null;
            boolean all = true;
            for (Rule rule : rules.values()) {
                for (String cell : CELLS) {
                    for (String ref : cellOf(rule, cell).refs()) {
                        if (!ref.equals(uid) && !ref.equals(alias)) continue;
                        PolicyObject object = snapshot.objects().get(ref);
                        if (object != null) name = object.name();
                        MemberRow row = offered.get(rule.id());
                        if (row == null || !row.cells().getOrDefault(cell, Map.of()).containsKey(ref)) all = false;
                        needs.computeIfAbsent(rule.id(), k -> new LinkedHashMap<>())
                                .computeIfAbsent(cell, k -> new ArrayList<>()).add(ref);
                    }
                }
            }
            if (all && !needs.isEmpty()) out.put(uid, new ObjectRow(uid, name == null ? "UNKNOWN" : name, needs));
            else excluded.merge("OBJECT_NOT_OFFERED", 1, Integer::sum);
        }
        return out;
    }

    private Narrows narrows(PolicySnapshot snapshot) {
        PolicyInsights.Report report = service.evidence.insights(snapshot, service.evidence.unusedDays());
        Map<String, PolicyInsights.Insight> found = new HashMap<>();
        for (PolicyInsights.Insight i : report.insights()) {
            if ("I14".equals(i.type()) && !i.rules().isEmpty()) found.put(i.rules().get(0).ruleId(), i);
        }
        Map<String, NarrowRow> out = new LinkedHashMap<>();
        Map<String, Integer> excluded = new LinkedHashMap<>();
        for (Section section : snapshot.sections()) {
            for (Rule rule : section.rules()) {
                PolicyInsights.Insight insight = found.get(rule.id());
                if (insight == null) continue;
                if (Boolean.FALSE.equals(rule.enabled())) {
                    excluded.merge("DISABLED_RULE", 1, Integer::sum);
                    continue;
                }
                if (PolicyCleanupRunService.timed(snapshot, rule)) {
                    excluded.merge("TIMED_RULE", 1, Integer::sum);
                    continue;
                }
                Map<Dimension, CellPlan> cells = new LinkedHashMap<>();
                boolean readable = true;
                if (insight.counter().get("narrowTo") instanceof Map<?, ?> narrowTo) {
                    for (Dimension dimension : Dimension.values()) {
                        if (!(narrowTo.get(word(dimension)) instanceof Map<?, ?> proposal)) continue;
                        List<String> objectIds = strings(proposal.get("objectIds")), entries = strings(proposal.get("entries"));
                        Optional<String> digest = expected(snapshot, dimension, objectIds, entries);
                        readable &= digest.isPresent();
                        digest.ifPresent(d -> cells.put(dimension, new CellPlan(objectIds, entries, d)));
                    }
                }
                if (!readable || cells.isEmpty()) excluded.merge("NOT_EVALUABLE", 1, Integer::sum);
                else out.put(rule.id(), new NarrowRow(section, rule, cells, insight.counter().get("observedDays"),
                        // Only a proven "false" drops the warning.
                        !Boolean.FALSE.equals(insight.counter().get("mayAllowUnobserved"))));
            }
        }
        return new Narrows(out, excluded);
    }

    private static String word(Dimension dimension) {
        return dimension.name().toLowerCase(java.util.Locale.ROOT);
    }

    private static List<String> strings(Object value) {
        return value instanceof List<?> list ? list.stream().map(String::valueOf).toList() : List.of();
    }

    private static Cell cell(Rule rule, Dimension dimension) {
        return switch (dimension) {
            case SOURCE -> rule.source();
            case DESTINATION -> rule.destination();
            case SERVICE -> rule.service();
        };
    }

    /** The digest of the addresses or ports the planned cell matches: the reused objects and the listed entries together. */
    private static Optional<String> expected(PolicySnapshot snapshot, Dimension dimension, List<String> objectIds,
            List<String> entries) {
        List<Range> ranges = new ArrayList<>();
        try {
            for (String entry : entries) ranges.add(PolicyInsightsObservedNarrowerFacts.parse(dimension, entry));
        } catch (IllegalArgumentException unreadable) {
            return Optional.empty();
        }
        for (String id : objectIds) {
            var resolved = PolicyInsightsObservedNarrowerFacts.cellRanges(snapshot, new Cell(List.of(id), false), dimension);
            if (resolved.isEmpty()) return Optional.empty();
            ranges.addAll(resolved.get());
        }
        return ranges.isEmpty() ? Optional.empty() : Optional.of(digest(PolicyInsightsObservedNarrower.merge(ranges)));
    }

    private static String digest(List<Range> merged) {
        StringBuilder text = new StringBuilder();
        for (Range range : merged) text.append(range.start()).append('-').append(range.end()).append(',');
        return sha256(text.toString());
    }

    private static String name(PolicySnapshot snapshot, String id) {
        PolicyObject object = snapshot.objects().get(id);
        return object == null ? "UNKNOWN" : object.name();
    }

    private static List<String> names(PolicySnapshot snapshot, List<String> ids) {
        return ids.stream().map(id -> name(snapshot, id)).toList();
    }

    // ------------------------------------------------------------------ view

    void selectionView(PolicySnapshot snapshot, String flow, Map<String, Object> view) {
        if (NARROWING.equals(flow)) {
            Narrows narrows = narrows(snapshot);
            view.put("narrowCandidates", narrows.rules().values().stream().limit(PolicyProposalService.MAX_ITEMS).map(n -> {
                Map<String, Object> row = ruleRow(n.rule());
                row.put("observedDays", n.observedDays());
                row.put("mayAllowUnobserved", n.mayAllowUnobserved());
                row.put("cells", n.cells().entrySet().stream().map(e -> {
                    Map<String, Object> c = new LinkedHashMap<>();
                    c.put("cell", word(e.getKey()));
                    c.put("currentEntries", cell(n.rule(), e.getKey()).refs().size());
                    c.put("objectNames", names(snapshot, e.getValue().objectIds()));
                    c.put("entries", e.getValue().entries());
                    return c;
                }).toList());
                return row;
            }).toList());
            view.put("candidatesTotal", narrows.rules().size());
            view.put("excluded", narrows.excluded());
            return;
        }
        Members members = members(snapshot);
        view.put("logCandidates", members.rules().values().stream().limit(PolicyProposalService.MAX_ITEMS).map(m -> {
            Map<String, Object> row = ruleRow(m.rule());
            List<Object> list = new ArrayList<>();
            m.cells().forEach((cell, refs) -> refs.forEach((id, unseen) -> {
                Map<String, Object> member = new LinkedHashMap<>();
                member.put("memberId", id);
                member.put("memberName", name(snapshot, id));
                member.put("cell", CELL_WORD.get(cell));
                member.put("notSeenCoveredDays", unseen.notSeenDays());
                member.put("coveredDays", unseen.coveredDays());
                member.put("windowFrom", unseen.from());
                member.put("windowTo", unseen.to());
                list.add(member);
            }));
            row.put("members", list);
            row.put("warnings", List.of(NOT_PROOF));
            return row;
        }).toList());
        view.put("candidatesTotal", members.rules().size());
        view.put("logObjects", members.objects().values().stream().map(o -> {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("objectId", o.uid());
            row.put("objectName", o.name());
            row.put("memberIds", o.needs().values().stream().flatMap(c -> c.values().stream()).flatMap(List::stream).distinct().toList());
            row.put("ruleCount", o.needs().size());
            return row;
        }).toList());
        view.put("excluded", members.excluded());
    }

    private static Map<String, Object> ruleRow(Rule rule) {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("ruleId", rule.id());
        row.put("number", rule.number());
        row.put("ruleName", rule.name());
        return row;
    }

    // --------------------------------------------------------------- stage 1

    private record Choice(String ruleId, String option, Map<?, ?> selection) {
    }

    Answer approveFirst(String actor, Run run, Map<String, Object> body) {
        Optional<PolicySnapshot> latest = service.evidence.find(run.header().policyId());
        if (latest.isEmpty() || !latest.get().ruleComplete()) {
            return fail(409, "SNAPSHOT_NOT_COMPLETE",
                    "The latest stored policy snapshot is not complete; an approval needs a complete snapshot.");
        }
        if (!(body.get("selections") instanceof List<?> selections) || selections.isEmpty()
                || selections.size() > PolicyProposalService.MAX_ITEMS) {
            return fail(400, "CLEANUP_SELECTION_INVALID",
                    "A stage needs 1 to " + PolicyProposalService.MAX_ITEMS + " selected rules.");
        }
        boolean narrowing = NARROWING.equals(run.header().flow());
        Map<String, Choice> choices = new LinkedHashMap<>();
        for (Object value : selections) {
            if (!(value instanceof Map<?, ?> selection) || !(selection.get("ruleId") instanceof String ruleId)) {
                return fail(400, "CLEANUP_SELECTION_INVALID", "Every selection names a rule and an option.");
            }
            String option = selection.get("option") instanceof String s ? s : narrowing ? NARROW : REMOVE_MEMBER;
            if (!option.equals(KEEP) && !option.equals(narrowing ? NARROW : REMOVE_MEMBER)) {
                return fail(400, "CLEANUP_SELECTION_INVALID", "That option is not offered for this rule.");
            }
            if (choices.put(ruleId, new Choice(ruleId, option, selection)) != null) return notOffered();
        }
        return narrowing ? approveNarrow(actor, run, latest.get(), choices, body)
                : approveMembers(actor, run, latest.get(), choices, body);
    }

    private static Answer notOffered() {
        return fail(409, "CANDIDATE_NOT_OFFERED",
                "A selected rule or member is not offered by the latest stored collection, or is selected twice.");
    }

    private Answer approveMembers(String actor, Run run, PolicySnapshot latest, Map<String, Choice> choices,
            Map<String, Object> body) {
        Members members = members(latest);
        List<Map<String, Object>> items = new ArrayList<>();
        Map<String, Map<String, List<String>>> removed = new LinkedHashMap<>();
        for (Choice choice : choices.values()) {
            MemberRow row = members.rules().get(choice.ruleId());
            if (row == null) return notOffered();
            Set<String> wanted = choice.selection().get("memberIds") instanceof List<?> ids
                    ? new LinkedHashSet<>(strings(ids)) : null;
            Map<String, List<String>> cells = new LinkedHashMap<>();
            Set<String> taken = new LinkedHashSet<>();
            row.cells().forEach((cell, refs) -> {
                List<String> chosen = refs.keySet().stream().filter(id -> wanted == null || wanted.contains(id)).toList();
                if (!chosen.isEmpty()) cells.put(cell, chosen);
                taken.addAll(chosen);
            });
            if (wanted != null && !taken.containsAll(wanted)) return notOffered();
            if (taken.isEmpty()) return fail(400, "CLEANUP_SELECTION_INVALID", "A selected rule needs at least one member.");
            List<String> codes = new ArrayList<>(List.of(PolicyCleanupRunService.flowCode(LOG_FINDINGS)));
            boolean remove = REMOVE_MEMBER.equals(choice.option());
            if (remove) {
                codes.addAll(PolicyProposalObservation.memberPinTokens(latest, row.section(), row.rule(), cells));
                removed.put(choice.ruleId(), cells);
            }
            items.add(PolicyCleanupRunService.item(choice.ruleId(), "broad", "I13", PolicyInsightsUnusedMember.GRADE, codes,
                    choice.option(), remove ? "BEHAVIOUR_MAY_CHANGE" : "NO_BEHAVIOUR_CHANGE",
                    remove ? List.of(NOT_PROOF) : List.of(), choice.selection().get("reason")));
        }
        List<String> objectIds = new ArrayList<>(new LinkedHashSet<>(strings(body.get("objectIds"))));
        for (String uid : objectIds) {
            ObjectRow object = members.objects().get(uid);
            if (object == null) return notOffered();
            boolean covered = object.needs().entrySet().stream().allMatch(need -> need.getValue().entrySet().stream()
                    .allMatch(c -> removed.getOrDefault(need.getKey(), Map.of()).getOrDefault(c.getKey(), List.of())
                            .containsAll(c.getValue())));
            if (!covered) {
                return fail(409, "OBJECT_MEMBERS_NOT_SELECTED",
                        "An object is deleted only after its references are removed; select those member removals too.");
            }
        }
        Answer approved = service.propose(actor, run, 1, items, body.get("changeTicketRef"), Map.of());
        if (!approved.isOk()) return approved;
        var stored = PolicyCleanupRunService.storedItems(approved.body());
        List<Object> facts = new ArrayList<>();
        String from = null, to = null;
        for (Choice choice : choices.values()) {
            var item = stored.get(choice.ruleId());
            MemberRow row = members.rules().get(choice.ruleId());
            if (item == null) continue;
            Map<String, Object> fact = counterFacts(new Current(row.section(), row.rule(), false));
            fact.put("itemId", item.itemId());
            fact.put("option", item.option());
            Map<String, Object> cells = new LinkedHashMap<>();
            int notSeen = Integer.MAX_VALUE;
            for (var cell : removed.getOrDefault(choice.ruleId(), Map.of()).entrySet()) {
                cells.put(CELL_WORD.get(cell.getKey()), cell.getValue());
                for (String id : cell.getValue()) {
                    Unseen unseen = row.cells().get(cell.getKey()).get(id);
                    notSeen = Math.min(notSeen, unseen.notSeenDays());
                    if (unseen.from() != null && (from == null || unseen.from().compareTo(from) < 0)) from = unseen.from();
                    if (unseen.to() != null && (to == null || unseen.to().compareTo(to) > 0)) to = unseen.to();
                }
            }
            fact.put("cells", cells);
            if (notSeen != Integer.MAX_VALUE) fact.put("notSeenCoveredDays", notSeen);
            facts.add(fact);
        }
        Map<String, Object> selection = new LinkedHashMap<>();
        selection.put("items", facts);
        selection.put("objectIds", objectIds);
        selection.put("windowFrom", from);
        selection.put("windowTo", to);
        selection.put("collectedAt", latest.metadata().collectedAt());
        Map<String, Object> plan = new LinkedHashMap<>();
        plan.put("options", options(items));
        plan.put("notSelected", members.rules().size() - choices.size());
        plan.put("objects", objectIds.size());
        return service.appendStage(actor, run, 1, approved, selection, plan);
    }

    private static Map<String, Integer> options(List<Map<String, Object>> items) {
        Map<String, Integer> out = new LinkedHashMap<>();
        items.forEach(i -> out.merge((String) i.get("optionKind"), 1, Integer::sum));
        return out;
    }

    private Answer approveNarrow(String actor, Run run, PolicySnapshot latest, Map<String, Choice> choices,
            Map<String, Object> body) {
        Narrows narrows = narrows(latest);
        List<Map<String, Object>> items = new ArrayList<>();
        for (Choice choice : choices.values()) {
            NarrowRow row = narrows.rules().get(choice.ruleId());
            if (row == null) return notOffered();
            boolean narrow = NARROW.equals(choice.option());
            Object reason = choice.selection().get("reason");
            if (narrow) {
                // The listed addresses and ports are part of the plan; they are kept with the decision, masked for aiview.
                String entries = row.cells().entrySet().stream().filter(e -> !e.getValue().entries().isEmpty())
                        .map(e -> word(e.getKey()) + ": " + String.join(", ", e.getValue().entries()))
                        .collect(java.util.stream.Collectors.joining("; "));
                reason = entries.isEmpty() ? null : entries.substring(0, Math.min(entries.length(), MAX_REASON));
            }
            items.add(PolicyCleanupRunService.item(choice.ruleId(), "broad", "I14", PolicyInsightsObservedNarrower.GRADE,
                    List.of(PolicyCleanupRunService.flowCode(NARROWING)), choice.option(), "NO_BEHAVIOUR_CHANGE",
                    !narrow ? List.of() : row.mayAllowUnobserved() ? List.of(NOT_PROOF, MAY_ALLOW_UNOBSERVED) : List.of(NOT_PROOF),
                    reason));
        }
        Answer approved = service.propose(actor, run, 1, items, body.get("changeTicketRef"), Map.of());
        if (!approved.isOk()) return approved;
        var stored = PolicyCleanupRunService.storedItems(approved.body());
        List<Object> facts = new ArrayList<>();
        int group = 0;
        for (Choice choice : choices.values()) {
            var item = stored.get(choice.ruleId());
            NarrowRow row = narrows.rules().get(choice.ruleId());
            if (item == null) continue;
            Map<String, Object> fact = counterFacts(new Current(row.section(), row.rule(), false));
            fact.put("itemId", item.itemId());
            fact.put("option", item.option());
            fact.put("group", ++group);
            Map<String, Object> cells = new LinkedHashMap<>();
            row.cells().forEach((dimension, plan) -> cells.put(word(dimension),
                    Map.of("objectIds", plan.objectIds(), "digest", plan.digest(), "entryCount", plan.entries().size())));
            fact.put("cells", cells);
            fact.put("observedDays", row.observedDays());
            facts.add(fact);
        }
        Set<String> baseline = new LinkedHashSet<>();
        for (Section section : latest.sections()) {
            for (Rule rule : section.rules()) {
                baseline.add(PolicyProposalObservation.ruleKeyDigest(PolicyDisabledRuleFacts.historyRuleKey(section, rule)));
            }
        }
        Map<String, Object> selection = new LinkedHashMap<>();
        selection.put("items", facts);
        selection.put("baselineKeys", baseline);
        selection.put("collectedAt", latest.metadata().collectedAt());
        Map<String, Object> plan = new LinkedHashMap<>();
        plan.put("options", options(items));
        plan.put("notSelected", narrows.rules().size() - choices.size());
        return service.appendStage(actor, run, 1, approved, selection, plan);
    }

    // ---------------------------------------- the rules planned from an uploaded log

    /**
     * Stage 1 of a run over an uploaded log. One item for the broad rule (one decision per rule): its decision text is the
     * readable plan, and the step detail keeps only a digest per planned cell, so nothing later needs the stored choice.
     */
    Answer approveUploaded(String actor, Run run, Map<String, Object> body, Map<String, Object> scope,
            PolicyCleanupUploadedLog.Store store) {
        Optional<PolicySnapshot> latest = service.evidence.find(run.header().policyId());
        if (latest.isEmpty() || !latest.get().ruleComplete()) {
            return fail(409, "SNAPSHOT_NOT_COMPLETE",
                    "The latest stored policy snapshot is not complete; an approval needs a complete snapshot.");
        }
        if (!(body.get("selections") instanceof List<?> selections) || selections.size() != 1
                || !(selections.get(0) instanceof Map<?, ?> selection) || !(selection.get("ruleId") instanceof String ruleId)) {
            return fail(400, "CLEANUP_SELECTION_INVALID", "This run has one rule: select it with an option.");
        }
        String option = selection.get("option") instanceof String s ? s : NARROW;
        if (!option.equals(KEEP) && !option.equals(NARROW)) {
            return fail(400, "CLEANUP_SELECTION_INVALID", "That option is not offered for this rule.");
        }
        var stored = PolicyCleanupUploadedLog.read(latest.get(), store, scope);
        if (stored.refusal() != null) {
            return fail(409, stored.refusal(), "The chosen rules can no longer be used; start again from a new analysis.");
        }
        if (!ruleId.equals(stored.rule().id())) return notOffered();
        Map<String, Object> record = stored.record();
        boolean narrow = NARROW.equals(option);
        List<?> gaps = (List<?>) record.get("evidenceGaps");
        List<?> planned = (List<?>) record.get("rules");
        Set<String> warnings = new LinkedHashSet<>();
        if (narrow) {
            warnings.add(NOT_PROOF);
            warnings.addAll(strings(gaps));
            warnings.addAll(strings(record.get("warnings")));
        }
        // I14 (observed narrower) is the word that says the rules rest on observed traffic; I6 would claim a breadth verdict.
        Map<String, Object> item = PolicyCleanupRunService.item(ruleId, "broad", "I14",
                gaps.isEmpty() ? PolicyInsightsObservedNarrower.GRADE : "INDICATED",
                List.of(PolicyCleanupRunService.flowCode(NARROWING), PolicyCleanupUploadedLog.SOURCE_WORD), option,
                "NO_BEHAVIOUR_CHANGE", warnings.stream().limit(20).toList(),
                narrow ? PolicyCleanupUploadedLog.planText(planned) : selection.get("reason"));
        List<Map<String, Object>> items = List.of(item);
        Answer approved = service.propose(actor, run, 1, items, body.get("changeTicketRef"), Map.of());
        if (!approved.isOk()) return approved;
        var view = PolicyCleanupRunService.storedItems(approved.body()).get(ruleId);
        List<Object> facts = new ArrayList<>();
        if (view != null) {
            Map<String, Object> fact = counterFacts(new Current(stored.section(), stored.rule(), false));
            fact.put("itemId", view.itemId());
            fact.put("option", view.option());
            fact.put("group", 1);
            if (narrow) fact.put("planned", planned.stream().map(PolicyCleanupLogFlows::digests).toList());
            fact.put("observedDays", ((Map<?, ?>) record.get("evidence")).get("observedDays"));
            fact.put("operatorReasonPresent", record.get("reason") != null);
            facts.add(fact);
        }
        Map<String, Object> detail = new LinkedHashMap<>();
        detail.put("items", facts);
        detail.put("baselineKeys", ruleKeys(latest.get()));
        detail.put("collectedAt", latest.get().metadata().collectedAt());
        detail.put("narrowingSource", PolicyCleanupUploadedLog.SOURCE_WORD);
        Map<String, Object> plan = new LinkedHashMap<>();
        plan.put("options", options(items));
        plan.put("notSelected", 0);
        return service.appendStage(actor, run, 1, approved, detail, plan);
    }

    /** One planned rule as the step detail keeps it: its position and per cell the digest {@link #planned} compares. */
    private static Map<String, Object> digests(Object value) {
        Map<?, ?> rule = (Map<?, ?>) value;
        Map<String, Object> cells = new LinkedHashMap<>();
        for (Dimension dimension : Dimension.values()) {
            List<String> entries = strings(rule.get(word(dimension)));
            List<Range> ranges = new ArrayList<>();
            for (String entry : entries) ranges.add(PolicyInsightsObservedNarrowerFacts.parse(dimension, entry));
            cells.put(word(dimension),
                    Map.of("digest", digest(PolicyInsightsObservedNarrower.merge(ranges)), "entryCount", entries.size()));
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("position", rule.get("position"));
        out.put("cells", cells);
        return out;
    }

    private static Set<String> ruleKeys(PolicySnapshot snapshot) {
        Set<String> keys = new LinkedHashSet<>();
        for (Section section : snapshot.sections()) {
            for (Rule rule : section.rules()) {
                keys.add(PolicyProposalObservation.ruleKeyDigest(PolicyDisabledRuleFacts.historyRuleKey(section, rule)));
            }
        }
        return keys;
    }

    /** {@code found} is the new rule of each planned position seen in the block above the broad rule. */
    private record Block(String observation, Section section, Map<Integer, Rule> found) {
    }

    /**
     * All planned rules, each exactly once, among the new rules directly above the broad rule (disabled rules are ignored; the
     * order among the new ones does not matter, they share one action). A new rule there that is not planned fails closed.
     */
    private static Block block(PolicySnapshot latest, Current broad, Set<String> baseline, List<?> planned) {
        Map<Integer, Rule> found = new LinkedHashMap<>();
        if (broad == null || broad.ambiguous() || planned.isEmpty()) {
            return new Block(PolicyProposalObservation.NOT_OBSERVED_YET, null, found);
        }
        List<Rule> rules = broad.section().rules();
        boolean unplanned = false, twice = false;
        for (int i = rules.indexOf(broad.rule()) - 1; i >= 0; i--) {
            Rule rule = rules.get(i);
            if (Boolean.FALSE.equals(rule.enabled())) continue;
            if (baseline.contains(PolicyProposalObservation.ruleKeyDigest(
                    PolicyDisabledRuleFacts.historyRuleKey(broad.section(), rule)))) {
                break;
            }
            Integer position = null;
            for (Object value : planned) {
                Map<?, ?> plan = (Map<?, ?>) value;
                if (planned(latest, rule, broad.rule(), (Map<?, ?>) plan.get("cells"))) {
                    position = PolicyCleanupRunService.number(plan.get("position"));
                    break;
                }
            }
            // Objects that cannot be resolved could change unnoticed: such a rule is never taken as a planned one.
            if (position == null || RuleVersion.compute(latest, broad.section(), rule).objectsHashUnknown()) unplanned = true;
            else if (found.putIfAbsent(position, rule) != null) twice = true;
        }
        String observation = twice ? PolicyProposalObservation.AMBIGUOUS : unplanned ? PolicyProposalRepository.DRIFTED
                : found.size() == planned.size() ? PolicyProposalObservation.CREATED_OBSERVED
                        : PolicyProposalObservation.NOT_OBSERVED_YET;
        return new Block(observation, broad.section(), found);
    }

    private static Map<String, Object> rulePin(PolicySnapshot latest, Section section, Rule rule) {
        RuleVersion version = RuleVersion.compute(latest, section, rule);
        Map<String, Object> pin = new LinkedHashMap<>();
        pin.put("ruleKey", PolicyProposalObservation.ruleKeyDigest(PolicyDisabledRuleFacts.historyRuleKey(section, rule)));
        pin.put("ruleHash", version.ruleHash());
        pin.put("objectsHash", version.objectsHash());
        pin.put("number", rule.number());
        return pin;
    }

    /** The planned rules of an approved uploaded-log run, from the ledger; the stored choice only adds the operator's reason. */
    void uploadedPlanView(Run run, Optional<PolicySnapshot> latest, PolicyCleanupUploadedLog.Store store,
            Map<String, Object> scope, Map<String, Object> view) {
        view.put("narrowingSource", PolicyCleanupUploadedLog.SOURCE_WORD);
        var facts = facts(run);
        var created = PolicyCleanupRunService.createdPins(run);
        for (ItemRow item : action(run, 1).flatMap(s -> service.ledger.find(s.proposalId())).map(Proposal::items).orElse(List.of())) {
            Map<?, ?> fact = facts.get(item.itemId());
            if (!NARROW.equals(item.optionKind()) || fact == null || !(fact.get("planned") instanceof List<?> planned)) continue;
            boolean seen = created.containsKey(PolicyCleanupRunService.number(fact.get("group")));
            Block now = latest.map(s -> block(s, Index.of(s).byKey().get(item.ruleKey()), baseline(run), planned)).orElse(null);
            Map<String, Object> counts = new LinkedHashMap<>();
            counts.put("found", seen ? planned.size() : now == null ? 0 : now.found().size());
            counts.put("planned", planned.size());
            Map<String, Object> plan = new LinkedHashMap<>();
            plan.put("ruleId", item.ruleId());
            plan.put("number", item.storedRuleNumber());
            plan.put("ruleName", item.storedRuleName());
            plan.put("plannedRules", PolicyCleanupUploadedLog.parsePlan(item.decisionReason()));
            plan.put("warnings", item.policyWarnings());
            plan.put("observedRules", counts);
            plan.put("observation", seen ? PolicyProposalObservation.CREATED_OBSERVED
                    : now == null ? PolicyProposalObservation.NOT_OBSERVED_YET : now.observation());
            if (Boolean.TRUE.equals(fact.get("operatorReasonPresent"))) {
                var stored = PolicyCleanupUploadedLog.storedChoice(store, scope);
                if (stored.refusal() == null) plan.put("operatorReason", stored.record().get("reason"));
                else plan.put("operatorReasonState", stored.refusal());
            }
            view.put("uploadedPlan", plan);
        }
    }

    // ----------------------------------------------------- the narrower rule

    private record Match(String observation, Section section, Rule rule) {
    }

    private static Map<String, Map<?, ?>> facts(Run run) {
        Map<String, Map<?, ?>> out = new LinkedHashMap<>();
        if (stepDetail(run, PolicyCleanupRunRepository.KIND_SELECTION, 1).get("items") instanceof List<?> rows) {
            for (Object value : rows) if (value instanceof Map<?, ?> row) out.put((String) row.get("itemId"), row);
        }
        return out;
    }

    private static Set<String> baseline(Run run) {
        return new LinkedHashSet<>(strings(stepDetail(run, PolicyCleanupRunRepository.KIND_SELECTION, 1).get("baselineKeys")) );
    }

    /**
     * Finds the narrower rule by content, fail closed: a rule that was not there when it was planned, directly above the
     * broad rule (disabled rules between are ignored), with the planned cells matching exactly the planned addresses and
     * ports and everything else as the broad rule has it.
     */
    private static Match match(PolicySnapshot latest, Current broad, Set<String> baseline, Map<?, ?> cells) {
        if (broad == null || broad.ambiguous() || cells == null) return new Match(PolicyProposalObservation.NOT_OBSERVED_YET, null, null);
        List<Rule> rules = broad.section().rules();
        int at = rules.indexOf(broad.rule());
        List<Match> found = new ArrayList<>();
        boolean drifted = false;
        boolean above = true;
        for (int i = at - 1; i >= 0; i--) {
            Rule rule = rules.get(i);
            if (!baseline.contains(PolicyProposalObservation.ruleKeyDigest(
                    PolicyDisabledRuleFacts.historyRuleKey(broad.section(), rule)))) {
                if (above && planned(latest, rule, broad.rule(), cells)) found.add(new Match(
                        PolicyProposalObservation.CREATED_OBSERVED, broad.section(), rule));
                else if (above) drifted = true;
            }
            above &= Boolean.FALSE.equals(rule.enabled());
        }
        if (found.size() > 1) return new Match(PolicyProposalObservation.AMBIGUOUS, null, null);
        if (found.size() == 1) return found.get(0);
        return new Match(drifted ? PolicyProposalRepository.DRIFTED : PolicyProposalObservation.NOT_OBSERVED_YET, null, null);
    }

    private static boolean planned(PolicySnapshot latest, Rule rule, Rule broad, Map<?, ?> cells) {
        if (!Boolean.TRUE.equals(rule.enabled()) || !Objects.equals(rule.action(), broad.action())
                || !Objects.equals(rule.log(), broad.log()) || !sameCell(rule.application(), broad.application())
                || !PolicyEffectSignature.of(latest.metadata().vendor(), rule)
                        .equals(PolicyEffectSignature.of(latest.metadata().vendor(), broad))) {
            return false;
        }
        for (String key : List.of("time", "schedule", "source-user", "from", "to", "install-on", "vpn", "content")) {
            if (!Objects.equals(rule.extras().get(key), broad.extras().get(key))) return false;
        }
        for (Dimension dimension : Dimension.values()) {
            if (cells.get(word(dimension)) instanceof Map<?, ?> plan) {
                var ranges = PolicyInsightsObservedNarrowerFacts.cellRanges(latest, cell(rule, dimension), dimension);
                if (ranges.isEmpty() || !digest(ranges.get()).equals(plan.get("digest"))) return false;
            } else if (!sameCell(cell(rule, dimension), cell(broad, dimension))) {
                return false;
            }
        }
        return true;
    }

    private static boolean sameCell(Cell a, Cell b) {
        return a.negated() == b.negated() && new LinkedHashSet<>(a.refs()).equals(new LinkedHashSet<>(b.refs()));
    }

    /** Null when the narrower rule of one item is present, enabled and unchanged; else a closed MERGED_RULE word. */
    private static String narrowReason(PolicySnapshot latest, Run run, Current broad, Map<?, ?> fact, Map<String, Object> pin) {
        if (pin != null) {
            if (!(pin.get("rules") instanceof List<?> rules)) return PolicyCleanupRunService.mergedReason(latest, null, null, pin);
            for (Object value : rules) {
                @SuppressWarnings("unchecked")
                Map<String, Object> one = (Map<String, Object>) value;
                String reason = PolicyCleanupRunService.mergedReason(latest, null, null, one);
                if (reason != null) return reason;
            }
            return null;
        }
        String observation = fact.get("planned") instanceof List<?> planned
                ? block(latest, broad, baseline(run), planned).observation()
                : match(latest, broad, baseline(run), (Map<?, ?>) fact.get("cells")).observation();
        return switch (observation) {
            case PolicyProposalObservation.AMBIGUOUS -> PolicyCleanupGate.MERGED_RULE_AMBIGUOUS;
            case PolicyProposalRepository.DRIFTED -> PolicyCleanupGate.MERGED_RULE_DRIFTED;
            default -> PolicyCleanupGate.MERGED_RULE_NOT_OBSERVED;
        };
    }

    // ----------------------------------------------------------- observation

    Optional<StepRow> observe(Run run, PolicySnapshot latest, Instant now) {
        return NARROWING.equals(run.header().flow()) ? observeNarrower(run, latest, now) : observeObjects(run, latest, now);
    }

    private Optional<StepRow> observeNarrower(Run run, PolicySnapshot latest, Instant now) {
        Optional<StepRow> action = action(run, 1);
        Instant collectedAt = instant(latest.metadata().collectedAt());
        Instant selectedAt = instant((String) stepDetail(run, PolicyCleanupRunRepository.KIND_SELECTION, 1).get("collectedAt"));
        if (action.isEmpty() || collectedAt == null || selectedAt == null || !collectedAt.isAfter(selectedAt)) return Optional.empty();
        Optional<Proposal> proposal = service.ledger.find(action.get().proposalId());
        if (proposal.isEmpty()) return Optional.empty();
        var seen = PolicyCleanupRunService.createdPins(run);
        var facts = facts(run);
        Index index = Index.of(latest);
        List<Object> created = new ArrayList<>();
        Set<String> observed = new LinkedHashSet<>();
        for (ItemRow item : proposal.get().items()) {
            Map<?, ?> fact = facts.get(item.itemId());
            if (!NARROW.equals(item.optionKind()) || fact == null || seen.containsKey(PolicyCleanupRunService.number(fact.get("group")))) {
                continue;
            }
            Current broad = index.byKey().get(item.ruleKey());
            Map<String, Object> pin = new LinkedHashMap<>();
            pin.put("group", fact.get("group"));
            pin.put("observation", PolicyProposalObservation.CREATED_OBSERVED);
            pin.put("observedAt", collectedAt.toString());
            if (fact.get("planned") instanceof List<?> planned) {
                Block block = block(latest, broad, baseline(run), planned);
                if (!PolicyProposalObservation.CREATED_OBSERVED.equals(block.observation())) continue;
                // Every new rule is pinned, so that a later change of any of them is noticed.
                List<Object> rules = new ArrayList<>();
                block.found().forEach((position, rule) -> {
                    Map<String, Object> one = rulePin(latest, block.section(), rule);
                    one.put("position", position);
                    rules.add(one);
                });
                pin.put("rules", rules);
            } else {
                Match match = match(latest, broad, baseline(run), (Map<?, ?>) fact.get("cells"));
                if (!PolicyProposalObservation.CREATED_OBSERVED.equals(match.observation())) continue;
                pin.putAll(rulePin(latest, match.section(), match.rule()));
            }
            Map<String, Object> member = counterFacts(broad);
            member.put("itemId", item.itemId());
            pin.put("members", List.of(member));
            created.add(pin);
            observed.add(item.itemId());
        }
        if (created.isEmpty()) return Optional.empty();
        List<ObservedItem> marks = proposal.get().items().stream().map(i -> observed.contains(i.itemId())
                ? new ObservedItem(i.itemId(), PolicyProposalRepository.MERGE_OBSERVED, collectedAt)
                : new ObservedItem(i.itemId(), i.itemObservation(), i.observedAt())).toList();
        record(proposal.get(), marks, collectedAt, now);
        Map<String, Object> detail = new LinkedHashMap<>();
        detail.put("created", created);
        detail.put("collectedAt", latest.metadata().collectedAt());
        return Optional.of(PolicyCleanupRunService.step(run.header().runId(), PolicyCleanupRunRepository.KIND_OBSERVATION, 1,
                action.get().proposalId(), detail, PolicyCleanupRunService.OBSERVE_ACTOR, now));
    }

    private void record(Proposal proposal, List<ObservedItem> marks, Instant collectedAt, Instant now) {
        boolean all = marks.stream().noneMatch(m -> PolicyProposalRepository.ITEM_PENDING.equals(m.itemObservation()));
        service.ledger.recordObservation(PolicyCleanupRunService.OBSERVE_ACTOR, proposal.header().proposalId(),
                all ? PolicyProposalRepository.OBSERVED_COMPLETE : PolicyProposalRepository.OBSERVED_PARTIAL, marks, collectedAt, now);
    }

    // --------------------------------------------------------- narrowing gate

    private Map<String, PolicyCleanupGate.Traffic> traffic(Run run, List<String> ruleIds) {
        return service.evidence.traffic(run.header().policyId(), ruleIds);
    }

    /** Gate 1 to 2: the narrower rule observed, the wait, the broad rule unchanged with no new hit and no new logged flow. */
    List<Gated> narrowGate(Run run, PolicySnapshot latest) {
        Optional<Proposal> proposal = action(run, 1).flatMap(s -> service.ledger.find(s.proposalId()));
        if (proposal.isEmpty()) return List.of();
        var created = PolicyCleanupRunService.createdPins(run);
        var facts = facts(run);
        Index index = Index.of(latest);
        Instant collectedAt = instant(latest.metadata().collectedAt());
        var traffic = traffic(run, proposal.get().items().stream().map(i -> index.byKey().get(i.ruleKey()))
                .filter(Objects::nonNull).map(c -> c.rule().id()).toList());
        List<Gated> out = new ArrayList<>();
        for (ItemRow item : proposal.get().items()) {
            Map<?, ?> fact = facts.get(item.itemId());
            if (!NARROW.equals(item.optionKind()) || fact == null) continue;
            Current current = index.byKey().get(item.ruleKey());
            var pin = created.get(PolicyCleanupRunService.number(fact.get("group")));
            Instant observedAt = pin == null ? null : instant((String) pin.get("observedAt"));
            PolicyCleanupGate.Pin hits = null;
            if (pin != null && pin.get("members") instanceof List<?> members && !members.isEmpty()
                    && members.get(0) instanceof Map<?, ?> m) {
                hits = new PolicyCleanupGate.Pin(null, null, false, m.get("hits") instanceof Number n ? n.longValue() : null,
                        (String) m.get("lastHit"));
            }
            PolicyCleanupGate.Result result = PolicyCleanupGate.evaluateMember(
                    new PolicyCleanupGate.Merged(observedAt, narrowReason(latest, run, current, fact, pin)),
                    run.header().waitDays(), hits, item.ruleHashHex(),
                    item.objectsHashUnknown() ? RuleVersion.UNKNOWN : item.objectsHashHex(),
                    PolicyCleanupRunService.currentOf(latest, collectedAt, current));
            if (current != null) result = PolicyCleanupGate.withTraffic(result, traffic.get(current.rule().id()), observedAt);
            out.add(new Gated(item, current == null || current.ambiguous() ? null : current.rule().id(), current, result, null));
        }
        return out;
    }

    /** Gate 2 to 3 also needs the narrower rule unchanged and still no logged flow on the disabled broad rule. */
    PolicyCleanupGate.Result narrowDeleteGate(Run run, PolicySnapshot latest, ItemRow item, Current current,
            PolicyCleanupGate.Result result, Instant disabledAt) {
        var created = PolicyCleanupRunService.createdPins(run);
        var facts = facts(run);
        Optional<Proposal> first = action(run, 1).flatMap(s -> service.ledger.find(s.proposalId()));
        String reason = PolicyCleanupGate.MERGED_RULE_NOT_OBSERVED;
        for (ItemRow planned : first.map(Proposal::items).orElse(List.of())) {
            Map<?, ?> fact = facts.get(planned.itemId());
            if (!planned.ruleKey().equals(item.ruleKey()) || fact == null) continue;
            reason = narrowReason(latest, run, current, fact, created.get(PolicyCleanupRunService.number(fact.get("group"))));
        }
        result = PolicyCleanupGate.withMergedRule(result, reason);
        if (current == null) return result;
        return PolicyCleanupGate.withTraffic(result, traffic(run, List.of(current.rule().id())).get(current.rule().id()), disabledAt);
    }

    // ---------------------------------------------------------- object stage

    static List<String> selectedObjects(Run run) {
        return strings(stepDetail(run, PolicyCleanupRunRepository.KIND_SELECTION, 1).get("objectIds"));
    }

    private Optional<PolicyCleanupObjects.Scope> scope(PolicySnapshot latest) {
        List<PolicyCleanupObjects.ScopeRef> scopes = service.evidence.objectScopes(latest);
        if (scopes.isEmpty()) return Optional.empty();
        var ref = scopes.stream().filter(s -> s.containerId().equals(latest.metadata().containerId())).findFirst()
                .orElse(scopes.get(scopes.size() - 1));
        return service.evidence.objectScope(ref.vendor(), ref.sourceId(), ref.containerId());
    }

    private record ObjectGate(String uid, PolicyCleanupObjects.Obj object, String reason) {
    }

    private List<ObjectGate> objectGate(Run run, Optional<PolicyCleanupObjects.Scope> scope) {
        Instant selectedAt = instant((String) stepDetail(run, PolicyCleanupRunRepository.KIND_SELECTION, 1).get("collectedAt"));
        boolean removed = action(run, 1).flatMap(s -> service.ledger.find(s.proposalId()))
                .map(p -> p.items().stream().filter(i -> REMOVE_MEMBER.equals(i.optionKind()))
                        .allMatch(i -> PolicyProposalRepository.REMOVAL_OBSERVED.equals(i.itemObservation())))
                .orElse(false);
        List<ObjectGate> out = new ArrayList<>();
        for (String uid : selectedObjects(run)) {
            if (scope.isEmpty() || !scope.get().complete()) {
                out.add(new ObjectGate(uid, null, PolicyCleanupGate.INCOMPLETE_COLLECTION));
                continue;
            }
            var object = scope.get().objects().get(uid);
            String reason = object == null ? PolicyCleanupGate.ALREADY_REMOVED
                    : !removed || selectedAt == null || !scope.get().collectedAt().isAfter(selectedAt)
                            ? PolicyCleanupGate.NOT_OBSERVED_YET
                            : !scope.get().unused().contains(uid) ? PolicyCleanupGate.STILL_REFERENCED : null;
            out.add(new ObjectGate(uid, object, reason));
        }
        return out;
    }

    /** Puts the gate of the object stage into the run body; null when the run selected no object. */
    String objectGateView(Run run, PolicySnapshot latest, Map<String, Object> view) {
        if (selectedObjects(run).isEmpty()) return null;
        List<ObjectGate> gate = objectGate(run, scope(latest));
        int[] number = new int[1];
        view.put("gateStage", 2);
        view.put("gate", gate.stream().map(g -> {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("itemId", g.uid());
            row.put("number", ++number[0]);
            row.put("ruleName", null);
            row.put("objectName", g.object() == null ? "UNKNOWN" : g.object().name());
            row.put("result", g.reason() == null ? PolicyCleanupGate.PASS : PolicyCleanupGate.HOLD);
            row.put("reason", g.reason());
            row.put("overridable", false);
            return row;
        }).toList());
        return gate.stream().anyMatch(g -> g.reason() == null) ? "GATE_READY" : "WAITING_OBSERVATION";
    }

    /** Stage 2 of Flow 5: delete the selected objects that are now referenced nowhere in the collected scope. */
    Answer approveObjects(String actor, Run run, Map<String, Object> body) {
        Optional<PolicySnapshot> latest = service.evidence.find(run.header().policyId());
        if (latest.isEmpty() || !latest.get().ruleComplete()) {
            return fail(409, "SNAPSHOT_NOT_COMPLETE",
                    "The latest stored policy snapshot is not complete; an approval needs a complete snapshot.");
        }
        if (body.get("overrides") instanceof List<?> overrides && !overrides.isEmpty()) {
            return fail(400, "CLEANUP_SELECTION_INVALID", "An object that is still referenced cannot be deleted.");
        }
        Object ticket = body.get("changeTicketRef");
        if (ticket != null && !"".equals(ticket) && !(ticket instanceof String t && t.matches("[A-Za-z0-9._:/#-]{1,64}"))) {
            return fail(400, "PROPOSAL_TICKET_INVALID", "The change ticket reference must be 1 to 64 letters, digits or . _ : / # -.");
        }
        Optional<PolicyCleanupObjects.Scope> read = scope(latest.get());
        Set<String> excluded = new LinkedHashSet<>(strings(body.get("excludeItemIds")));
        String proposalId = UUID.randomUUID().toString();
        List<ItemRow> items = new ArrayList<>();
        List<Object> facts = new ArrayList<>();
        List<Object> results = new ArrayList<>();
        int held = 0, left = 0;
        for (ObjectGate g : objectGate(run, read)) {
            boolean include = g.reason() == null && !excluded.contains(g.uid());
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("previousItemId", g.uid());
            row.put("result", g.reason() == null ? PolicyCleanupGate.PASS : PolicyCleanupGate.HOLD);
            if (g.reason() != null) row.put("reason", g.reason());
            row.put("included", include);
            row.put("overridden", false);
            results.add(row);
            if (!include) {
                if (excluded.contains(g.uid())) left++;
                else if (!PolicyCleanupGate.ALREADY_REMOVED.equals(g.reason())) held++;
                continue;
            }
            ItemRow item = PolicyCleanupObjectFlows.item(proposalId, items.size() + 1, read.get(), g.object(), "I11",
                    PolicyInsightsUnusedMember.GRADE, List.of(PolicyCleanupRunService.flowCode(LOG_FINDINGS)),
                    PolicyCleanupObjectFlows.REMOVE, null, List.of(NOT_PROOF), null);
            items.add(item);
            facts.add(PolicyCleanupObjectFlows.fact(item, read.get(), g.object()));
        }
        if (items.isEmpty()) return fail(409, "NOTHING_TO_APPROVE", "No object passes the gate; nothing to approve.");
        PolicyCleanupObjects.Scope scope = read.get();
        RunRow h = run.header();
        Instant now = service.clock.instant();
        HeaderRow draft = new HeaderRow(proposalId, UUID.randomUUID().toString(), scope.scopeId(), scope.sourceId(),
                scope.containerId(), scope.vendor(), "Cleanup run: unused members from logs, stage 2 of 2",
                "".equals(ticket) ? null : (String) ticket, null, scope.collectedAt(), true, sha256(scope.versionLines()), null,
                false, "NOT_PROVEN", PolicyProposalRepository.DRAFT, PolicyProposalRepository.NOT_APPLICABLE, null, actor, now,
                null, null, null, null, null, null, null, null, null, null);
        Proposal approved = service.ledger.createApproved(actor, draft, items, PolicyProposalDigest::of, now);
        Map<String, Object> selection = new LinkedHashMap<>();
        selection.put("items", facts);
        selection.put("gate", results);
        selection.put("collectedAt", scope.collectedAt().toString());
        Map<String, Object> plan = new LinkedHashMap<>();
        plan.put("options", Map.of(PolicyCleanupObjectFlows.REMOVE, items.size()));
        plan.put("held", held);
        plan.put("excluded", left);
        plan.put("proposalDigest", approved.header().proposalDigestHex());
        var saved = service.runs.append(actor, h.runId(), List.of(
                PolicyCleanupRunService.step(h.runId(), PolicyCleanupRunRepository.KIND_SELECTION, 2, null, selection, actor, now),
                PolicyCleanupRunService.step(h.runId(), PolicyCleanupRunRepository.KIND_ACTION, 2, proposalId, plan, actor, now)),
                PolicyCleanupRunRepository.STAGE_APPROVED, null, now);
        return saved.isEmpty() ? PolicyCleanupRunService.stateRefusal() : service.get(h.runId());
    }

    private Optional<StepRow> observeObjects(Run run, PolicySnapshot latest, Instant now) {
        Optional<StepRow> action = action(run, 2);
        if (action.isEmpty()) return Optional.empty();
        var scope = scope(latest);
        Instant selectedAt = instant((String) stepDetail(run, PolicyCleanupRunRepository.KIND_SELECTION, 2).get("collectedAt"));
        if (scope.isEmpty() || !scope.get().complete() || selectedAt == null || !scope.get().collectedAt().isAfter(selectedAt)) {
            return Optional.empty();
        }
        Optional<Proposal> proposal = service.ledger.find(action.get().proposalId());
        if (proposal.isEmpty()) return Optional.empty();
        List<ObservedItem> marks = new ArrayList<>();
        List<Object> changed = new ArrayList<>();
        for (ItemRow item : proposal.get().items()) {
            boolean gone = !scope.get().objects().containsKey(item.ruleId());
            boolean moved = gone && !PolicyProposalRepository.REMOVAL_OBSERVED.equals(item.itemObservation());
            marks.add(new ObservedItem(item.itemId(), gone ? PolicyProposalRepository.REMOVAL_OBSERVED : item.itemObservation(),
                    moved ? scope.get().collectedAt() : item.observedAt()));
            if (moved) {
                changed.add(Map.of("itemId", item.itemId(), "observation", PolicyProposalRepository.REMOVAL_OBSERVED,
                        "observedAt", scope.get().collectedAt().toString()));
            }
        }
        if (changed.isEmpty()) return Optional.empty();
        record(proposal.get(), marks, scope.get().collectedAt(), now);
        Map<String, Object> detail = new LinkedHashMap<>();
        detail.put("items", changed);
        detail.put("collectedAt", scope.get().collectedAt().toString());
        return Optional.of(PolicyCleanupRunService.step(run.header().runId(), PolicyCleanupRunRepository.KIND_OBSERVATION, 2,
                action.get().proposalId(), detail, PolicyCleanupRunService.OBSERVE_ACTOR, now));
    }

    /** Flow 5 is complete when every member removal, and every selected object's deletion, is observed. */
    boolean complete(Run run, Proposal first) {
        if (!first.items().stream().filter(i -> REMOVE_MEMBER.equals(i.optionKind()))
                .allMatch(i -> PolicyProposalRepository.REMOVAL_OBSERVED.equals(i.itemObservation()))) {
            return false;
        }
        if (selectedObjects(run).isEmpty()) return true;
        Optional<StepRow> second = action(run, 2);
        if (second.isEmpty()) return false;
        Map<String, Object> plan = PolicyCleanupRunService.detailOf(second.get());
        if (PolicyCleanupRunService.number(plan.get("held")) + PolicyCleanupRunService.number(plan.get("excluded")) > 0) return false;
        return service.ledger.find(second.get().proposalId()).map(p -> p.items().stream()
                .allMatch(i -> PolicyProposalRepository.REMOVAL_OBSERVED.equals(i.itemObservation()))).orElse(false);
    }

    // ---------------------------------------------------------------- report

    void reportFields(Run run, int stage, Map<String, Object> block) {
        Optional<PolicySnapshot> latest = service.evidence.find(run.header().policyId());
        Optional<Proposal> proposal = action(run, stage).flatMap(s -> service.ledger.find(s.proposalId()));
        if (proposal.isEmpty()) return;
        if (LOG_FINDINGS.equals(run.header().flow()) && stage == 2) {
            objectReportFields(run, latest, proposal.get(), block);
            return;
        }
        Map<String, Object> selected = stepDetail(run, PolicyCleanupRunRepository.KIND_SELECTION, 1);
        if (LOG_FINDINGS.equals(run.header().flow())) {
            block.put("windowFrom", selected.get("windowFrom"));
            block.put("windowTo", selected.get("windowTo"));
        }
        if (latest.isEmpty()) return;
        Index index = Index.of(latest.get());
        var facts = facts(run);
        var created = PolicyCleanupRunService.createdPins(run);
        List<Object> rows = new ArrayList<>();
        for (ItemRow item : action(run, 1).flatMap(s -> service.ledger.find(s.proposalId())).map(Proposal::items).orElse(List.of())) {
            Map<?, ?> fact = facts.get(item.itemId());
            if (fact == null) continue;
            Current current = index.byKey().get(item.ruleKey());
            if (NARROW.equals(item.optionKind()) && fact.get("planned") instanceof List<?> planned) {
                boolean seen = created.containsKey(PolicyCleanupRunService.number(fact.get("group")));
                Block now = block(latest.get(), current, baseline(run), planned);
                for (Map<String, Object> rule : PolicyCleanupUploadedLog.parsePlan(item.decisionReason())) {
                    Map<String, Object> row = new LinkedHashMap<>(rule);
                    row.put("number", item.storedRuleNumber());
                    row.put("ruleName", item.storedRuleName());
                    row.put("action", current == null ? "UNKNOWN" : current.rule().action());
                    row.put("comment", current == null ? null : current.rule().comment());
                    row.put("newRuleObservation", seen || now.found().containsKey(PolicyCleanupRunService.number(rule.get("position")))
                            ? PolicyProposalObservation.CREATED_OBSERVED : PolicyProposalObservation.NOT_OBSERVED_YET);
                    rows.add(row);
                }
                continue;
            }
            if (!(fact.get("cells") instanceof Map<?, ?> cells)) continue;
            if (LOG_FINDINGS.equals(run.header().flow())) {
                cells.forEach((cell, ids) -> strings(ids).forEach(id -> {
                    Map<String, Object> row = new LinkedHashMap<>();
                    row.put("number", item.storedRuleNumber());
                    row.put("ruleName", item.storedRuleName());
                    row.put("cell", cell);
                    row.put("memberName", name(latest.get(), id));
                    row.put("notSeenCoveredDays", fact.get("notSeenCoveredDays"));
                    rows.add(row);
                }));
            } else if (NARROW.equals(item.optionKind())) {
                Map<String, Object> row = new LinkedHashMap<>();
                row.put("number", item.storedRuleNumber());
                row.put("ruleName", item.storedRuleName());
                for (Dimension dimension : Dimension.values()) {
                    List<String> ids = cells.get(word(dimension)) instanceof Map<?, ?> plan ? strings(plan.get("objectIds"))
                            : current == null ? List.of() : cell(current.rule(), dimension).refs();
                    row.put(word(dimension), names(latest.get(), ids));
                }
                row.put("plannedEntries", item.decisionReason());
                row.put("action", current == null ? "UNKNOWN" : current.rule().action());
                row.put("comment", current == null ? null : current.rule().comment());
                var pin = created.get(PolicyCleanupRunService.number(fact.get("group")));
                row.put("newRuleObservation", pin == null ? PolicyProposalObservation.NOT_OBSERVED_YET : pin.get("observation"));
                rows.add(row);
            }
        }
        rows.sort(Comparator.comparingInt(r -> PolicyCleanupRunService.number(((Map<?, ?>) r).get("number"))));
        block.put(LOG_FINDINGS.equals(run.header().flow()) ? "memberRemovals" : "narrowRules", rows);
    }

    private void objectReportFields(Run run, Optional<PolicySnapshot> latest, Proposal proposal, Map<String, Object> block) {
        block.remove("counters");
        latest.flatMap(this::scope).ifPresent(s -> {
            block.put("scopeKind", s.kind());
            block.put("scopeName", s.name());
            block.put("objectCount", s.objects().size());
            block.put("uncounted", s.uncounted());
        });
        Map<Object, Map<?, ?>> facts = new HashMap<>();
        if (stepDetail(run, PolicyCleanupRunRepository.KIND_SELECTION, 2).get("items") instanceof List<?> rows) {
            for (Object value : rows) if (value instanceof Map<?, ?> row) facts.put(row.get("itemId"), row);
        }
        block.put("objects", proposal.items().stream().map(item -> {
            Map<?, ?> fact = facts.getOrDefault(item.itemId(), Map.of());
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("number", item.storedRuleNumber());
            row.put("objectName", item.storedRuleName());
            row.put("objectType", fact.get("objectType"));
            row.put("grade", item.evidenceGrade());
            row.put("option", item.optionKind());
            row.put("observation", item.itemObservation());
            row.put("ruleCount", fact.get("ruleCount"));
            row.put("groupCount", fact.get("groupCount"));
            return row;
        }).toList());
        block.put("manualCheck", PolicyCleanupObjectFlows.MANUAL_CHECK);
    }
}
