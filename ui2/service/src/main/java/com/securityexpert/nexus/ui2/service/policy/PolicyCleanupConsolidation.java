package com.securityexpert.nexus.ui2.service.policy;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.PolicyObject;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Section;

/**
 * The consolidation flow of a cleanup run (design POLICY_INSIGHTS_CLEANUP_WORKFLOWS_DESIGN_2026_12_18.md sections 6.3 to 6.9,
 * Lifecycle B): what is offered and what an operator's ticks become. The groups are those of {@link PolicyConsolidation}; this
 * class only reads one stored snapshot. Nothing here contacts a device or writes a command.
 */
final class PolicyCleanupConsolidation {
    static final int MAX_GROUPS_SHOWN = 25, MAX_NAME = 500;
    static final String NAME_COLLISION = "NAME_COLLISION", NAME_EMPTY = "NAME_EMPTY";

    private PolicyCleanupConsolidation() {
    }

    /** One member of a ticked group; the top-most member carries the operator's name for the new rule, if any. */
    record Member(Rule rule, int group, String targetRuleId, String differingCell, List<String> warnings, String newName) {
    }

    /** A ticked group: its member rule ids (top-most first) and what the run stores about it (digests and words only). */
    record Ticked(List<String> memberRuleIds, Map<String, Object> stored) {
    }

    /** Either a refusal ({@code code} set) or the ticked groups with their members. */
    record Selection(int status, String code, String message, List<Ticked> groups, List<Member> items, int offered,
            List<String> baselineKeys) {
        static Selection refused(int status, String code, String message) {
            return new Selection(status, code, message, List.of(), List.of(), 0, List.of());
        }
    }

    static PolicyCleanupRunService.Candidates summary(PolicySnapshot snapshot) {
        PolicyConsolidation.Result result = PolicyConsolidation.analyze(snapshot);
        return new PolicyCleanupRunService.Candidates(List.of(), excluded(result), null, result.offered());
    }

    private static Map<String, Integer> excluded(PolicyConsolidation.Result result) {
        Map<String, Integer> excluded = new LinkedHashMap<>(result.excluded());
        for (PolicyConsolidation.Group group : result.groups()) {
            if (!PolicyConsolidation.OFFERED.equals(group.status())) excluded.merge(group.reason(), 1, Integer::sum);
        }
        return excluded;
    }

    /** The selection screen: the offered groups, capped with the total, and what is not offered by closed reason. */
    static Map<String, Object> selectionView(PolicySnapshot snapshot) {
        PolicyConsolidation.Result result = PolicyConsolidation.analyze(snapshot);
        List<Object> groups = new ArrayList<>();
        for (PolicyConsolidation.Group group : result.groups()) {
            if (!PolicyConsolidation.OFFERED.equals(group.status()) || groups.size() >= MAX_GROUPS_SHOWN) continue;
            Map<String, Object> row = groupView(snapshot, group.members().stream().map(PolicyConsolidation.Member::rule).toList(),
                    group.differingCell(), null);
            row.put("groupId", group.id());
            row.put("placement", group.placement());
            row.put("crossedRules", group.crossedRules());
            row.put("identityBased", group.identityBased());
            groups.add(row);
        }
        Map<String, Object> view = new LinkedHashMap<>();
        view.put("groups", groups);
        view.put("groupsTotal", result.offered());
        view.put("excluded", excluded(result));
        return view;
    }

    /**
     * The groups an operator ticked ({@code [{groupId, dropRuleIds?, name?}]}), checked again against the latest snapshot: a
     * group that loses members is offered only if the rest still passes every check, the dropped rules included as rules to
     * cross.
     */
    static Selection select(PolicySnapshot snapshot, Object ticked) {
        if (!(ticked instanceof List<?> list) || list.isEmpty() || list.size() > PolicyProposalService.MAX_ITEMS) {
            return Selection.refused(400, "CLEANUP_SELECTION_INVALID", "A consolidation stage needs at least one ticked group.");
        }
        PolicyConsolidation.Result all = PolicyConsolidation.analyze(snapshot);
        Set<String> dropped = new LinkedHashSet<>();
        for (Object value : list) {
            if (!(value instanceof Map<?, ?> row) || !(row.get("groupId") instanceof String)
                    || row.get("dropRuleIds") != null && !(row.get("dropRuleIds") instanceof List<?>)) {
                return Selection.refused(400, "CLEANUP_SELECTION_INVALID", "Every selection names an offered group.");
            }
            if (row.get("dropRuleIds") instanceof List<?> drops) drops.forEach(id -> dropped.add(String.valueOf(id)));
        }
        PolicyConsolidation.Result kept = dropped.isEmpty() ? all : PolicyConsolidation.analyzeWithout(snapshot, dropped);
        Set<String> names = new LinkedHashSet<>();
        Set<String> baseline = new LinkedHashSet<>();
        Map<String, Section> sectionOfRule = new LinkedHashMap<>();
        for (Section section : snapshot.sections()) {
            for (Rule rule : section.rules()) {
                baseline.add(PolicyProposalObservation.ruleKeyDigest(PolicyDisabledRuleFacts.historyRuleKey(section, rule)));
                sectionOfRule.put(rule.id(), section);
            }
        }
        List<Ticked> groups = new ArrayList<>();
        List<Member> items = new ArrayList<>();
        Set<String> used = new LinkedHashSet<>();
        for (Object value : list) {
            Map<?, ?> row = (Map<?, ?>) value;
            PolicyConsolidation.Group original = all.groups().stream()
                    .filter(g -> g.id().equals(row.get("groupId")) && PolicyConsolidation.OFFERED.equals(g.status()))
                    .findFirst().orElse(null);
            if (original == null) return notOffered();
            Set<String> keep = new LinkedHashSet<>();
            original.members().forEach(m -> {
                if (!dropped.contains(m.rule().id())) keep.add(m.rule().id());
            });
            PolicyConsolidation.Group group = kept.groups().stream()
                    .filter(g -> PolicyConsolidation.OFFERED.equals(g.status()) && g.differingCell().equals(original.differingCell())
                            && g.sectionId().equals(original.sectionId())
                            && g.members().stream().map(m -> m.rule().id()).collect(java.util.stream.Collectors.toSet()).equals(keep))
                    .findFirst().orElse(null);
            if (group == null) return notOffered();
            List<Rule> members = group.members().stream().map(PolicyConsolidation.Member::rule).toList();
            for (Rule rule : members) {
                if (!used.add(rule.id())) return notOffered();
            }
            String name = null;
            List<String> warnings = new ArrayList<>();
            if (row.get("name") != null) {
                if (!(row.get("name") instanceof String text) || text.length() > MAX_NAME
                        || text.chars().anyMatch(Character::isISOControl)) {
                    return Selection.refused(400, "CLEANUP_SELECTION_INVALID", "A rule name has at most 500 printable characters.");
                }
                if (text.isBlank()) {
                    warnings.add(NAME_EMPTY);
                } else {
                    name = text.strip();
                }
            }
            names.clear();
            snapshot.sections().forEach(s -> s.rules().forEach(r -> {
                if (!keep.contains(r.id())) names.add(r.name());
            }));
            String proposed = name != null ? name : PolicyConsolidation.carriedUnique(members.stream().map(Rule::name).toList());
            if (!proposed.isEmpty() && names.contains(proposed)) warnings.add(NAME_COLLISION);
            Section section = sectionOfRule.get(members.get(0).id());
            PolicyProposalObservation.GroupPins pins = PolicyProposalObservation
                    .groupPins(snapshot, section, members, group.differingCell()).orElse(null);
            if (pins == null) {
                return Selection.refused(409, "GROUP_NOT_VERIFIABLE",
                        "A later collection could not verify the new rule of a ticked group: its objects or settings are not readable.");
            }
            int number = groups.size() + 1;
            Map<String, Object> stored = new LinkedHashMap<>();
            stored.put("group", number);
            stored.put("topKey", PolicyProposalObservation.ruleKeyDigest(
                    PolicyDisabledRuleFacts.historyRuleKey(section, members.get(0))));
            stored.put("differingCell", group.differingCell());
            stored.put("sectionHash", pins.sectionHash());
            stored.put("cellsHash", pins.cellsHash());
            stored.put("settingsHash", pins.settingsHash());
            stored.put("placement", group.placement());
            stored.put("crossedRules", group.crossedRules());
            groups.add(new Ticked(members.stream().map(Rule::id).toList(), stored));
            String cell = PolicyMerge.CELLS.contains(group.differingCell()) ? group.differingCell() : null;
            for (int i = 0; i < members.size(); i++) {
                items.add(new Member(members.get(i), number, members.get(i == 0 ? 1 : 0).id(), cell, List.copyOf(warnings),
                        i == 0 ? name : null));
            }
        }
        return new Selection(200, null, null, groups, items, all.offered(), List.copyOf(baseline));
    }

    private static Selection notOffered() {
        return Selection.refused(409, "CANDIDATE_NOT_OFFERED",
                "A ticked group is not offered by the latest stored collection (with the members left out).");
    }

    /**
     * The planned new rule and the full definition of every member (top-most first), by object name: what the screen shows
     * and what the report keeps for the rollback after deletion.
     */
    static Map<String, Object> groupView(PolicySnapshot snapshot, List<Rule> members, String dim, String newName) {
        String vendor = snapshot.metadata().vendor();
        Set<String> allNames = new LinkedHashSet<>();
        snapshot.sections().forEach(s -> s.rules().forEach(r -> allNames.add(r.name())));
        Map<String, Object> shape = PolicyConsolidation.shape(snapshot, vendor, members, dim, allNames);
        Map<String, Object> view = new LinkedHashMap<>();
        view.put("differingCell", dim);
        view.put("groupSize", members.size());
        view.put("mergedRuleName", newName != null ? newName : shape.get("carriedName"));
        view.put("mergedComment", shape.get("carriedComment"));
        view.put("mergedDescription", shape.get("carriedDescription"));
        view.put("mergedTags", shape.get("carriedTags"));
        view.put("nameCollision", shape.get("nameCollision"));
        Rule top = members.get(0);
        view.put("mergedSource", names(snapshot, union(members, "source", dim)));
        view.put("mergedDestination", names(snapshot, union(members, "destination", dim)));
        view.put("mergedService", names(snapshot, union(members, "service", dim)));
        view.put("mergedApplication", names(snapshot, top.application().refs()));
        view.put("mergedUsers", names(snapshot, union(members, PolicyConsolidation.SOURCE_USER, dim)));
        view.put("action", top.action());
        view.put("log", top.log());
        view.put("members", members.stream().map(r -> {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("ruleId", r.id());
            row.put("number", r.number());
            row.put("ruleName", r.name());
            row.put("source", names(snapshot, r.source().refs()));
            row.put("destination", names(snapshot, r.destination().refs()));
            row.put("service", names(snapshot, r.service().refs()));
            row.put("application", names(snapshot, r.application().refs()));
            row.put("users", names(snapshot, r.extras().getOrDefault(PolicyConsolidation.SOURCE_USER, List.of())));
            row.put("action", r.action());
            row.put("comment", r.comment());
            return row;
        }).toList());
        return view;
    }

    /** The union of one cell over the members when it is the differing one, else the top-most member's. */
    private static List<String> union(List<Rule> members, String cell, String dim) {
        LinkedHashSet<String> refs = new LinkedHashSet<>();
        for (Rule r : members) {
            refs.addAll(switch (cell) {
                case "source" -> r.source().refs();
                case "destination" -> r.destination().refs();
                case "service" -> r.service().refs();
                default -> r.extras().getOrDefault(cell, List.of());
            });
            if (!cell.equals(dim)) break;
        }
        return List.copyOf(refs);
    }

    private static List<String> names(PolicySnapshot snapshot, List<String> refs) {
        return refs.stream().map(ref -> {
            PolicyObject object = snapshot.objects().get(ref);
            // Palo Alto source users are plain values, not objects.
            if (object == null) return "PAN".equals(snapshot.metadata().vendor()) ? ref : "UNKNOWN";
            return object.name() == null || object.name().isEmpty() ? "UNKNOWN" : object.name();
        }).toList();
    }
}
