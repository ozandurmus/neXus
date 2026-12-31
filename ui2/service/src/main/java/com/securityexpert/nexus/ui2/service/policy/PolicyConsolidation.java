package com.securityexpert.nexus.ui2.service.policy;

import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import static com.securityexpert.nexus.ui2.policy.PolicySnapshot.*;
import static com.securityexpert.nexus.ui2.service.policy.PolicyNormalization.*;
import java.util.*;

/**
 * Policy Insights cleanup workflows, delivery step 4 (POLICY_INSIGHTS_CLEANUP_WORKFLOWS_DESIGN_2026_12_18.md, FROZEN,
 * sections 6.2-6.6 and 17 Q8-Q15, Q22): the read-only discovery and preview of rule consolidation groups of {@code k >= 2}
 * members. Pure: reads one stored snapshot, contacts nothing, stores nothing and generates no command text.
 *
 * <p>The fixed readings, each from the frozen design:
 * <ul>
 * <li><b>One policy package, one section (Q11).</b> A group never leaves one section of one snapshot (one Check Point layer
 * section, one Palo Alto device group and phase). A section whose order is not proven is not evaluated.</li>
 * <li><b>Exact union by construction (6.4).</b> Members must be equal by reference in every cell except one differing
 * dimension ({@code source}, {@code destination}, {@code service}, or Palo Alto {@code source-user} for user-based rules),
 * with no negated cell, the same action, the same log setting and every other collected setting equal. The merged cell is
 * the union of the members' references, so the merged rule matches exactly the union and nothing more. Palo Alto
 * {@code tag} values are not a setting here (their union is carried, Q14); {@code target-tags} must stay equal.</li>
 * <li><b>User-based rules (Q10).</b> A user-based rule merges only with other user-based rules, never with a plain rule.</li>
 * <li><b>No schedule, ever (Q22).</b> A rule with a time or schedule constraint, or a Check Point time column that was not
 * collected, is never a member.</li>
 * <li><b>No fixed cap (Q8).</b> The group size is printed for operator approval. A rule joins at most one group; where a
 * rule could join several, the larger group wins, then the one whose top-most member is higher, and the others are
 * counted as {@code competing}.</li>
 * <li><b>Placement (6.5).</b> The new rule goes directly above the top-most member. Every lower member needs a crossing
 * proof for each enabled rule strictly between it and the top-most member: the crossed rule has the same full effect, or
 * its upper-bound box is disjoint from the member's. Anything else drops that member ({@link #CROSSING_NOT_PROVEN}); a
 * group left below two members is not offered.</li>
 * <li><b>Narrowed member (PO 2026-12-30).</b> A member whose differing cell lies strictly inside the differing cell of a
 * member below it is left out and counted ({@code narrowedMembers}): merging would bring the wide permission back. A group
 * left below two members is not offered ({@link #NARROW_ABOVE_WIDE}).</li>
 * <li><b>Carried text (Q12, Q13, Q14, Q15).</b> Exact duplicates once, one space, never trimmed or cut; no
 * "Merged from rules" line; Palo Alto tags union; the name is collision-checked and an operator may rename it.</li>
 * </ul>
 */
final class PolicyConsolidation {
    private PolicyConsolidation() {}

    static final int TOTAL_WORK = PolicyUnionCover.TOTAL_WORK, RULE_WORK = PolicyUnionCover.RULE_WORK;
    static final String OFFERED = "OFFERED", NOT_EVALUABLE = "NOT_EVALUABLE";
    static final String SOURCE = "source", DESTINATION = "destination", SERVICE = "service", SOURCE_USER = "source-user";
    static final List<String> DIMENSIONS = List.of(SOURCE, DESTINATION, SERVICE, SOURCE_USER);
    static final String ADJACENT = "ADJACENT", CROSSING_PROVEN = "CROSSING_PROVEN";
    static final List<String> PLACEMENTS = List.of(ADJACENT, CROSSING_PROVEN);
    /** Closed reasons of a group that is not offered. */
    static final String CROSSING_NOT_PROVEN = "CROSSING_NOT_PROVEN", MEMBER_ALREADY_COVERED = "MEMBER_ALREADY_COVERED",
        BUDGET = PolicyUnionCover.BUDGET, NARROW_ABOVE_WIDE = PolicyMerge.NARROW_ABOVE_WIDE;
    static final List<String> GROUP_REASONS = List.of(CROSSING_NOT_PROVEN, MEMBER_ALREADY_COVERED, BUDGET, NARROW_ABOVE_WIDE);
    /** Closed reasons a rule is not a member candidate at all (counted, never listed). */
    static final String TIMED_RULE = "TIMED_RULE", TIME_NOT_COLLECTED = "TIME_NOT_COLLECTED", NEGATED_CELL = "NEGATED_CELL",
        NOT_READABLE = "NOT_READABLE", EFFECT_NOT_ESTABLISHED = "EFFECT_NOT_ESTABLISHED", APPLY_LAYER = "APPLY_LAYER",
        STATE_UNKNOWN = "STATE_UNKNOWN";
    static final List<String> EXCLUSIONS = List.of(TIMED_RULE, TIME_NOT_COLLECTED, NEGATED_CELL, NOT_READABLE,
        EFFECT_NOT_ESTABLISHED, APPLY_LAYER, STATE_UNKNOWN);
    static final String UNSUPPORTED_VENDOR = PolicyUnionCover.UNSUPPORTED_VENDOR, INCOMPLETE = PolicyUnionCover.INCOMPLETE,
        NO_GROUP = "no consolidation group";
    static final List<String> EMPTY_REASONS = List.of(UNSUPPORTED_VENDOR, INCOMPLETE, NO_GROUP);
    static final String LIMIT_NOTE = PolicyMergeShape.LIMIT_NOTE;
    static final String DESCRIPTION_NOT_COLLECTED = "Member descriptions are not collected; no description is carried.";
    static final String PROFILE_NOTE = PolicyMergeShape.PROFILE_NOTE;
    static final String PROVENANCE_NOTE = "Merge provenance lives in the Overwatch record and report only; no rule field on the device names the members.";
    static final String NAME_COLLISION_NOTE = "The proposed name equals the name of another rule in this package; rename it before approval.";
    static final Set<String> SHAPE_NOTES = Set.of(LIMIT_NOTE, DESCRIPTION_NOT_COLLECTED, PROFILE_NOTE, PROVENANCE_NOTE, NAME_COLLISION_NOTE);
    private static final Set<String> IDENTITY_OBJECT_TYPES = Set.of("access-role", "dynamic-user-group");

    /** One member rule of a group, in rule order. */
    record Member(Rule rule, int position) {}

    /**
     * One consolidation group. {@code members} are in rule order (the first is the top-most); {@code droppedMembers} counts
     * candidates removed by the crossing proof; {@code competing} counts the other candidate groups sharing a rule with this
     * one. {@code shape} is the {@link #shape} map for an {@link #OFFERED} group, else null.
     */
    record Group(String id, String sectionId, String differingCell, boolean identityBased, String status, String reason,
            List<Member> members, String placement, int crossedRules, int droppedMembers, int competing,
            Map<String, Object> shape, int narrowedMembers) {}

    /**
     * The pass over a snapshot: {@code groups} (every kind), {@code excluded} (rules that are no candidates, by closed
     * reason), {@code evaluatedRules} (enabled rules read), {@code budgetStopped}, {@code emptyReason} (why {@code groups}
     * is empty, else null).
     */
    record Result(List<Group> groups, int offered, int notEvaluable, Map<String, Integer> excluded, int evaluatedRules,
            boolean budgetStopped, String emptyReason) {}

    private record Candidate(Rule rule, Section section, int position, boolean identityBased, List<Cell> cells) {}

    static Result analyze(PolicySnapshot snapshot) { return analyze(snapshot, TOTAL_WORK, RULE_WORK); }

    /** As above with the rules an operator dropped: they are no members, and stay rules the others have to cross. */
    static Result analyzeWithout(PolicySnapshot snapshot, Set<String> droppedRuleIds) {
        return analyze(snapshot, TOTAL_WORK, RULE_WORK, droppedRuleIds);
    }

    static Result analyze(PolicySnapshot snapshot, int workLimit, int ruleLimit) {
        return analyze(snapshot, workLimit, ruleLimit, Set.of());
    }

    private static Result analyze(PolicySnapshot snapshot, int workLimit, int ruleLimit, Set<String> droppedRuleIds) {
        var meta = snapshot.metadata();
        if (!PolicyUnionCover.SUPPORTED_VENDORS.contains(meta.vendor())) return empty(UNSUPPORTED_VENDOR);
        if (!snapshot.failures().isEmpty() || !snapshot.ruleComplete()) return empty(INCOMPLETE);
        String vendor = meta.vendor();
        Budget budget = new Budget(workLimit);
        var resolver = Resolver.shadowing(snapshot, budget);
        var scope = new EvaluationScope<List<Object>>(meta, ArrayList::new);
        Map<String, Integer> excluded = new LinkedHashMap<>();
        List<Group> groups = new ArrayList<>();
        int evaluated = 0;
        boolean budgetStopped = false;
        Set<String> allNames = new HashSet<>();
        for (Section section : snapshot.sections()) for (Rule rule : section.rules()) allNames.add(rule.name());
        for (Section section : snapshot.sections()) {
            if (PolicySnapshot.outsideSecurityEvaluation(meta, section)) continue;
            scope.advance(section);
            if (scope.unproven) continue;
            List<Rule> enabled = new ArrayList<>();
            for (Rule rule : section.rules()) if (!Boolean.FALSE.equals(rule.enabled())) enabled.add(rule);
            List<Candidate> candidates = new ArrayList<>();
            for (int i = 0; i < enabled.size(); i++) {
                Rule rule = enabled.get(i);
                evaluated++;
                String why = exclusion(snapshot, section, rule, resolver, budget, ruleLimit, vendor);
                if (why != null) { excluded.merge(why, 1, Integer::sum); continue; }
                if (droppedRuleIds.contains(rule.id())) continue;
                candidates.add(new Candidate(rule, section, i, identityBased(snapshot, vendor, rule),
                    List.of(rule.source(), rule.destination(), rule.service(), rule.application())));
            }
            List<List<Candidate>> raw = new ArrayList<>();
            List<String> rawDim = new ArrayList<>();
            for (String dim : DIMENSIONS) {
                if (SOURCE_USER.equals(dim) && !"PAN".equals(vendor)) continue;
                Map<String, List<Candidate>> byRest = new LinkedHashMap<>();
                for (Candidate c : candidates) {
                    if (SOURCE_USER.equals(dim) && !c.identityBased()) continue;
                    byRest.computeIfAbsent(restKey(vendor, c, dim), k -> new ArrayList<>()).add(c);
                }
                for (var list : byRest.values()) if (list.size() >= 2) { raw.add(list); rawDim.add(dim); }
            }
            // Larger group first, then the one whose top-most member is higher.
            List<Integer> order = new ArrayList<>();
            for (int i = 0; i < raw.size(); i++) order.add(i);
            order.sort(Comparator.<Integer>comparingInt(i -> -raw.get(i).size()).thenComparingInt(i -> raw.get(i).get(0).position()));
            Set<String> used = new HashSet<>();
            for (int index : order) {
                List<Candidate> all = raw.get(index);
                String dim = rawDim.get(index);
                int competing = 0;
                for (int other = 0; other < raw.size(); other++) {
                    if (other == index) continue;
                    for (Candidate c : raw.get(other)) if (all.stream().anyMatch(x -> x.rule().id().equals(c.rule().id()))) { competing++; break; }
                }
                List<Candidate> free = new ArrayList<>();
                for (Candidate c : all) if (!used.contains(c.rule().id())) free.add(c);
                if (free.size() < 2) continue;
                Group group = evaluateGroup(snapshot, section, enabled, free, dim, competing, vendor, resolver, budget, ruleLimit,
                    budgetStopped, allNames);
                if (BUDGET.equals(group.reason())) budgetStopped = true;
                if (OFFERED.equals(group.status())) for (Member m : group.members()) used.add(m.rule().id());
                groups.add(group);
            }
        }
        groups.sort(Comparator.<Group>comparingInt(g -> OFFERED.equals(g.status()) ? 0 : 1)
            .thenComparingInt(g -> -g.members().size()).thenComparing(Group::id));
        int offered = (int) groups.stream().filter(g -> OFFERED.equals(g.status())).count();
        Map<String, Integer> ordered = new LinkedHashMap<>();
        for (String reason : EXCLUSIONS) if (excluded.containsKey(reason)) ordered.put(reason, excluded.get(reason));
        return new Result(List.copyOf(groups), offered, groups.size() - offered, Collections.unmodifiableMap(ordered), evaluated,
            budgetStopped, groups.isEmpty() ? NO_GROUP : null);
    }

    private static Result empty(String reason) {
        return new Result(List.of(), 0, 0, Map.of(), 0, false, reason);
    }

    /** The closed reason a rule is no member candidate, or null when it is one. */
    private static String exclusion(PolicySnapshot snapshot, Section section, Rule rule, Resolver resolver, Budget budget,
            int ruleLimit, String vendor) {
        if (rule.enabled() == null) return STATE_UNKNOWN;
        if (PolicyPartialShadow.isApplyLayer(rule)) return APPLY_LAYER;
        if (rule.source().negated() || rule.destination().negated() || rule.service().negated() || rule.application().negated())
            return NEGATED_CELL;
        if ("CP".equals(vendor) && !rule.extras().containsKey("time")) return TIME_NOT_COLLECTED;
        for (String key : List.of("time", "schedule")) {
            for (String id : rule.extras().getOrDefault(key, List.of())) {
                var object = snapshot.objects().get(id);
                if (object == null || !"RESOLVED".equals(object.status()) || !"any".equals(object.type())) return TIMED_RULE;
            }
        }
        if (!PolicyEffectSignature.sameFull(vendor, rule, rule)) return EFFECT_NOT_ESTABLISHED;
        if (!TERMINAL_ACTIONS.contains(rule.action())) return NOT_READABLE;
        boolean user = identityBased(snapshot, vendor, rule);
        try {
            budget.rule(ruleLimit);
            if (!user) {
                Match match = normalize(snapshot, section, rule, resolver);
                return match.problem() == null ? null : NOT_READABLE;
            }
            if ("PAN".equals(vendor)) return upperBound(snapshot, section, rule, resolver).problem() == null ? null : NOT_READABLE;
            for (Cell cell : List.of(rule.source(), rule.destination(), rule.service()))
                for (String ref : cell.refs()) {
                    var object = snapshot.objects().get(ref);
                    if (object == null || !"RESOLVED".equals(object.status())) return NOT_READABLE;
                }
            return rule.extras().getOrDefault("install-on", List.of()).isEmpty() ? NOT_READABLE : null;
        } catch (Unknown limit) {
            return NOT_READABLE;
        }
    }

    /** Check Point: an access role or identity group in a cell; Palo Alto: a {@code source-user} other than {@code any}. */
    static boolean identityBased(PolicySnapshot snapshot, String vendor, Rule rule) {
        if ("PAN".equals(vendor)) {
            var users = rule.extras().getOrDefault("source-user", List.of());
            return !users.isEmpty() && !users.equals(List.of("any"));
        }
        for (Cell cell : List.of(rule.source(), rule.destination(), rule.service())) {
            for (String ref : cell.refs()) {
                var object = snapshot.objects().get(ref);
                if (object != null && IDENTITY_OBJECT_TYPES.contains(object.type())) return true;
            }
        }
        return false;
    }

    /** Everything that must be equal when only {@code dim} differs: cells by reference, action, log, other collected settings. */
    private static String restKey(String vendor, Candidate c, String dim) {
        StringBuilder key = new StringBuilder();
        key.append(vendor).append('|').append(c.identityBased()).append('|').append(c.rule().action()).append('|')
            .append(c.rule().log()).append('|');
        List<String> names = List.of(SOURCE, DESTINATION, SERVICE, "application");
        for (int i = 0; i < 4; i++) {
            if (names.get(i).equals(dim)) { key.append("*|"); continue; }
            key.append(sorted(c.cells().get(i).refs())).append('|');
        }
        Map<String, List<String>> settings = new TreeMap<>();
        c.rule().extras().forEach((k, v) -> {
            if (PolicyMergeShape.METADATA_EXTRAS.contains(k)) return;
            if ("PAN".equals(vendor) && "tag".equals(k)) return;
            if (SOURCE_USER.equals(dim) && SOURCE_USER.equals(k)) return;
            settings.put(k, sorted(v));
        });
        return key.append(settings).toString();
    }

    private static Group evaluateGroup(PolicySnapshot snapshot, Section section, List<Rule> enabled, List<Candidate> free, String dim,
            int competing, String vendor, Resolver resolver, Budget budget, int ruleLimit, boolean budgetStopped, Set<String> allNames) {
        boolean user = free.get(0).identityBased();
        String id = PolicySnapshot.ref("consolidation", snapshot.metadata().id(), section.id(), dim,
            String.join(",", free.stream().map(c -> c.rule().id()).toList()));
        List<Member> all = free.stream().map(c -> new Member(c.rule(), c.position())).toList();
        if (budgetStopped) return refusedGroup(id, section, dim, user, BUDGET, all, competing);
        if (coveredMember(free, dim)) return refusedGroup(id, section, dim, user, MEMBER_ALREADY_COVERED, all, competing);
        List<Candidate> kept = new ArrayList<>();
        int dropped = 0, crossedTotal = 0, narrowed;
        boolean adjacentOnly = true;
        try {
            List<Candidate> mergeable = withoutNarrowed(snapshot, section, free, dim, resolver, budget, ruleLimit);
            narrowed = free.size() - mergeable.size();
            if (mergeable.size() < 2) return refusedGroup(id, section, dim, user, NARROW_ABOVE_WIDE, all, competing);
            free = mergeable;
            kept.add(free.get(0));
            for (int j = 1; j < free.size(); j++) {
                Candidate member = free.get(j);
                int crossed = crossingProof(snapshot, section, enabled, free.get(0).position(), member, free, vendor, resolver, budget, ruleLimit);
                if (crossed < 0) { dropped++; continue; }
                if (crossed > 0) adjacentOnly = false;
                crossedTotal += crossed;
                kept.add(member);
            }
        } catch (Unknown limit) {
            return refusedGroup(id, section, dim, user, BUDGET, all, competing);
        }
        if (kept.size() < 2) return refusedGroup(id, section, dim, user, CROSSING_NOT_PROVEN, all, competing);
        List<Member> members = kept.stream().map(c -> new Member(c.rule(), c.position())).toList();
        Map<String, Object> shape = shape(snapshot, vendor, members.stream().map(Member::rule).toList(), dim, allNames);
        return new Group(id, section.id(), dim, user, OFFERED, null, members, adjacentOnly ? ADJACENT : CROSSING_PROVEN,
            crossedTotal, dropped, competing, shape, narrowed);
    }

    private static Group refusedGroup(String id, Section section, String dim, boolean user, String reason, List<Member> members, int competing) {
        return new Group(id, section.id(), dim, user, NOT_EVALUABLE, reason, members, null, 0, 0, competing, null, 0);
    }

    /** {@code members} (in rule order) without every one whose differing cell lies strictly inside that of a member below it. */
    private static List<Candidate> withoutNarrowed(PolicySnapshot snapshot, Section section, List<Candidate> members, String dim,
            Resolver resolver, Budget budget, int ruleLimit) {
        int cell = PolicyMerge.CELLS.indexOf(dim);
        if (cell < 0) return members; // source-user: compared by reference only (coveredMember)
        List<Candidate> out = new ArrayList<>();
        for (int i = 0; i < members.size(); i++) {
            boolean narrow = false;
            for (int j = i + 1; !narrow && j < members.size(); j++) {
                budget.rule(ruleLimit);
                narrow = PolicyMerge.narrowInCell(snapshot, section, members.get(i).rule(), members.get(j).rule(), cell, resolver, budget);
            }
            if (!narrow) out.add(members.get(i));
        }
        return out;
    }

    /** A member whose differing cell is contained in another member's: it is a shadow/redundancy matter, not a merge. */
    private static boolean coveredMember(List<Candidate> members, String dim) {
        List<Set<String>> sets = new ArrayList<>();
        for (Candidate c : members) sets.add(new HashSet<>(values(c.rule(), dim)));
        for (int i = 0; i < sets.size(); i++)
            for (int j = 0; j < sets.size(); j++)
                if (i != j && sets.get(j).containsAll(sets.get(i))) return true;
        return false;
    }

    private static List<String> values(Rule rule, String dim) {
        return switch (dim) {
            case SOURCE -> rule.source().refs();
            case DESTINATION -> rule.destination().refs();
            case SERVICE -> rule.service().refs();
            default -> rule.extras().getOrDefault(SOURCE_USER, List.of());
        };
    }

    /**
     * The number of enabled rules strictly between the top-most member and {@code member} that are not members, each proven
     * not to change the verdict when the member's traffic moves up; -1 when one is not proven. Fail closed.
     */
    private static int crossingProof(PolicySnapshot snapshot, Section section, List<Rule> enabled, int topPosition, Candidate member,
            List<Candidate> group, String vendor, Resolver resolver, Budget budget, int ruleLimit) {
        Set<String> memberIds = new HashSet<>();
        for (Candidate c : group) memberIds.add(c.rule().id());
        Match memberBox = null;
        boolean memberBoxRead = false;
        int crossed = 0;
        for (int p = topPosition + 1; p < member.position(); p++) {
            Rule between = enabled.get(p);
            if (memberIds.contains(between.id())) continue;
            crossed++;
            if (PolicyEffectSignature.sameFull(vendor, between, member.rule())) continue;
            if (!memberBoxRead) { memberBox = upperMatch(snapshot, section, member.rule(), resolver, budget, ruleLimit); memberBoxRead = true; }
            Match betweenBox = upperMatch(snapshot, section, between, resolver, budget, ruleLimit);
            if (memberBox == null || betweenBox == null || !disjointMatches(memberBox, betweenBox, budget)) return -1;
        }
        return crossed;
    }

    private static Match upperMatch(PolicySnapshot snapshot, Section section, Rule rule, Resolver resolver, Budget budget, int ruleLimit) {
        budget.rule(ruleLimit);
        Match match = upperBound(snapshot, section, rule, resolver);
        return match.problem() == null ? match : null;
    }

    /** True only when some selector of the two upper-bound matches proves them disjoint (a match is a product of its dimensions). */
    private static boolean disjointMatches(Match a, Match b, Budget budget) {
        for (int i = 0; i < a.selectors().size() && i < b.selectors().size(); i++) {
            if (disjoint(a.selectors().get(i), b.selectors().get(i), budget)) return true;
        }
        return false;
    }

    // ----- shape (6.6) -----

    /** Values in order, exact duplicates once, one space between, nothing trimmed, cut or altered; null and blank skipped. */
    static String carriedUnique(List<String> values) {
        LinkedHashSet<String> seen = new LinkedHashSet<>();
        for (String value : values) if (value != null && !value.isBlank()) seen.add(value);
        return String.join(" ", seen);
    }

    /** The preview of one offered group: closed words, rule numbers and the carried text; the one builder every surface reads. */
    static Map<String, Object> shape(PolicySnapshot snapshot, String vendor, List<Rule> members, String dim, Set<String> allNames) {
        Rule top = members.get(0);
        List<String> ids = members.stream().map(Rule::id).toList();
        String name = carriedUnique(members.stream().map(Rule::name).toList());
        String comment = carriedUnique(members.stream().map(Rule::comment).toList());
        boolean descriptions = "PAN".equals(vendor) && members.stream().allMatch(r -> r.extras().containsKey("description"));
        String description = descriptions
            ? carriedUnique(members.stream().map(r -> String.join(" ", r.extras().get("description"))).toList()) : "";
        List<String> tags = "PAN".equals(vendor)
            ? List.copyOf(new LinkedHashSet<>(members.stream().flatMap(r -> r.extras().getOrDefault("tag", List.of()).stream()).toList()))
            : List.of();
        boolean collision = "PAN".equals(vendor) && !name.isEmpty() && allNames.contains(name);
        int size = members.size();
        List<String> steps = new ArrayList<>();
        steps.add("Stage 1: add one new rule directly above rule #" + top.number() + " (top-most member), its " + dim
            + " holding the union of the members' " + dim + " values; every other cell and setting equals the members'. All " + size
            + " members stay enabled.");
        steps.add("Gate 1 to 2: wait 7 days after the new rule is observed; the members must take no new hits.");
        steps.add("Stage 2: disable the " + size + " member rules (" + numbers(members) + ").");
        steps.add("Gate 2 to 3: wait 7 days; the members stay disabled with no new hits.");
        steps.add("Stage 3: delete the " + size + " disabled members and report.");
        steps.add("Rollback before Stage 3: re-enable the members and disable or delete the new rule.");
        Map<String, Object> shape = new LinkedHashMap<>();
        shape.put("shapeStatus", PolicyMergeShape.PROPOSED);
        shape.put("groupSize", size);
        shape.put("groupSentence", size + " rules can merge");
        shape.put("differingCell", dim);
        shape.put("mergeSteps", List.copyOf(steps));
        shape.put("memberRuleIds", ids);
        shape.put("memberNumbers", members.stream().map(Rule::number).toList());
        shape.put("carriedName", name);
        shape.put("carriedComment", comment);
        shape.put("carriedDescription", description);
        shape.put("carriedTags", tags);
        shape.put("nameCollision", collision);
        List<String> notes = new ArrayList<>(List.of(LIMIT_NOTE, PROVENANCE_NOTE));
        if ("PAN".equals(vendor) && !descriptions) notes.add(DESCRIPTION_NOT_COLLECTED);
        if ("CP".equals(vendor)) notes.add(PROFILE_NOTE);
        if (collision) notes.add(NAME_COLLISION_NOTE);
        shape.put("notes", List.copyOf(notes));
        List<Map<String, Object>> cells = new ArrayList<>();
        List<String> cellNames = List.of(SOURCE, DESTINATION, SERVICE, "application");
        for (int i = 0; i < 4; i++) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("cellName", cellNames.get(i));
            LinkedHashSet<String> refs = new LinkedHashSet<>();
            for (Rule r : members) refs.addAll(i == 0 ? r.source().refs() : i == 1 ? r.destination().refs() : i == 2 ? r.service().refs() : r.application().refs());
            row.put("refs", cellNames.get(i).equals(dim) ? List.copyOf(refs)
                : i == 0 ? top.source().refs() : i == 1 ? top.destination().refs() : i == 2 ? top.service().refs() : top.application().refs());
            cells.add(row);
        }
        shape.put("mergeCells", cells);
        if (SOURCE_USER.equals(dim)) {
            LinkedHashSet<String> users = new LinkedHashSet<>();
            for (Rule r : members) users.addAll(r.extras().getOrDefault(SOURCE_USER, List.of()));
            shape.put("mergedSourceIdentities", List.copyOf(users));
        }
        shape.put("action", top.action());
        shape.put("log", top.log());
        return Collections.unmodifiableMap(shape);
    }

    private static String numbers(List<Rule> members) {
        return String.join(", ", members.stream().map(r -> "#" + r.number()).toList());
    }

    private static List<String> sorted(List<String> values) {
        var copy = new ArrayList<>(values);
        Collections.sort(copy);
        return copy;
    }
}
