package com.securityexpert.nexus.ui2.service.policy;

import java.util.*;

/**
 * Policy Change Investigation, slice 3: the split/merge hypothesis panel (POLICY_CHANGE_INVESTIGATION_CONTRACT_2026_12_16.md
 * section 12, FROZEN -- PO APPROVED 2026-12-16). A pure function over the run's listed rows: no database, no clock, no
 * randomness; the only time it reads is each row's own {@code observedAt}, compared by exact string equality. It never merges
 * rows, never changes a count or a grade, and the output carries opaque ids, enums and numbers only (no rule, object or
 * policy name), so the masked projection needs no pseudonym for it.
 *
 * <p>Identifiers are opaque (AGENTS.md identity law): reference ids are compared by exact string equality, never trimmed,
 * case-folded or cast. Rule position is not used (a recorded number is stale after renumber-only suppression, V150).</p>
 *
 * <p>Interpretation choices where the contract text is silent (recorded in contract section 17.12):
 * a split needs at least two pieces (the added rules plus the narrowed rule's remaining part) and a merge at least two
 * contributors (the removed or narrowed rules plus the widened rule's former part), so a 1:1 replacement is never a
 * hypothesis; the discriminating test (an id occurring in at most 3 rules of the batch) decides whether a part or contributor
 * may join a hypothesis, and the subset rule must hold on every cell; a {@code NOT_EVALUABLE} item is listed when a rule
 * that cannot be evaluated shares a discriminating reference with rules on the other side of a possible split or merge.</p>
 */
public final class PolicyChangeInvestigationHypotheses {
    private PolicyChangeInvestigationHypotheses() {}

    public static final String EVALUATED = "EVALUATED";
    public static final String NOT_EVALUATED_BUDGET = "NOT_EVALUATED_BUDGET";
    /** Candidate rows per batch (one policy, one {@code observedAt}); a larger batch is not evaluated (contract section 12). */
    public static final int MAX_BATCH_ROWS = 200;
    /** An id occurring in more than this many rules of the batch is not discriminating. */
    public static final int MAX_DISCRIMINATING_OCCURRENCES = 3;
    public static final String LABEL = "Possible split/merge: a reference-level hypothesis. Not attribution. Not a traffic delta: "
        + "rule order, overlapping rules and object contents are not evaluated.";

    public static final String SPLIT = "SPLIT", MERGE = "MERGE", NOT_EVALUABLE = "NOT_EVALUABLE";
    public static final String HIGH = "HIGH", MEDIUM = "MEDIUM";
    public static final String EXACT = "EXACT", REFS_RETAINED = "REFS_RETAINED", REFS_DROPPED = "REFS_DROPPED", REFS_INTRODUCED = "REFS_INTRODUCED";
    public static final String ANY_CELL = "ANY_CELL", NEGATED_CELL = "NEGATED_CELL", NAME_FALLBACK_RULE = "NAME_FALLBACK_RULE",
        SYNTHESIZED_LITERAL = "SYNTHESIZED_LITERAL", CONTEXT_UNAVAILABLE = "CONTEXT_UNAVAILABLE";

    /** Every vocabulary word the output can carry, for the masked projection's closed rules. */
    public static final Set<String> KINDS = Set.of(SPLIT, MERGE, NOT_EVALUABLE);
    public static final Set<String> CONFIDENCES = Set.of(HIGH, MEDIUM);
    public static final Set<String> CELL_STATES = Set.of(EXACT, REFS_RETAINED, REFS_DROPPED, REFS_INTRODUCED);
    public static final Set<String> REASONS = Set.of(ANY_CELL, NEGATED_CELL, NAME_FALLBACK_RULE, SYNTHESIZED_LITERAL, CONTEXT_UNAVAILABLE);
    public static final Set<String> STATUSES = Set.of(EVALUATED, NOT_EVALUATED_BUDGET);
    public static final List<String> REF_CELLS = List.of("source", "destination", "service", "application");

    // ------------------------------------------------------------------ parsed rows

    private record RefCell(boolean negated, Set<String> ids, boolean any, boolean synthesized) {
        static final RefCell EMPTY = new RefCell(false, Set.of(), false, false);
    }

    /** One side (before or after) of a rule revision as far as the hypotheses read it. */
    private static final class Side {
        boolean present;
        final Map<String, RefCell> refs = new HashMap<>();
        Object action, enabled;
        Set<String> from = Set.of(), to = Set.of(), install = Set.of(), selectors = Set.of();
        RefCell ref(String cell) { return refs.getOrDefault(cell, RefCell.EMPTY); }
    }

    private static final class Rule {
        String revisionId, policyId, observedAt, changeType, vendor;
        Side before = new Side(), after = new Side();
        String blocked;
        String group() { return policyId + "\u0000" + observedAt; }
    }

    /** A hypothesis (SPLIT/MERGE) or an item that cannot be evaluated, before it is shaped for the response. */
    private record Found(String kind, String confidence, Rule from, List<Rule> fromRules, List<Rule> toRules, Map<String, String> cells, String reason) {}

    // ------------------------------------------------------------------ entry point

    /**
     * The {@code hypotheses} object of the run response (shape shared with the screen lane). {@code rows} are the run's listed
     * rows; a private {@code _parentRuleId} key on a row (the replayed parent rule, read for the group) is optional.
     */
    public static Map<String, Object> evaluate(List<Map<String, Object>> rows) {
        List<Rule> rules = new ArrayList<>();
        Map<Rule, String> groupKeys = new HashMap<>();
        for (Map<String, Object> row : rows) {
            Rule rule = parse(row);
            if (rule == null) continue;
            rules.add(rule);
            groupKeys.put(rule, rule.group() + "\u0000" + str(row.get("container")) + "\u0000" + str(row.get("sectionName")) + "\u0000"
                + str(row.get("_parentRuleId")));
        }
        Map<String, List<Rule>> batches = new TreeMap<>();
        for (Rule rule : rules) batches.computeIfAbsent(rule.group(), k -> new ArrayList<>()).add(rule);

        List<Map<String, Object>> items = new ArrayList<>();
        long hypotheses = 0, notEvaluable = 0, notEvaluated = 0;
        boolean overBudget = false;
        for (List<Rule> batch : batches.values()) {
            if (batch.size() > MAX_BATCH_ROWS) { overBudget = true; notEvaluated += batch.size(); continue; }
            Map<String, Map<String, Set<String>>> occurrences = occurrences(batch);
            Map<String, List<Rule>> groups = new TreeMap<>();
            for (Rule rule : batch) groups.computeIfAbsent(groupKeys.get(rule), k -> new ArrayList<>()).add(rule);
            for (List<Rule> group : groups.values()) {
                List<Found> found = evaluateGroup(group, occurrences);
                for (Found f : found) {
                    items.add(item(f, found));
                    if (NOT_EVALUABLE.equals(f.kind())) notEvaluable++; else hypotheses++;
                }
            }
        }
        items.sort(Comparator.comparing((Map<String, Object> i) -> (String) i.get("policyId"))
            .thenComparing(i -> (String) i.get("batchObservedAt"))
            .thenComparing(i -> (String) i.get("kind"))
            .thenComparing(i -> String.join(",", ids(i.get("fromRevisionIds"))))
            .thenComparing(i -> String.join(",", ids(i.get("toRevisionIds")))));

        Map<String, Object> counts = new LinkedHashMap<>();
        counts.put("candidateRows", (long) rules.size());
        counts.put("hypotheses", hypotheses);
        counts.put("notEvaluable", notEvaluable);
        // Additive to the shared shape: the rows of batches over the budget, so nothing is skipped silently.
        counts.put("rowsNotEvaluated", notEvaluated);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("status", overBudget ? NOT_EVALUATED_BUDGET : EVALUATED);
        out.put("label", LABEL);
        out.put("items", items);
        out.put("counts", counts);
        return out;
    }

    @SuppressWarnings("unchecked")
    private static List<String> ids(Object value) { return (List<String>) value; }

    // ------------------------------------------------------------------ parsing

    private static String str(Object value) { return value == null ? "" : String.valueOf(value); }

    private static Rule parse(Map<String, Object> row) {
        Object type = row.get("changeType");
        if (!(row.get("revisionId") instanceof String revision) || !(row.get("policyId") instanceof String policy)
                || !(row.get("observedAt") instanceof String observed) || !(type instanceof String change)
                || !Set.of("added", "removed", "modified").contains(change)) return null;
        Rule rule = new Rule();
        rule.revisionId = revision; rule.policyId = policy; rule.observedAt = observed; rule.changeType = change;
        rule.vendor = row.get("vendor") instanceof String v ? v : null;
        rule.before.present = !"added".equals(change);
        rule.after.present = !"removed".equals(change);
        boolean pan = PolicyChangeInvestigation.PALO_ALTO.equals(rule.vendor);
        boolean unavailable = row.get("contextStatus") instanceof String context && Set.of(PolicyChangeInvestigation.UNAVAILABLE,
            PolicyChangeInvestigation.INCONSISTENT, PolicyChangeInvestigation.NOT_EVALUATED_BUDGET).contains(context);
        if (row.get("cells") instanceof List<?> cells) {
            for (Object c : cells) {
                if (!(c instanceof Map<?, ?> cell) || !(cell.get("cell") instanceof String name)) continue;
                if (PolicyChangeInvestigation.UNAVAILABLE.equals(cell.get("fieldStatus"))
                        && PolicyChangeInvestigation.CORE_CELLS.contains(name)) unavailable = true;
                if (rule.before.present) unavailable |= !read(rule.before, name, cell.get("before"), pan);
                if (rule.after.present) unavailable |= !read(rule.after, name, cell.get("after"), pan);
            }
        }
        // First blocking reason wins; the order is the order of the contract's list.
        if (unavailable) rule.blocked = CONTEXT_UNAVAILABLE;
        else if (Boolean.TRUE.equals(row.get("identityFallback"))) rule.blocked = NAME_FALLBACK_RULE;
        else {
            boolean synthesized = false, negated = false, any = false;
            for (Side side : List.of(rule.before, rule.after)) {
                for (String cell : REF_CELLS) {
                    RefCell ref = side.ref(cell);
                    synthesized |= ref.synthesized(); negated |= ref.negated(); any |= ref.any();
                }
            }
            rule.blocked = synthesized ? SYNTHESIZED_LITERAL : negated ? NEGATED_CELL : any ? ANY_CELL : null;
        }
        return rule;
    }

    /** Reads one cell value into a side; false when the value has a shape the hypotheses cannot read (then the rule is unavailable). */
    private static boolean read(Side side, String name, Object value, boolean pan) {
        if (value == null) return true;
        switch (name) {
            case "source": case "destination": case "service": case "application": {
                RefCell ref = refCell(value, pan);
                if (ref == null) return false;
                side.refs.put(name, ref);
                return true;
            }
            case "action": side.action = value; return true;
            case "enabled": side.enabled = value; return true;
            case "fromZones": { Set<String> s = idSet(value); if (s == null) return false; side.from = s; return true; }
            case "toZones": { Set<String> s = idSet(value); if (s == null) return false; side.to = s; return true; }
            case "installOn": { Set<String> s = idSet(value); if (s == null) return false; side.install = s; return true; }
            case "targetSelectors": { Set<String> s = idSet(value); if (s == null) return false; side.selectors = s; return true; }
            default: return true; // time, schedule, NAT cells: not compared
        }
    }

    private static RefCell refCell(Object value, boolean pan) {
        boolean negated = false;
        List<?> refs;
        if (value instanceof Map<?, ?> map) {
            if (!(map.get("refs") instanceof List<?> list)) return null;
            negated = Boolean.TRUE.equals(map.get("negated"));
            refs = list;
        } else if (value instanceof List<?> list) refs = list;
        else return null;
        Set<String> ids = new TreeSet<>();
        boolean any = false, synthesized = false;
        for (Object ref : refs) {
            if (ref instanceof String id) { ids.add(id); any |= isAny(id); continue; }
            if (!(ref instanceof Map<?, ?> r) || !(r.get("id") instanceof String id)) return null;
            ids.add(id);
            any |= isAny(id) || r.get("name") instanceof String n && isAny(n);
            synthesized |= pan && "UNRESOLVED_AT_CAPTURE".equals(r.get("resolution"));
        }
        return new RefCell(negated, ids, any, synthesized);
    }

    /** The sentinel the capture writes for an any cell (exact, as {@code PolicyChangeInvestigationPrivacy} passes it). */
    private static boolean isAny(String value) { return "any".equals(value) || "Any".equals(value); }

    /** A list of zone names, serials or references (or {@code {refs: [...]}}) as an exact id set; null for an unreadable shape. */
    private static Set<String> idSet(Object value) {
        if (value instanceof Map<?, ?> map && map.get("refs") instanceof List<?> list) return idSet(list);
        if (!(value instanceof List<?> list)) return null;
        Set<String> out = new TreeSet<>();
        for (Object item : list) {
            if (item instanceof String s) out.add(s);
            else if (item instanceof Map<?, ?> m && m.get("id") instanceof String id) out.add(id);
            else return null;
        }
        return out;
    }

    // ------------------------------------------------------------------ the evaluation of one group

    /** (cell -> id -> revisions of the batch whose before or after side carries that id in that cell). */
    private static Map<String, Map<String, Set<String>>> occurrences(List<Rule> batch) {
        Map<String, Map<String, Set<String>>> out = new HashMap<>();
        for (Rule rule : batch) {
            for (Side side : List.of(rule.before, rule.after)) {
                for (String cell : REF_CELLS) {
                    for (String id : side.ref(cell).ids()) {
                        out.computeIfAbsent(cell, k -> new HashMap<>()).computeIfAbsent(id, k -> new HashSet<>()).add(rule.revisionId);
                    }
                }
            }
        }
        return out;
    }

    private static boolean sameScalars(Side a, Side b) {
        return Objects.equals(a.action, b.action) && Objects.equals(a.enabled, b.enabled) && a.from.equals(b.from) && a.to.equals(b.to)
            && a.install.equals(b.install) && a.selectors.equals(b.selectors);
    }

    /** {@code inner} is a subset of {@code outer} on every one of the four cells, by exact id. */
    private static boolean subsetEverywhere(Side inner, Side outer) {
        for (String cell : REF_CELLS) if (!outer.ref(cell).ids().containsAll(inner.ref(cell).ids())) return false;
        return true;
    }

    private static boolean strictlySmallerSomewhere(Side smaller, Side larger) {
        for (String cell : REF_CELLS) if (smaller.ref(cell).ids().size() < larger.ref(cell).ids().size()) return true;
        return false;
    }

    private static boolean narrowed(Rule r) {
        return "modified".equals(r.changeType) && sameScalars(r.before, r.after) && subsetEverywhere(r.after, r.before)
            && strictlySmallerSomewhere(r.after, r.before);
    }

    private static boolean widened(Rule r) {
        return "modified".equals(r.changeType) && sameScalars(r.before, r.after) && subsetEverywhere(r.before, r.after)
            && strictlySmallerSomewhere(r.before, r.after);
    }

    /** At least one matched id (in the intersection of the two sides on some cell) occurs in at most 3 rules of the batch. */
    private static boolean discriminating(Side a, Side b, Map<String, Map<String, Set<String>>> occurrences) {
        for (String cell : REF_CELLS) {
            for (String id : a.ref(cell).ids()) {
                if (!b.ref(cell).ids().contains(id) || isAny(id)) continue;
                Set<String> in = occurrences.getOrDefault(cell, Map.of()).getOrDefault(id, Set.of());
                if (in.size() <= MAX_DISCRIMINATING_OCCURRENCES) return true;
            }
        }
        return false;
    }

    private static List<Found> evaluateGroup(List<Rule> group, Map<String, Map<String, Set<String>>> occurrences) {
        List<Rule> ordered = new ArrayList<>(group);
        ordered.sort(Comparator.comparing((Rule r) -> r.revisionId.length()).thenComparing(r -> r.revisionId));
        List<Found> out = new ArrayList<>();
        List<Rule> sources = ordered.stream().filter(r -> r.blocked == null && ("removed".equals(r.changeType) || narrowed(r))).toList();
        List<Rule> added = ordered.stream().filter(r -> r.blocked == null && "added".equals(r.changeType)).toList();
        List<Rule> targets = ordered.stream().filter(r -> r.blocked == null && ("added".equals(r.changeType) || widened(r))).toList();

        for (Rule source : sources) {
            List<Rule> parts = added.stream().filter(a -> sameScalars(source.before, a.after) && subsetEverywhere(a.after, source.before)
                && discriminating(a.after, source.before, occurrences)).toList();
            if (parts.isEmpty() || parts.size() + ("modified".equals(source.changeType) ? 1 : 0) < 2) continue;
            Map<String, String> cells = new LinkedHashMap<>();
            for (String cell : REF_CELLS) {
                Set<String> union = new HashSet<>();
                for (Rule part : parts) union.addAll(part.after.ref(cell).ids());
                if ("modified".equals(source.changeType)) union.addAll(source.after.ref(cell).ids());
                cells.put(cell, union.equals(source.before.ref(cell).ids()) ? EXACT : REFS_DROPPED);
            }
            out.add(new Found(SPLIT, confidence(cells), source, List.of(source), parts, cells, null));
        }
        for (Rule target : targets) {
            List<Rule> contributors = sources.stream().filter(s -> s != target && sameScalars(s.before, target.after)
                && subsetEverywhere(s.before, target.after) && discriminating(s.before, target.after, occurrences)).toList();
            if (contributors.isEmpty() || contributors.size() + ("modified".equals(target.changeType) ? 1 : 0) < 2) continue;
            Map<String, String> cells = new LinkedHashMap<>();
            for (String cell : REF_CELLS) {
                Set<String> union = new HashSet<>();
                for (Rule contributor : contributors) union.addAll(contributor.before.ref(cell).ids());
                if ("modified".equals(target.changeType)) union.addAll(target.before.ref(cell).ids());
                cells.put(cell, union.equals(target.after.ref(cell).ids()) ? EXACT : REFS_INTRODUCED);
            }
            out.add(new Found(MERGE, confidence(cells), target, contributors, List.of(target), cells, null));
        }
        out.addAll(notEvaluable(ordered, occurrences));
        return out;
    }

    private static String confidence(Map<String, String> cells) {
        return cells.values().stream().allMatch(EXACT::equals) ? HIGH : MEDIUM;
    }

    /**
     * Rules that cannot be evaluated but share a discriminating reference with rules on the other side of a possible split or
     * merge: one item per connected set, with the closed reason of its first blocked rule. A pair of removed rules, a pair of
     * added rules, or two modified rules is never linked.
     */
    private static List<Found> notEvaluable(List<Rule> ordered, Map<String, Map<String, Set<String>>> occurrences) {
        int n = ordered.size();
        int[] parent = new int[n];
        for (int i = 0; i < n; i++) parent[i] = i;
        for (int i = 0; i < n; i++) {
            for (int j = i + 1; j < n; j++) {
                Rule a = ordered.get(i), b = ordered.get(j);
                if (a.blocked == null && b.blocked == null) continue;
                if (!linked(a, b, occurrences) && !linked(b, a, occurrences)) continue;
                parent[find(parent, i)] = find(parent, j);
            }
        }
        Map<Integer, List<Rule>> components = new TreeMap<>();
        for (int i = 0; i < n; i++) components.computeIfAbsent(find(parent, i), k -> new ArrayList<>()).add(ordered.get(i));
        List<Found> out = new ArrayList<>();
        for (List<Rule> members : components.values()) {
            Rule firstBlocked = members.stream().filter(r -> r.blocked != null).findFirst().orElse(null);
            if (firstBlocked == null) continue;
            List<Rule> from = members.stream().filter(r -> !"added".equals(r.changeType)).toList();
            List<Rule> to = members.stream().filter(r -> "added".equals(r.changeType)).toList();
            boolean modified = members.stream().anyMatch(r -> "modified".equals(r.changeType));
            if (from.isEmpty() || to.isEmpty() || members.size() < 3 && !modified) continue;
            out.add(new Found(NOT_EVALUABLE, null, firstBlocked, from, to, Map.of(), firstBlocked.blocked));
        }
        return out;
    }

    /** {@code from} has a before side, {@code to} an after side, they are not both modified, and they share a discriminating id. */
    private static boolean linked(Rule from, Rule to, Map<String, Map<String, Set<String>>> occurrences) {
        if ("added".equals(from.changeType) || "removed".equals(to.changeType)) return false;
        if ("modified".equals(from.changeType) && "modified".equals(to.changeType)) return false;
        return discriminating(from.before, to.after, occurrences);
    }

    private static int find(int[] parent, int i) {
        while (parent[i] != i) { parent[i] = parent[parent[i]]; i = parent[i]; }
        return i;
    }

    // ------------------------------------------------------------------ the response item

    private static Map<String, Object> item(Found f, List<Found> siblings) {
        Rule anchor = f.from();
        Set<String> revisions = new HashSet<>();
        f.fromRules().forEach(r -> revisions.add(r.revisionId));
        f.toRules().forEach(r -> revisions.add(r.revisionId));
        long competing = 0;
        if (!NOT_EVALUABLE.equals(f.kind())) {
            for (Found other : siblings) {
                if (NOT_EVALUABLE.equals(other.kind())) continue;
                boolean shares = other.fromRules().stream().anyMatch(r -> revisions.contains(r.revisionId))
                    || other.toRules().stream().anyMatch(r -> revisions.contains(r.revisionId));
                if (shares) competing++;
            }
        }
        List<Map<String, Object>> cells = new ArrayList<>();
        f.cells().forEach((cell, state) -> {
            Map<String, Object> c = new LinkedHashMap<>();
            c.put("cell", cell); c.put("state", state);
            cells.add(c);
        });
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("kind", f.kind());
        out.put("confidence", f.confidence());
        out.put("policyId", anchor.policyId);
        out.put("batchObservedAt", anchor.observedAt);
        out.put("fromRevisionIds", f.fromRules().stream().map(r -> r.revisionId).toList());
        out.put("toRevisionIds", f.toRules().stream().map(r -> r.revisionId).toList());
        out.put("cells", cells);
        out.put("competingHypotheses", competing);
        out.put("nameDerivedIdentity", PolicyChangeInvestigation.PALO_ALTO.equals(anchor.vendor));
        out.put("reason", f.reason());
        return out;
    }
}
