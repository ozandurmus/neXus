package com.securityexpert.nexus.ui2.service.policy;

import com.securityexpert.nexus.ui2.policy.CpObjectInventory;
import com.securityexpert.nexus.ui2.policy.PanScopeItem;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import java.time.Instant;
import java.util.*;

/**
 * Insights I11 (unused object) and I12 (duplicate objects) for Palo Alto, read from the stored per-scope object inventory
 * (PAN_POLICY_OBJECT_INVENTORY_CONTRACT_2026_11_30.md section 4, PANINV-14..20). Pure: it gets the scope tree, the
 * readable items of every scope and what each device-group snapshot references, and answers; nothing is read from a device
 * and nothing is stored.
 *
 * <p>Palo Alto I11 is never PROVEN: the management's own unused-object report is not collected, and references from
 * templates, template stacks, Panorama settings and firewall-local rules cannot be read. An object is INDICATED when no
 * counted reference exists and every scope that could reference it is current; otherwise it is NOT_EVALUABLE with one
 * closed reason. A scope that the run did not read is never "no references".
 *
 * <p>Counted references (contract 4.1): rule cells and ref-valued rule fields of every rulebase the mapper parses (security,
 * NAT, default rules, pre and post), the members of every static group, and the names a rule carries as plain text (tag,
 * target tag, profile group). A reference from a rule of device group D counts as a use of <em>every</em> definition of that
 * type family and name in D's chain (R2); a group member in scope G counts for G's chain and for the chain of every
 * descendant of G (R3). Over-counting is safe; a false "unused" is not.
 */
final class PanObjectInsights {
    private PanObjectInsights() {}

    static final String SHARED = "SHARED", DEVICE_GROUP = "DEVICE_GROUP", RESOLVED = "RESOLVED";

    /** The closed NOT_EVALUABLE reasons of one unreferenced object (PANINV-15). */
    static final String SCOPE_FAILED = "A scope that can reference this object failed its latest collection, so whether the object is unused is not established.",
        SCOPE_OLDER_RUN = "A scope that can reference this object was last collected in an older run than the object's own scope, so whether the object is unused is not established.",
        NO_SNAPSHOT = "A device group that can reference this object has no stored snapshot, so whether the object is unused is not established.",
        SNAPSHOT_INCOMPLETE = "A device group that can reference this object has a snapshot with collection failures or unreadable rules, so whether the object is unused is not established.",
        AMBIGUOUS = "Two definitions of this name and type exist in one scope; which one applies is not established, so whether the object is unused is not established.",
        PRECEDENCE = "This name and type is defined in more than one scope of one chain; which definition applies is not established, so whether the object is unused is not established.",
        DYNAMIC_OBJECT = "This object is dynamic (a dynamic filter or an external source); its use is evaluated by the firewall and is not established from stored configuration.",
        DYNAMIC_GROUP = "A dynamic address group exists in this scope's chain or below; its membership is not evaluated, so an address object may be matched by it.";
    /** What an INDICATED I11 insight says: a lower bound, never proven. */
    static final String INDICATED_EVIDENCE = "No reference to this object was found in the collected rules, NAT rules, group members or name lists of the device groups that can use it; references outside the collected reads are not counted.";
    /** The reasons that a new collection could remove; every other reason is NOT_RESOLVABLE in this design. */
    static final Set<String> COLLECTION_REASONS = Set.of(SCOPE_FAILED, SCOPE_OLDER_RUN, NO_SNAPSHOT, SNAPSHOT_INCOMPLETE);
    static final Set<String> NOT_EVALUABLE_REASONS = Set.of(SCOPE_FAILED, SCOPE_OLDER_RUN, NO_SNAPSHOT, SNAPSHOT_INCOMPLETE, AMBIGUOUS, PRECEDENCE, DYNAMIC_OBJECT, DYNAMIC_GROUP);
    /** Uncounted reference kinds, named on every INDICATED object (K6, K7, K8); all are in {@link PolicyDomainIndex#REASONS}. */
    static final List<String> USAGE_GAPS = List.of(PolicyDomainIndex.PAN_RULEBASES, PolicyDomainIndex.PAN_OBJECT_TAGS, PolicyDomainIndex.PAN_OUTSIDE_READS);
    /** What the lists of the Insights tab count; fixed text (the scope names travel as their own masked fields). */
    static final String NOTE = "Objects counted: the definitions made in Shared, in each ancestor device group and in this device group, one row per scope, type and name. "
        + "I11 counts references from every device group that can use the object; tag objects are not evaluated. I12 compares objects of one scope only.";

    /** One inventory scope of a source (Shared or a device group). {@code collectedAt} is the age of its evidence. */
    record Scope(String ref, String kind, String parentRef, int depth, String name, Instant collectedAt, String attemptStatus) {}
    /** What one device-group snapshot references; {@code complete} is false when it has collection failures or could not be read. */
    record Refs(Instant collectedAt, boolean complete, Set<String> keys) {}
    /** The scope tree, the readable items per scope (a scope missing from {@code items} is unreadable) and the references per device group scope. */
    record Source(List<Scope> scopes, Map<String, List<PanScopeItem>> items, Map<String, Refs> groups) {}

    record ScopeSummary(Scope scope, int objects, int referenced, int indicated, int notEvaluable, int duplicateSets) {}
    record Unused(Scope scope, PanScopeItem item, String id) {}
    record Duplicate(Scope scope, String id, String type, List<PanScopeItem> items) {}
    /**
     * {@code notEvaluable}: reason to the number of objects it applies to. {@code oldest}: the oldest evidence time used.
     * {@code items}: the objects named by an insight, by row id.
     */
    record Result(List<ScopeSummary> scopes, List<Unused> unused, Map<String, Integer> notEvaluable, List<Duplicate> duplicates,
            Map<String, PanScopeItem> items, Instant oldest) {}

    private static final Set<String> GROUP_TYPES = Set.of("address-group", "service-group", "application-group");

    /** The type family of the mapper: a group and a filter share the family of what they group. */
    static String family(String type) {
        return switch (type) {
            case "address-group" -> "address"; case "service-group" -> "service";
            case "application-group", "application-filter" -> "application"; default -> type;
        };
    }
    /** An address selector may resolve to an external list or a region when no address of the name exists. */
    static List<String> keysFor(String family, String name) {
        return family.equals("address") ? List.of("address:" + name, "external-list:" + name, "region:" + name) : List.of(family + ":" + name);
    }

    /**
     * The {@code family:name} keys one device-group snapshot references: every object its rules reach (cells and ref-valued
     * rule fields, then group members transitively) and the plain names a rule carries (tag, target tag, profile group).
     * Disabled rules count, negated cells count. An object the mapper could not define (unresolved, any) names nothing.
     */
    static Set<String> references(PolicySnapshot snapshot) {
        var objects = snapshot.objects();
        Set<String> keys = new HashSet<>(), seen = new HashSet<>();
        ArrayDeque<String> work = new ArrayDeque<>();
        for (var section : snapshot.sections()) for (var rule : section.rules()) {
            for (var cell : List.of(rule.source(), rule.destination(), rule.service(), rule.application())) work.addAll(cell.refs());
            for (var extra : rule.extras().entrySet()) for (String value : extra.getValue()) {
                if (objects.containsKey(value)) work.add(value);
                else switch (extra.getKey()) {
                    case "tag", "target-tags" -> keys.add("tag:" + value);
                    case "profile-setting/group" -> keys.add("profile-group:" + value);
                    default -> { }
                }
            }
        }
        while (!work.isEmpty()) {
            var object = objects.get(work.removeFirst());
            if (object == null || !seen.add(object.id())) continue;
            if (!Set.of("any", "unresolved", "application-defaults").contains(object.type())) keys.add(family(object.type()) + ":" + object.name());
            work.addAll(object.members());
        }
        return keys;
    }

    /**
     * The result for the chain of one package ({@code chainRefs}: Shared first, the package's own device group last), or null
     * when the chain's inventory is not RESOLVED and readable: the caller then keeps its package-level NOT_EVALUABLE rows.
     */
    static Result evaluate(Source source, List<String> chainRefs) {
        var scopes = new LinkedHashMap<String, Scope>();
        for (var scope : source.scopes()) scopes.put(scope.ref(), scope);
        if (chainRefs.isEmpty()) return null;
        for (String ref : chainRefs) {
            var scope = scopes.get(ref);
            if (scope == null || !RESOLVED.equals(scope.attemptStatus()) || !source.items().containsKey(ref)) return null;
        }
        var tree = new Tree(scopes);
        var used = used(source, tree);
        var dynamicGroupScopes = new HashSet<String>();
        var definedIn = new HashMap<String, List<String>>();
        for (var entry : source.items().entrySet()) for (var item : entry.getValue()) {
            definedIn.computeIfAbsent(item.family() + ":" + item.name(), k -> new ArrayList<>(2)).add(entry.getKey());
            if (item.type().equals("address-group") && item.status().equals("DYNAMIC")) dynamicGroupScopes.add(entry.getKey());
        }
        List<ScopeSummary> summaries = new ArrayList<>();
        List<Unused> unused = new ArrayList<>();
        List<Duplicate> duplicates = new ArrayList<>();
        Map<String, Integer> notEvaluable = new LinkedHashMap<>();
        Map<String, PanScopeItem> named = new LinkedHashMap<>();
        Instant oldest = null;
        // Definitions of Shared down to the scope being read: the chain a group's member names resolve in.
        Map<String, List<PanScopeItem>> chainDefinitions = new HashMap<>();
        for (String ref : chainRefs) {
            var scope = scopes.get(ref);
            var items = source.items().get(ref);
            var reach = tree.reach(ref);
            String gate = gate(source, tree, scope, reach);
            int referenced = 0, indicated = 0, notEvaluated = 0;
            for (var item : items) {
                if (item.type().equals("tag")) continue;
                String key = item.family() + ":" + item.name();
                if (used.getOrDefault(ref, Set.of()).contains(key)) { referenced++; continue; }
                String reason = gate;
                if (reason == null) reason = objectReason(item, key, ref, reach, definedIn, dynamicGroupScopes);
                if (reason != null) { notEvaluable.merge(reason, 1, Integer::sum); notEvaluated++; continue; }
                unused.add(new Unused(scope, item, item.id()));
                named.put(item.id(), item);
                indicated++;
            }
            for (var item : items) chainDefinitions.computeIfAbsent(item.family() + ":" + item.name(), k -> new ArrayList<>(2)).add(item);
            var sets = duplicates(scope, items, chainDefinitions);
            duplicates.addAll(sets);
            sets.forEach(set -> set.items().forEach(i -> named.put(i.id(), i)));
            summaries.add(new ScopeSummary(scope, items.size(), referenced, indicated, notEvaluated, sets.size()));
            for (String r : reach) {
                var evidence = scopes.get(r);
                if (evidence != null && evidence.collectedAt() != null && (oldest == null || evidence.collectedAt().isBefore(oldest))) oldest = evidence.collectedAt();
            }
            if (scope.collectedAt() != null && (oldest == null || scope.collectedAt().isBefore(oldest))) oldest = scope.collectedAt();
        }
        return new Result(List.copyOf(summaries), List.copyOf(unused), notEvaluable, List.copyOf(duplicates), named, oldest);
    }

    /** The chain of a scope, Shared first and the scope itself last. */
    static List<String> chain(Source source, String ref) {
        List<String> out = new ArrayList<>(tree(source).ancestorsOrSelf(ref));
        Collections.reverse(out);
        return out;
    }

    /** The scope and every descendant of it: the scopes whose rules and groups can use its objects. */
    static List<String> subtree(Source source, String ref) {
        return tree(source).subtreeOrSelf(ref);
    }

    /** Null when every scope that can reference an object of {@code ref} is current evidence; otherwise the closed reason. */
    static String scopeGate(Source source, String ref) {
        Tree tree = tree(source);
        Scope scope = tree.scopes.get(ref);
        return scope == null ? SCOPE_FAILED : gate(source, tree, scope, tree.reach(ref));
    }

    /** True when the item's family and name is also defined in another scope of its chain or below (cross-scope override). */
    static boolean definedElsewhere(Source source, String ref, PanScopeItem item) {
        for (String other : tree(source).reach(ref)) {
            if (other.equals(ref)) continue;
            for (PanScopeItem defined : source.items().getOrDefault(other, List.of())) {
                if (defined.family().equals(item.family()) && defined.name().equals(item.name())) return true;
            }
        }
        return false;
    }

    private static Tree tree(Source source) {
        Map<String, Scope> scopes = new LinkedHashMap<>();
        for (Scope scope : source.scopes()) scopes.put(scope.ref(), scope);
        return new Tree(scopes);
    }

    /** Scopes that could reference or define-over an object of scope S: S, its ancestors and all its descendants. */
    private static final class Tree {
        final Map<String, Scope> scopes; final Map<String, List<String>> children = new HashMap<>();
        Tree(Map<String, Scope> scopes) {
            this.scopes = scopes;
            for (var scope : scopes.values()) if (scope.parentRef() != null && scopes.containsKey(scope.parentRef()))
                children.computeIfAbsent(scope.parentRef(), k -> new ArrayList<>()).add(scope.ref());
        }
        List<String> ancestorsOrSelf(String ref) {
            List<String> out = new ArrayList<>();
            String at = ref;
            while (at != null && out.size() <= 64 && !out.contains(at)) {
                out.add(at);
                var scope = scopes.get(at);
                at = scope == null || scope.parentRef() == null || !scopes.containsKey(scope.parentRef()) ? null : scope.parentRef();
            }
            return out;
        }
        List<String> subtreeOrSelf(String ref) {
            List<String> out = new ArrayList<>();
            ArrayDeque<String> work = new ArrayDeque<>(List.of(ref));
            while (!work.isEmpty() && out.size() <= scopes.size()) {
                String at = work.removeFirst();
                if (out.contains(at)) continue;
                out.add(at);
                work.addAll(children.getOrDefault(at, List.of()));
            }
            return out;
        }
        /** S, its ancestors and its descendants. */
        List<String> reach(String ref) {
            var out = new LinkedHashSet<>(ancestorsOrSelf(ref));
            out.addAll(subtreeOrSelf(ref));
            return List.copyOf(out);
        }
    }

    /** Per scope: the {@code family:name} keys counted as used by a rule or a group member that can see a definition in it. */
    private static Map<String, Set<String>> used(Source source, Tree tree) {
        Map<String, Set<String>> used = new HashMap<>();
        for (var group : source.groups().entrySet())
            for (String ref : tree.ancestorsOrSelf(group.getKey())) used.computeIfAbsent(ref, k -> new HashSet<>()).addAll(group.getValue().keys());
        for (var entry : source.items().entrySet()) {
            Set<String> memberKeys = new HashSet<>();
            for (var item : entry.getValue()) if (GROUP_TYPES.contains(item.type())) for (String member : item.members()) memberKeys.addAll(keysFor(item.family(), member));
            if (memberKeys.isEmpty()) continue;
            // R3: a member name counts for the chain of the group's scope and of every descendant of it.
            for (String ref : tree.ancestorsOrSelf(entry.getKey())) used.computeIfAbsent(ref, k -> new HashSet<>()).addAll(memberKeys);
            for (String ref : tree.subtreeOrSelf(entry.getKey())) used.computeIfAbsent(ref, k -> new HashSet<>()).addAll(memberKeys);
        }
        return used;
    }

    /** The first reason that a scope which could reference an object of {@code scope} is not current evidence, or null. */
    private static String gate(Source source, Tree tree, Scope scope, List<String> reach) {
        Instant run = scope.collectedAt();
        boolean failed = false, older = false, noSnapshot = false, incomplete = false;
        // A stored snapshot of a device group with no inventory row has no known place in the tree, so it may reference any object: fail closed.
        for (String ref : source.groups().keySet()) if (!tree.scopes.containsKey(ref)) failed = true;
        for (String ref : reach) {
            var other = tree.scopes.get(ref);
            if (!RESOLVED.equals(other.attemptStatus()) || !source.items().containsKey(ref)) failed = true;
            else if (run == null || !run.equals(other.collectedAt())) older = true;
        }
        // Only a device group of V(S) (S and its descendants) can reference the object; its rules must be stored, complete and from the same run.
        for (String ref : tree.subtreeOrSelf(scope.ref())) {
            if (!DEVICE_GROUP.equals(tree.scopes.get(ref).kind())) continue;
            var refs = source.groups().get(ref);
            if (refs == null) noSnapshot = true;
            else if (!refs.complete()) incomplete = true;
            else if (run == null || !run.equals(refs.collectedAt())) older = true;
        }
        return failed ? SCOPE_FAILED : noSnapshot ? NO_SNAPSHOT : incomplete ? SNAPSHOT_INCOMPLETE : older ? SCOPE_OLDER_RUN : null;
    }

    private static String objectReason(PanScopeItem item, String key, String ref, List<String> reach, Map<String, List<String>> definedIn, Set<String> dynamicGroupScopes) {
        if (item.status().equals("UNKNOWN")) return AMBIGUOUS;
        if (item.status().equals("DYNAMIC")) return DYNAMIC_OBJECT;
        for (String other : definedIn.getOrDefault(key, List.of())) if (!other.equals(ref) && reach.contains(other)) return PRECEDENCE;
        if (item.family().equals("address")) for (String other : reach) if (dynamicGroupScopes.contains(other)) return DYNAMIC_GROUP;
        return null;
    }

    /** Duplicates inside one scope (4.2): same type, all RESOLVED, two or more distinct names, equal normalized value; groups must resolve every member. */
    private static List<Duplicate> duplicates(Scope scope, List<PanScopeItem> items, Map<String, List<PanScopeItem>> chainDefinitions) {
        Map<String, List<PanScopeItem>> byValue = new LinkedHashMap<>();
        for (var item : items) {
            if (!item.status().equals("RESOLVED")) continue;
            if (GROUP_TYPES.contains(item.type()) && !membersResolve(item, chainDefinitions)) continue;
            var comparable = new CpObjectInventory.Item(item.id(), item.id(), item.name(), item.type(), item.members(), item.values(), item.schedule(), List.of());
            String normalized = PolicyDomainIndex.normalized(comparable);
            if (normalized != null) byValue.computeIfAbsent(item.type() + "|" + normalized, k -> new ArrayList<>()).add(item);
        }
        List<Duplicate> out = new ArrayList<>();
        for (var set : byValue.values()) {
            if (set.stream().map(PanScopeItem::name).distinct().count() < 2) continue;
            var sorted = set.stream().sorted(Comparator.comparing(PanScopeItem::id)).toList();
            out.add(new Duplicate(scope, PolicySnapshot.ref("insight", "PAN", "I12", PolicySnapshot.ref(sorted.stream().map(PanScopeItem::id).toArray(String[]::new))),
                sorted.get(0).type(), sorted));
        }
        return out;
    }

    /** Every member name has exactly one RESOLVED definition in the scope's chain: otherwise which object a member is, is UNKNOWN (contract 4.2). */
    private static boolean membersResolve(PanScopeItem group, Map<String, List<PanScopeItem>> chainDefinitions) {
        for (String member : group.members()) {
            int definitions = 0; boolean resolved = true;
            for (String key : keysFor(group.family(), member)) for (var item : chainDefinitions.getOrDefault(key, List.of())) {
                definitions++;
                resolved &= item.status().equals("RESOLVED");
            }
            if (definitions != 1 || !resolved) return false;
        }
        return true;
    }
}
