package com.securityexpert.nexus.ui2.service.policy;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.jobs.policy.CpPolicyGates;
import com.securityexpert.nexus.ui2.policy.CpObjectInventory;
import com.securityexpert.nexus.ui2.policy.PanScopeItem;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Section;

/**
 * The evidence of one object scope for the cleanup runs of Flow 4 (unused objects) and Flow 8 (duplicate objects), design
 * POLICY_INSIGHTS_CLEANUP_WORKFLOWS_DESIGN_2026_12_18.md sections 7 and 12.2: a Check Point management domain, or Palo Alto
 * {@code Shared} or one device group. Built from the stored object inventory and rule snapshots only; nothing is read from a
 * device. Which object is unused or a duplicate is the Insights engines' answer (I11, I12); this class adds the version pin of
 * each object and the collected references that name it directly. Incomplete or unreadable evidence is {@code complete=false},
 * never "no references".
 */
final class PolicyCleanupObjects {
    static final String DOMAIN = "DOMAIN";
    static final String NOT_IN_DOMAIN_INVENTORY = "NOT_IN_DOMAIN_INVENTORY", DYNAMIC_OR_UNRESOLVED = "DYNAMIC_OR_UNRESOLVED",
            NOT_EVALUABLE = "NOT_EVALUABLE", OVERRIDDEN_NAME = "DEFINED_IN_MORE_THAN_ONE_SCOPE";
    private static final Set<String> NEVER = Set.of("any", "unresolved", "tag", "dynamic-object");
    private static final Set<String> RULE_FIELDS = Set.of("time", "schedule", "install-on", "vpn", "content", "inline-layer",
            "translated-source", "translated-source-fallback", "translated-destination", "translated-destination-dynamic",
            "translated-service");
    private static final ObjectMapper JSON = new ObjectMapper();

    private PolicyCleanupObjects() {
    }

    /** One object scope a package's rules can use: the Check Point domain, or a Palo Alto scope of the package's chain. */
    record ScopeRef(String vendor, String sourceId, String containerId, String kind, String name) {
        String scopeId() {
            return PolicyCleanupObjects.scopeId(vendor, sourceId, containerId);
        }
    }

    /**
     * One collected reference that names an object directly: a rule cell ({@code policyId}, {@code ruleId}, {@code cell}, with the
     * rule version) or a group member ({@code groupId}, with the group version).
     */
    record Ref(String policyId, String ruleId, int ruleNumber, String ruleName, String cell, String ruleHash, String objectsHash,
            String groupId, String groupName, String groupHash) {
        String line() {
            return groupId != null ? "G|" + groupId + "|" + groupHash : "R|" + policyId + "|" + ruleId + "|" + cell + "|" + ruleHash + "|" + objectsHash;
        }
    }

    /** One object of the scope. {@code grade} is PROVEN or INDICATED for an unused object and null for any other. */
    record Obj(String id, String name, String type, String hash, String grade, int ruleCount, int groupCount, List<String> uncounted) {
    }

    /** Two or more objects of one type with equal resolved values (I12, PROVEN). */
    record Cluster(String id, String type, List<String> memberIds) {
    }

    /**
     * {@code objects} holds every object of the scope by id (presence and version), {@code unused} the ids of the unused
     * candidates and {@code excluded} the ones never offered, by closed reason.
     */
    record Scope(String scopeId, String vendor, String sourceId, String containerId, String kind, String name, Instant collectedAt,
            boolean complete, Map<String, Obj> objects, List<String> unused, List<Cluster> duplicates, Map<String, List<Ref>> references,
            List<String> uncounted, int packages, Map<String, Integer> excluded) {
        List<Ref> references(String objectId) {
            return references.getOrDefault(objectId, List.of());
        }

        /** One line per object, in id order: the identity of the read the run was started on. */
        String versionLines() {
            StringBuilder out = new StringBuilder();
            objects.keySet().stream().sorted().forEach(id -> out.append(id).append('|').append(objects.get(id).hash()).append('\n'));
            return out.toString();
        }
    }

    static String scopeId(String vendor, String sourceId, String containerId) {
        return PolicySnapshot.ref("object-scope", vendor, sourceId, containerId);
    }

    /** The version of one object: its name, type, values, members and schedule. Lists are sets, so their order is not a change. */
    static String hash(String name, String type, List<?> values, List<?> members, Object schedule) {
        try {
            List<Object> pin = new ArrayList<>();
            pin.add(name);
            pin.add(type);
            pin.add(values.stream().map(String::valueOf).sorted().toList());
            pin.add(members.stream().map(String::valueOf).sorted().toList());
            pin.add(schedule);
            return sha256(JSON.writeValueAsString(pin));
        } catch (JsonProcessingException unwritable) {
            throw new IllegalStateException("An object version cannot be written", unwritable);
        }
    }

    static String sha256(String text) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(text.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException impossible) {
            throw new IllegalStateException(impossible);
        }
    }

    // ---------------------------------------------------------- Check Point

    /** One Check Point management domain, from the domain index (inventory plus every stored package of the domain). */
    static Scope checkPoint(PolicyDomainIndex index, String sourceId, String domain) {
        Instant oldest = null;
        boolean complete = !index.snapshots.isEmpty();
        Map<String, String> statuses = new LinkedHashMap<>();
        for (CpObjectInventory inventory : index.inventories) {
            statuses.put(inventory.type(), inventory.status());
            Instant at = instant(inventory.collectedAt());
            complete &= at != null;
            oldest = earlier(oldest, at);
        }
        for (String type : CpPolicyGates.OBJECT_TYPES) {
            // The management's unused report only raises a grade; a global domain has no gateway listing.
            if (type.equals("unused-objects")) continue;
            String status = statuses.get(type);
            complete &= "RESOLVED".equals(status) || type.equals("gateways-and-servers") && "UNSUPPORTED".equals(status);
        }
        for (PolicySnapshot snapshot : index.snapshots) {
            Instant at = instant(snapshot.metadata().collectedAt());
            complete &= snapshot.ruleComplete() && at != null;
            oldest = earlier(oldest, at);
        }
        Map<String, Obj> objects = new LinkedHashMap<>();
        Map<String, String> idOfUid = new LinkedHashMap<>();
        List<String> unused = new ArrayList<>();
        Map<String, Integer> excluded = new LinkedHashMap<>();
        String scopeName = index.snapshots.stream().map(s -> s.metadata().containerName())
                .filter(n -> n != null && !n.isEmpty()).findFirst().orElse("UNKNOWN");
        for (Map<String, Object> row : index.objects) {
            String uid = String.valueOf(row.get("uid")), type = String.valueOf(row.get("type"));
            String grade = PolicyInsights.unusedObjectGrade(row);
            if (index.inventoryObject(uid) == null) {
                // Defined outside this domain's own inventory (for example a global object): never proposed from here.
                if (grade != null) excluded.merge(NOT_IN_DOMAIN_INVENTORY, 1, Integer::sum);
                continue;
            }
            boolean never = NEVER.contains(type) || !"RESOLVED".equals(row.get("status"));
            if (never && grade != null) {
                excluded.merge(DYNAMIC_OR_UNRESOLVED, 1, Integer::sum);
                grade = null;
            }
            String id = String.valueOf(row.get("id"));
            @SuppressWarnings("unchecked")
            List<String> reasons = (List<String>) row.get("usageReasons");
            objects.put(id, new Obj(id, String.valueOf(row.get("name")), type,
                    hash(String.valueOf(row.get("name")), type, list(row.get("values")), list(row.get("members")), row.get("schedule")),
                    grade, count(row.get("ruleCount")), count(row.get("groupCount")),
                    PolicyInsights.PROVEN.equals(grade) || reasons == null ? List.of() : reasons));
            idOfUid.put(uid, id);
            if (grade != null) unused.add(id);
        }
        List<Cluster> duplicates = new ArrayList<>();
        for (Map<String, Object> group : index.duplicates) {
            Map<String, List<String>> byType = new LinkedHashMap<>();
            for (Object value : list(group.get("objects"))) {
                Obj object = objects.get(idOfUid.get(String.valueOf(((Map<?, ?>) value).get("uid"))));
                if (object != null && !NEVER.contains(object.type())) byType.computeIfAbsent(object.type(), k -> new ArrayList<>()).add(object.id());
            }
            byType.forEach((type, ids) -> addCluster(duplicates, objects, type, ids));
        }
        Set<String> clustered = clustered(duplicates);
        Map<String, Set<Ref>> references = new LinkedHashMap<>();
        for (PolicySnapshot snapshot : index.snapshots) {
            ruleReferences(snapshot, clustered, references, reference -> {
                String id = idOfUid.get(index.aliases.getOrDefault(reference, reference));
                return id == null ? List.of() : List.of(id);
            });
        }
        for (Map<String, Object> row : index.objects) {
            List<String> members = new ArrayList<>();
            list(row.get("members")).forEach(m -> members.add(String.valueOf(m)));
            if ("group-with-exclusion".equals(row.get("type"))) {
                for (Object value : list(row.get("values"))) {
                    String text = String.valueOf(value);
                    if (text.startsWith("include: ") || text.startsWith("except: ")) members.add(text.substring(text.indexOf(": ") + 2));
                }
            }
            String groupId = String.valueOf(row.get("id"));
            Ref group = null;
            for (String member : members) {
                String id = idOfUid.get(index.aliases.getOrDefault(member, member));
                if (id == null) continue;
                if (group == null) {
                    group = new Ref(null, null, 0, null, null, null, null, groupId, String.valueOf(row.get("name")),
                            hash(String.valueOf(row.get("name")), String.valueOf(row.get("type")), list(row.get("values")),
                                    list(row.get("members")), row.get("schedule")));
                }
                references.computeIfAbsent(id, k -> new LinkedHashSet<>()).add(group);
            }
        }
        return new Scope(scopeId("CP", sourceId, domain), "CP", sourceId, domain, DOMAIN, scopeName, oldest, complete && oldest != null,
                objects, unused, duplicates, lists(references), index.usageGaps, index.snapshots.size(), excluded);
    }

    // ------------------------------------------------------------ Palo Alto

    /**
     * Palo Alto {@code Shared} or one device group. {@code groupPolicies} maps a device-group scope to the policy id of its stored
     * snapshot; the references of the scope and of every descendant device group are counted.
     */
    static Scope paloAlto(PanObjectInsights.Source source, String sourceId, String scopeRef, Map<String, String> groupPolicies,
            Function<String, java.util.Optional<PolicySnapshot>> find) {
        PanObjectInsights.Scope scope = source.scopes().stream().filter(s -> s.ref().equals(scopeRef)).findFirst().orElse(null);
        if (scope == null) return null;
        List<String> chain = PanObjectInsights.chain(source, scopeRef);
        PanObjectInsights.Result result = PanObjectInsights.evaluate(source, chain);
        boolean complete = result != null && PanObjectInsights.scopeGate(source, scopeRef) == null && scope.collectedAt() != null;
        Map<String, Obj> objects = new LinkedHashMap<>();
        Map<String, List<String>> idsOfKey = new LinkedHashMap<>();
        for (PanScopeItem item : source.items().getOrDefault(scopeRef, List.of())) {
            if (item.type().equals("tag")) continue;
            objects.put(item.id(), new Obj(item.id(), item.name(), item.type(),
                    hash(item.name(), item.type(), item.values(), item.members(), item.schedule()), null, 0, 0, PanObjectInsights.USAGE_GAPS));
            idsOfKey.computeIfAbsent(item.family() + ":" + item.name(), k -> new ArrayList<>()).add(item.id());
        }
        List<String> unused = new ArrayList<>();
        List<Cluster> duplicates = new ArrayList<>();
        Map<String, Integer> excluded = new LinkedHashMap<>();
        if (result != null) {
            for (PanObjectInsights.Unused found : result.unused()) {
                Obj object = found.scope().ref().equals(scopeRef) ? objects.get(found.item().id()) : null;
                if (object == null) continue;
                objects.put(object.id(), new Obj(object.id(), object.name(), object.type(), object.hash(), PolicyInsights.INDICATED, 0, 0,
                        PanObjectInsights.USAGE_GAPS));
                unused.add(object.id());
            }
            result.scopes().stream().filter(s -> s.scope().ref().equals(scopeRef)).findFirst()
                    .filter(s -> s.notEvaluable() > 0).ifPresent(s -> excluded.put(NOT_EVALUABLE, s.notEvaluable()));
            for (PanObjectInsights.Duplicate set : result.duplicates()) {
                if (!set.scope().ref().equals(scopeRef)) continue;
                List<String> ids = new ArrayList<>();
                for (PanScopeItem item : set.items()) {
                    if (PanObjectInsights.definedElsewhere(source, scopeRef, item)) excluded.merge(OVERRIDDEN_NAME, 1, Integer::sum);
                    else ids.add(item.id());
                }
                addCluster(duplicates, objects, set.type(), ids);
            }
        }
        Set<String> clustered = clustered(duplicates);
        Map<String, Set<Ref>> references = new LinkedHashMap<>();
        int packages = 0;
        for (String ref : PanObjectInsights.subtree(source, scopeRef)) {
            String policyId = groupPolicies.get(ref);
            if (policyId != null) {
                PolicySnapshot snapshot = find.apply(policyId).orElse(null);
                if (snapshot == null || !snapshot.ruleComplete()) {
                    complete = false;
                } else {
                    packages++;
                    ruleReferences(snapshot, clustered, references, id -> {
                        var object = snapshot.objects().get(id);
                        if (object == null) return List.of();
                        return idsOfKey.getOrDefault(PanObjectInsights.family(object.type()) + ":" + object.name(), List.of());
                    });
                }
            }
            for (PanScopeItem group : source.items().getOrDefault(ref, List.of())) {
                if (!group.type().endsWith("-group")) continue;
                Ref reference = null;
                for (String member : group.members()) {
                    for (String key : PanObjectInsights.keysFor(group.family(), member)) {
                        for (String id : idsOfKey.getOrDefault(key, List.of())) {
                            if (reference == null) {
                                reference = new Ref(null, null, 0, null, null, null, null, group.id(), group.name(),
                                        hash(group.name(), group.type(), group.values(), group.members(), group.schedule()));
                            }
                            references.computeIfAbsent(id, k -> new LinkedHashSet<>()).add(reference);
                        }
                    }
                }
            }
        }
        return new Scope(scopeId("PAN", sourceId, scopeRef), "PAN", sourceId, scopeRef, scope.kind(), scope.name(), scope.collectedAt(),
                complete, objects, unused, duplicates, lists(references), PanObjectInsights.USAGE_GAPS, packages, excluded);
    }

    // -------------------------------------------------------------- helpers

    /** Records the direct rule references of one snapshot; the rule version is computed only for a rule that names a duplicate. */
    private static void ruleReferences(PolicySnapshot snapshot, Set<String> versioned, Map<String, Set<Ref>> references,
            Function<String, List<String>> resolve) {
        String policyId = snapshot.metadata().id();
        for (Section section : snapshot.sections()) {
            for (Rule rule : section.rules()) {
                Map<String, List<String>> cells = new LinkedHashMap<>();
                cells.put("source", rule.source().refs());
                cells.put("destination", rule.destination().refs());
                cells.put("service", rule.service().refs());
                cells.put("application", rule.application().refs());
                rule.extras().forEach((field, values) -> {
                    if (RULE_FIELDS.contains(field)) cells.put(field, values);
                });
                RuleVersion version = null;
                for (Map.Entry<String, List<String>> cell : cells.entrySet()) {
                    for (String reference : cell.getValue()) {
                        for (String id : resolve.apply(reference)) {
                            if (version == null && versioned.contains(id)) version = RuleVersion.compute(snapshot, section, rule);
                            boolean pinned = versioned.contains(id);
                            references.computeIfAbsent(id, k -> new LinkedHashSet<>()).add(new Ref(policyId, rule.id(), rule.number(),
                                    rule.name(), cell.getKey(), pinned ? version.ruleHash() : null, pinned ? version.objectsHash() : null,
                                    null, null, null));
                        }
                    }
                }
            }
        }
    }

    private static void addCluster(List<Cluster> out, Map<String, Obj> objects, String type, List<String> ids) {
        if (ids.stream().map(id -> objects.get(id).name()).distinct().count() < 2) return;
        List<String> sorted = ids.stream().sorted().toList();
        out.add(new Cluster(PolicySnapshot.ref(sorted.toArray(String[]::new)), type, sorted));
    }

    private static Set<String> clustered(List<Cluster> clusters) {
        Set<String> out = new LinkedHashSet<>();
        clusters.forEach(c -> out.addAll(c.memberIds()));
        return out;
    }

    private static Map<String, List<Ref>> lists(Map<String, Set<Ref>> sets) {
        Map<String, List<Ref>> out = new LinkedHashMap<>();
        sets.forEach((id, refs) -> out.put(id, List.copyOf(refs)));
        return out;
    }

    private static List<?> list(Object value) {
        return value instanceof List<?> list ? list : List.of();
    }

    private static int count(Object value) {
        return value instanceof Number n ? n.intValue() : 0;
    }

    private static Instant earlier(Instant first, Instant second) {
        return second == null || first != null && !second.isBefore(first) ? first : second;
    }

    private static Instant instant(String text) {
        try {
            return text == null ? null : Instant.parse(text);
        } catch (RuntimeException unreadable) {
            return null;
        }
    }
}
