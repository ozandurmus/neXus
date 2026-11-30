package com.securityexpert.nexus.ui2.service.policy;

import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Metadata;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Rule identity -> stored policy index for the uploaded-log binding (ROU ledger amendment D17).
 *
 * <p>Built once per upload from the stored snapshots, read through the existing snapshot reader ({@link PolicyQueryService#find},
 * which keeps the parse cache); never a jsonb walk on the live database. Only the rule's own uuid (Check Point {@code rule_uid},
 * Palo Alto {@code Rule UUID}), the id of its section and the section's parent rule are kept, so the index holds a few strings per
 * rule and not the snapshots. What a snapshot contributed is kept per policy until its {@code collectedAt} changes.
 *
 * <p>Identity law: a rule is found only by exact equality of its uuid. A name, a hostname or an address is never a key. Two stored
 * snapshots are "the same policy" only when vendor, container name and policy name are equal strings; they are then two collections
 * of one package and the newest one is the policy. Nothing else is merged: a rule found in two different policies is ambiguous.
 */
final class OfflineRuleIndex {
    /** Exact-string identity of "the same package collected twice"; no case folding, no trimming. */
    record Group(String vendor, String containerName, String name) {}
    /** One rule position in a snapshot: its section and the section's parent rule ({@code ""} for a top-level layer or a PAN scope). */
    record Occurrence(String sectionId, String parentRuleId) {}
    /** A stored snapshot as the binding sees it. */
    record Policy(String policyId, Group group, Instant collected, String vendor, Set<String> targetDevices) {}
    record Hit(Policy policy, Occurrence occurrence) {}

    /** What one snapshot contributed; valid for one {@code collectedAt}. */
    record Contribution(String collectedAt, String[] uuids, Occurrence[] occurrences) {}

    private final Map<String, List<Hit>> byUuid = new HashMap<>();
    /** The newest snapshot of each package; a package whose two newest snapshots carry the same time is in {@link #tied} instead. */
    private final Map<Group, Policy> newest = new HashMap<>();
    private final Set<Group> tied = new HashSet<>();
    final int policies;

    /** @param cache what each stored snapshot contributed before; owned by the caller, kept between uploads. */
    OfflineRuleIndex(PolicyQueryService queries, Map<String, Contribution> cache) {
        var catalog = queries.storedCatalog();
        var present = new HashSet<String>();
        var groups = new HashMap<Group, List<Policy>>();
        var made = new ArrayList<Map.Entry<Policy, Contribution>>();
        for (Metadata metadata : catalog) {
            present.add(metadata.id());
            Policy policy = new Policy(metadata.id(), new Group(nz(metadata.vendor()), nz(metadata.containerName()), nz(metadata.name())),
                instant(metadata.collectedAt()), nz(metadata.vendor()),
                Set.copyOf(metadata.targets().stream().map(PolicySnapshot.Target::deviceId).filter(Objects::nonNull).toList()));
            groups.computeIfAbsent(policy.group(), k -> new ArrayList<>()).add(policy);
            Contribution contribution = contribution(queries, cache, metadata);
            if (contribution != null) made.add(Map.entry(policy, contribution));
        }
        cache.keySet().retainAll(present);
        groups.forEach((group, members) -> {
            Instant latest = members.stream().map(Policy::collected).max(Comparator.naturalOrder()).orElseThrow();
            var latestOnes = members.stream().filter(m -> m.collected().equals(latest)).toList();
            if (latestOnes.size() == 1) newest.put(group, latestOnes.get(0)); else tied.add(group);
        });
        for (var entry : made) for (int i = 0; i < entry.getValue().uuids().length; i++)
            byUuid.computeIfAbsent(entry.getValue().uuids()[i], k -> new ArrayList<>(1)).add(new Hit(entry.getKey(), entry.getValue().occurrences()[i]));
        policies = catalog.size();
    }

    private static String nz(String value) { return value == null ? "" : value; }
    private static Instant instant(String value) {
        try { return value == null ? Instant.EPOCH : Instant.parse(value); } catch (java.time.format.DateTimeParseException unreadable) { return Instant.EPOCH; }
    }
    private static Contribution contribution(PolicyQueryService queries, Map<String, Contribution> cache, Metadata metadata) {
        var known = cache.get(metadata.id());
        if (known != null && Objects.equals(known.collectedAt(), metadata.collectedAt())) return known;
        var snapshot = queries.find(metadata.id());
        if (snapshot.isEmpty()) { cache.remove(metadata.id()); return null; }
        var uuids = new ArrayList<String>(); var occurrences = new ArrayList<Occurrence>();
        for (var section : snapshot.get().sections()) {
            // The analysis never evaluates these sections, so a log row cannot be attributed to a rule that sits in one.
            if (PolicySnapshot.outsideSecurityEvaluation(snapshot.get().metadata(), section)) continue;
            var occurrence = new Occurrence(section.id(), section.parentRuleId() == null ? "" : section.parentRuleId());
            for (var rule : section.rules()) {
                if (rule.uuid() == null || rule.uuid().isBlank()) continue;
                uuids.add(rule.uuid()); occurrences.add(occurrence);
            }
        }
        var made = new Contribution(metadata.collectedAt(), uuids.toArray(String[]::new), occurrences.toArray(Occurrence[]::new));
        cache.put(metadata.id(), made);
        return made;
    }

    enum Outcome { RESOLVED, RESOLVED_NEWEST, RESOLVED_BY_DEVICE, RULE_NOT_IN_ANY_SNAPSHOT, AMBIGUOUS }
    record Resolution(Outcome outcome, String policyId) {
        static final Resolution NOT_FOUND = new Resolution(Outcome.RULE_NOT_IN_ANY_SNAPSHOT, null), AMBIGUOUS = new Resolution(Outcome.AMBIGUOUS, null);
        boolean bound() { return policyId != null; }
    }

    /**
     * @param uuid           the log's rule identity, exact equality with a stored rule uuid
     * @param layer          the log's layer uuid, or null when the column is not mapped or empty
     * @param firewallDevice the enrolled device id of the log's firewall serial, or null when there is none (only read for Palo Alto)
     */
    Resolution resolve(String uuid, String layer, String firewallDevice) {
        List<Hit> hits = byUuid.get(uuid);
        if (hits == null) return Resolution.NOT_FOUND;
        // Per package: how many collections hold the rule, and whether the newest collection of the package does.
        var perGroup = new LinkedHashMap<Group, List<Hit>>();
        for (Hit hit : hits) perGroup.computeIfAbsent(hit.policy().group(), k -> new ArrayList<>()).add(hit);
        var candidates = new ArrayList<Hit>(); boolean newestUsed = false, undecidable = false;
        for (var entry : perGroup.entrySet()) {
            if (tied.contains(entry.getKey())) { undecidable = true; continue; }
            Policy winner = newest.get(entry.getKey());
            // The newest collection of the package no longer holds the rule: an older copy is stale, not another policy.
            Hit inWinner = entry.getValue().stream().filter(h -> h.policy() == winner).findFirst().orElse(null);
            if (inWinner == null) continue;
            candidates.add(inWinner);
            if (entry.getValue().size() > 1) newestUsed = true;
        }
        if (candidates.isEmpty()) return undecidable ? Resolution.AMBIGUOUS : Resolution.NOT_FOUND;
        if (layer != null && candidates.size() > 1) {
            // Only a layer's top-level section can be proven from the stored section id; a rule under an access section cannot be
            // proven either way, so the layer narrows to the proven ones and never drops a candidate it could not check.
            var confirmed = candidates.stream().filter(h -> h.occurrence().sectionId().equals(
                PolicySnapshot.ref(h.policy().policyId(), layer, h.occurrence().parentRuleId()))).toList();
            if (!confirmed.isEmpty()) candidates = new ArrayList<>(confirmed);
        }
        if (candidates.size() == 1 && !undecidable) return new Resolution(newestUsed ? Outcome.RESOLVED_NEWEST : Outcome.RESOLVED, candidates.get(0).policy().policyId());
        // A shared or ancestor device-group rule sits, with one uuid, in every descendant snapshot: the firewall's own assignment decides.
        if (!undecidable && firewallDevice != null && candidates.stream().allMatch(h -> "PAN".equals(h.policy().vendor()))) {
            var assigned = candidates.stream().filter(h -> h.policy().targetDevices().contains(firewallDevice)).toList();
            if (assigned.size() == 1) return new Resolution(Outcome.RESOLVED_BY_DEVICE, assigned.get(0).policy().policyId());
        }
        return Resolution.AMBIGUOUS;
    }

    /** True when the stored policy holds a rule with this uuid (exact equality). */
    boolean contains(String policyId, String ruleIdentity) {
        return byUuid.getOrDefault(ruleIdentity, List.of()).stream().anyMatch(h -> h.policy().policyId().equals(policyId));
    }
}
