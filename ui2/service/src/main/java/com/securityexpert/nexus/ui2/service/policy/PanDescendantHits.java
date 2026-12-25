package com.securityexpert.nexus.ui2.service.policy;

import com.securityexpert.nexus.ui2.persistence.policy.PanPolicyInventoryRepository.ScopeNode;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import static com.securityexpert.nexus.ui2.policy.PolicySnapshot.*;
import java.time.Instant;
import java.util.*;
import java.util.function.BinaryOperator;
import java.util.function.Function;
import java.util.function.UnaryOperator;
import java.util.regex.Pattern;

/**
 * A Palo Alto rule is judged over every firewall that runs it. A Panorama device group's rules also run on the firewalls
 * of its child groups, but a stored snapshot carries only the counters of its own group's targets
 * ({@code PolicyHitCounts.aggregate}). This joins, by rule uuid and never by name, the counters of the group that owns
 * the rule and of every group below it, from their stored snapshots, when a snapshot is read. Nothing is stored.
 *
 * <p>Fail closed: a group below the owner without a stored snapshot, or a firewall without a counter, leaves the sum
 * null (UNKNOWN) and is named. An enabled rule that no answering firewall lists is {@code NOT_ON_FIREWALL}, never unused.
 *
 * <p>The group tree is the parent links of the stored object inventory scopes. A group that no collection has ever read
 * is not in it.
 */
final class PanDescendantHits {
    private PanDescendantHits() {}

    private static final String DEVICE_GROUP = "DEVICE_GROUP";

    /**
     * For every stored device group, the groups of the whole tree it belongs to (itself included): the snapshots whose
     * change can change its counters.
     */
    static Map<String, Set<String>> trees(List<ScopeNode> scopes) {
        Map<String, ScopeNode> groups = groups(scopes);
        Map<String, List<String>> children = children(groups);
        Map<String, Set<String>> trees = new HashMap<>();
        for (String ref : groups.keySet()) {
            String top = ref;
            var seen = new HashSet<String>();
            while (seen.add(top) && groups.containsKey(groups.get(top).parentRef())) top = groups.get(top).parentRef();
            trees.put(ref, family(top, children));
        }
        return trees;
    }

    private static Map<String, ScopeNode> groups(List<ScopeNode> scopes) {
        Map<String, ScopeNode> groups = new LinkedHashMap<>();
        for (var scope : scopes) if (DEVICE_GROUP.equals(scope.scopeKind())) groups.put(scope.scopeRef(), scope);
        return groups;
    }

    private static Map<String, List<String>> children(Map<String, ScopeNode> groups) {
        Map<String, List<String>> children = new HashMap<>();
        groups.values().forEach(g -> {
            if (g.parentRef() != null) children.computeIfAbsent(g.parentRef(), p -> new ArrayList<>()).add(g.scopeRef());
        });
        return children;
    }

    /** {@code owner} first, then every group below it; a cycle is walked once. */
    private static Set<String> family(String owner, Map<String, List<String>> children) {
        Set<String> family = new LinkedHashSet<>(List.of(owner));
        var queue = new ArrayDeque<>(family);
        while (!queue.isEmpty())
            for (String child : children.getOrDefault(queue.poll(), List.of())) if (family.add(child)) queue.add(child);
        return family;
    }

    /** What one stored snapshot says about its security rules' counters. */
    private record View(PolicySnapshot snapshot, boolean answered, Map<String, Rule> byUuid, Set<String> ambiguousNames) {
        static View of(PolicySnapshot snapshot) {
            boolean answered = false;
            Map<String, Rule> byUuid = new HashMap<>();
            Set<String> names = new HashSet<>(), ambiguous = new HashSet<>();
            for (var section : snapshot.sections()) {
                if (PolicySnapshot.panNonSecurity(snapshot.metadata(), section)) continue;
                for (var rule : section.rules()) {
                    if (!names.add(rule.name())) ambiguous.add(rule.name());
                    if (rule.uuid() != null && !rule.uuid().isBlank()) byUuid.putIfAbsent(rule.uuid(), rule);
                    answered |= rule.hitCounts() != null && !rule.hitCounts().firewalls().isEmpty();
                }
            }
            return new View(snapshot, answered, byUuid, ambiguous);
        }
    }

    /**
     * {@code subject} with its security rules judged over every firewall that runs them; the same instance when nothing
     * changes. {@code stored} gives the stored snapshot of a device group by its container id; {@code firewallName} is
     * (device id, stored target name).
     */
    static PolicySnapshot judge(PolicySnapshot subject, List<ScopeNode> scopes,
            Function<String, Optional<PolicySnapshot>> stored, BinaryOperator<String> firewallName) {
        if (subject.metadata() == null || !"PAN".equals(subject.metadata().vendor())) return subject;
        Map<String, ScopeNode> groups = groups(scopes);
        Map<String, List<String>> children = children(groups);
        Map<String, String> byName = new HashMap<>();
        groups.values().forEach(g -> byName.put(g.scopeName(), g.scopeRef()));
        String self = subject.metadata().containerId();
        View own = View.of(subject);
        Map<String, Optional<View>> views = new HashMap<>();
        views.put(self, Optional.of(own));
        Function<String, Optional<View>> view = ref -> views.computeIfAbsent(ref, r -> stored.apply(r).map(View::of));
        boolean changed = false;
        List<Section> sections = new ArrayList<>();
        for (var section : subject.sections()) {
            if (PolicySnapshot.panNonSecurity(subject.metadata(), section)) { sections.add(section); continue; }
            // An inherited rule belongs to the group its section names; Shared and unknown sources count from this group down.
            String owner = byName.getOrDefault(section.source(), self);
            Set<String> family = family(owner, children);
            if (!family.contains(self)) { owner = self; family = family(self, children); }
            List<Rule> rules = new ArrayList<>();
            for (var rule : section.rules()) {
                HitCounts counts = judge(rule, self, owner, family, own, view, groups, firewallName);
                if (counts != rule.hitCounts()) changed = true;
                rules.add(counts == rule.hitCounts() ? rule : rule.withHitCounts(counts));
            }
            sections.add(new Section(section.id(), section.name(), section.source(), section.parentRuleId(), rules));
        }
        return changed ? new PolicySnapshot(subject.metadata(), sections, subject.objects(), subject.failures()) : subject;
    }

    private static HitCounts judge(Rule rule, String self, String owner, Set<String> family, View own,
            Function<String, Optional<View>> view, Map<String, ScopeNode> groups, BinaryOperator<String> firewallName) {
        String uuid = rule.uuid() == null ? "" : rule.uuid();
        Set<String> missing = new LinkedHashSet<>();
        Map<String, FirewallHits> rows = new LinkedHashMap<>();
        boolean below = false, answered = false, listed = false, ambiguous = false;
        for (String ref : family) {
            var found = view.apply(ref).orElse(null);
            String group = groups.containsKey(ref) ? groups.get(ref).scopeName()
                    : found == null ? ref : found.snapshot().metadata().containerName();
            if (found == null) { missing.add(group); continue; }
            Rule there = ref.equals(self) ? rule : uuid.isEmpty() ? null : found.byUuid().get(uuid);
            if (there == null) {
                // Without a uuid there is nothing to join on; a snapshot with a gap may have lost the rule.
                if (uuid.isEmpty() || !found.snapshot().ruleComplete()) missing.add(group);
                continue;
            }
            below |= !ref.equals(self);
            answered |= found.answered();
            ambiguous |= found.ambiguousNames().contains(there.name());
            Map<String, FirewallHits> got = new HashMap<>();
            if (there.hitCounts() != null)
                there.hitCounts().firewalls().forEach(h -> got.put(h.deviceId() + "|" + h.context(), h));
            listed |= !got.isEmpty();
            for (var target : found.snapshot().metadata().targets()) {
                String key = target.deviceId() + "|" + target.context();
                FirewallHits h = got.get(key);
                String name = firewallName.apply(target.deviceId(), target.name()), via = ref.equals(owner) ? null : group;
                FirewallHits row = h == null
                        ? new FirewallHits(target.deviceId(), target.context(), null, null, null, null, null,
                                found.snapshot().metadata().collectedAt(), name, via)
                        : new FirewallHits(h.deviceId(), h.context(), h.hits(), h.firstHit(), h.lastHit(), h.createdAt(),
                                h.modifiedAt(), h.collectedAt(), name, via);
                rows.merge(key, row, (kept, next) -> kept.hits() == null ? next : kept);
            }
        }
        List<FirewallHits> breakdown = List.copyOf(rows.values());
        String collectedAt = collectedAt(breakdown, own.snapshot().metadata().collectedAt());
        if (missing.isEmpty() && !listed && answered && !ambiguous && Boolean.TRUE.equals(rule.enabled()))
            return new HitCounts(null, null, null, "device", collectedAt, HitCounts.LEVEL_UNKNOWN, breakdown,
                    HitCounts.NOT_ON_FIREWALL, List.of());
        // No group below shares the rule, or no firewall lists it (disabled, or nothing was read): the stored counts stand.
        if (missing.isEmpty() && (!below || !listed)) return rule.hitCounts();
        boolean complete = missing.isEmpty() && !breakdown.isEmpty() && breakdown.stream().allMatch(h -> h.hits() != null);
        Long hits = complete ? 0L : null;
        if (complete) try { for (var h : breakdown) hits = Math.addExact(hits, h.hits()); }
        catch (ArithmeticException overflow) { hits = null; }
        String first = complete ? times(breakdown.stream().map(FirewallHits::firstHit)).min(Comparator.naturalOrder())
                .map(Instant::toString).orElse(null) : null;
        String last = complete && breakdown.stream().allMatch(h -> h.hits() == 0 || h.lastHit() != null)
                ? times(breakdown.stream().map(FirewallHits::lastHit)).max(Comparator.naturalOrder()).map(Instant::toString).orElse(null) : null;
        return new HitCounts(hits, first, last, "device", collectedAt, null, breakdown, null, List.copyOf(missing)).withLevel();
    }

    /**
     * The age of the joined evidence is the oldest counter read, moved no earlier than the newest last hit (a hit cannot
     * be later than the evidence that reports it).
     */
    private static String collectedAt(List<FirewallHits> rows, String fallback) {
        var oldest = times(rows.stream().map(FirewallHits::collectedAt)).min(Comparator.naturalOrder()).orElse(null);
        if (oldest == null) return fallback;
        var newestHit = times(rows.stream().map(FirewallHits::lastHit)).max(Comparator.naturalOrder()).orElse(oldest);
        return (newestHit.isAfter(oldest) ? newestHit : oldest).toString();
    }

    private static java.util.stream.Stream<Instant> times(java.util.stream.Stream<String> values) {
        return values.filter(Objects::nonNull).flatMap(value -> {
            try { return java.util.stream.Stream.of(Instant.parse(value)); }
            catch (RuntimeException invalid) { return java.util.stream.Stream.empty(); }
        });
    }

    /** How many missing device groups and firewalls are named one by one; the rest is counted. */
    private static final int MAX_NAMED_GAPS = 5;
    private static final Pattern GROUP_GAP = Pattern.compile("Device group (.+) has no stored hit counts for this rule\\.");
    private static final Pattern CHILD_FIREWALL_GAP = Pattern.compile("Firewall (.+) of child device group (.+) gave no hit counter for this rule\\.");
    private static final Pattern FIREWALL_GAP = Pattern.compile("Firewall (.+) gave no hit counter for this rule\\.");
    private static final Pattern MORE_GAPS = Pattern.compile("\\+[0-9]+ more without hit counts\\.");
    /**
     * What a rule judged over its whole device-group tree is missing, one sentence each; only those counters carry
     * firewall names or missing groups, so a group without children adds nothing.
     */
    static List<String> gaps(HitCounts h) {
        if (h == null) return List.of();
        List<String> gaps = new ArrayList<>();
        h.missingGroups().forEach(group -> gaps.add("Device group " + group + " has no stored hit counts for this rule."));
        for (var f : h.firewalls()) if (f.hits() == null && f.name() != null)
            gaps.add("Firewall " + f.name() + (f.viaGroup() == null ? "" : " of child device group " + f.viaGroup())
                    + " gave no hit counter for this rule.");
        if (gaps.size() <= MAX_NAMED_GAPS) return gaps;
        List<String> capped = new ArrayList<>(gaps.subList(0, MAX_NAMED_GAPS));
        capped.add("+" + (gaps.size() - MAX_NAMED_GAPS) + " more without hit counts.");
        return capped;
    }
    /** A sentence of {@link #gaps} with its names masked (the AIView projection), or null for any other text. */
    static String maskedGap(String text, UnaryOperator<String> firewall, UnaryOperator<String> group) {
        var m = GROUP_GAP.matcher(text);
        if (m.matches()) return "Device group " + group.apply(m.group(1)) + " has no stored hit counts for this rule.";
        m = CHILD_FIREWALL_GAP.matcher(text);
        if (m.matches()) return "Firewall " + firewall.apply(m.group(1)) + " of child device group " + group.apply(m.group(2))
                + " gave no hit counter for this rule.";
        m = FIREWALL_GAP.matcher(text);
        if (m.matches()) return "Firewall " + firewall.apply(m.group(1)) + " gave no hit counter for this rule.";
        return MORE_GAPS.matcher(text).matches() ? text : null;
    }
}
