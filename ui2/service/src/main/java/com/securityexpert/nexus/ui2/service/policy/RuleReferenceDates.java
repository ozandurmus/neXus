package com.securityexpert.nexus.ui2.service.policy;

import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Section;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Supplier;

/**
 * PO 2026-12-25 (unused rules): the one reference date of a rule, the later of its creation and its last real change. Insights
 * "Unused" and the unused-rule report both read it here.
 *
 * <ul>
 *   <li><b>Creation:</b> Palo Alto, the earliest {@code createdAt} over the firewalls; Check Point, the management server's
 *       {@code creation-time}. A creation minute shared by a tenth or more of the rules of one firewall context is the day a
 *       rulebase was loaded: the rule was created then "or earlier".</li>
 *   <li><b>Change:</b> the vendor's modification date (Palo Alto per firewall, Check Point {@code last-modify-time}). A minute
 *       shared by half or more of the rules of one firewall context is a stamp of the whole rulebase, not a change; the policy
 *       change history then counts. A modification in the creation minute is the creation, not a change.</li>
 *   <li>A shared minute counts as shared only from {@link #STAMP_MIN_RULES} rules on: in a rulebase of a few rules one edit
 *       would otherwise read as a stamp.</li>
 * </ul>
 * A Check Point policy is one context. An absent date stays absent (UNKNOWN); nothing is guessed.
 */
public final class RuleReferenceDates {
    /** A rule added or changed within these many days before the counters were collected is marked. */
    public static final int NEW_DAYS = 30, YOUNG_DAYS = 90;
    static final int STAMP_MIN_RULES = 5;
    public static final String ADDED = "ADDED", CHANGED = "CHANGED";
    public static final Set<String> KINDS = Set.of(ADDED, CHANGED);
    public static final Set<String> MARKS = Set.of("ADDED_30", "ADDED_90", "CHANGED_30", "CHANGED_90");

    /** The newest real change of one rule in the policy change history; {@code added}: the history saw the rule appear. */
    public record Change(Instant at, boolean added) {}

    /** The history by history rule key; not {@code readable} means a stamped rule's last change is UNKNOWN. */
    public record History(boolean readable, Map<String, Change> byRuleKey) {
        public static final History NONE = new History(true, Map.of());
        public static final History UNREADABLE = new History(false, Map.of());
    }

    public record Dates(Instant created, boolean createdOrEarlier, Instant changed, boolean changeIsAddition,
            boolean historyUnreadable) {
        public static final Dates UNKNOWN = new Dates(null, false, null, false, false);

        /** The reference date: the later of creation and last real change, or null (UNKNOWN). */
        public Instant at() {
            if (created == null) return changed;
            return changed == null || !changed.isAfter(created) ? created : changed;
        }

        private boolean isCreation() {
            return created != null && (changed == null || !minute(changed).isAfter(minute(created)));
        }

        /** What happened on the reference date: {@link #ADDED}, {@link #CHANGED}, or null. */
        public String kind() {
            if (at() == null) return null;
            return isCreation() || changeIsAddition ? ADDED : CHANGED;
        }

        /** True when the reference date is a shared creation minute: the rule may be older. */
        public boolean orEarlier() {
            return createdOrEarlier && isCreation();
        }

        /** {@code ADDED_30}, {@code CHANGED_90}, ... when the reference date is at most 30 or 90 days before {@code anchor}. */
        public String mark(Instant anchor) {
            Instant at = at();
            if (at == null || anchor == null) return null;
            Duration age = Duration.between(at, anchor);
            if (age.compareTo(Duration.ofDays(NEW_DAYS)) <= 0) return kind() + "_" + NEW_DAYS;
            if (age.compareTo(Duration.ofDays(YOUNG_DAYS)) <= 0) return kind() + "_" + YOUNG_DAYS;
            return null;
        }
    }

    private static final class Context {
        int createdTotal, modifiedTotal;
        final Map<Instant, Integer> created = new HashMap<>(), modified = new HashMap<>();

        void add(Instant createdAt, Instant modifiedAt) {
            if (createdAt != null) { createdTotal++; created.merge(minute(createdAt), 1, Integer::sum); }
            if (modifiedAt != null) { modifiedTotal++; modified.merge(minute(modifiedAt), 1, Integer::sum); }
        }

        boolean bulkCreation(Instant at) {
            int n = created.getOrDefault(minute(at), 0);
            return n >= STAMP_MIN_RULES && n * 10L >= createdTotal;
        }

        boolean stamp(Instant at) {
            int n = modified.getOrDefault(minute(at), 0);
            return n >= STAMP_MIN_RULES && n * 2L >= modifiedTotal;
        }
    }

    private record Vendor(Instant created, boolean createdOrEarlier, Instant changed, boolean historyNeeded) {}

    private RuleReferenceDates() {}

    /**
     * The dates of every security rule of the package by rule id. {@code history} is asked only when a rule's vendor
     * modification date is a stamp or absent.
     */
    public static Map<String, Dates> of(PolicySnapshot snapshot, Supplier<History> history) {
        boolean pan = "PAN".equals(snapshot.metadata().vendor());
        Map<String, Context> contexts = new HashMap<>();
        for (Section section : snapshot.sections()) {
            if (PolicySnapshot.outsideSecurityEvaluation(snapshot.metadata(), section)) continue;
            for (Rule rule : section.rules()) {
                var hits = rule.hitCounts();
                if (pan) {
                    if (hits == null) continue;
                    for (var f : hits.firewalls())
                        context(contexts, f.deviceId(), f.context()).add(instant(f.createdAt()), instant(f.modifiedAt()));
                } else {
                    context(contexts, "", "").add(hits == null ? null : instant(hits.createdAt()), lastModified(rule));
                }
            }
        }
        History seen = null;
        Map<String, Dates> out = new LinkedHashMap<>();
        for (Section section : snapshot.sections()) {
            if (PolicySnapshot.outsideSecurityEvaluation(snapshot.metadata(), section)) continue;
            for (Rule rule : section.rules()) {
                Vendor vendor = pan ? paloAlto(rule, contexts) : checkPoint(rule, context(contexts, "", ""));
                Instant changed = vendor.changed();
                boolean addition = false, unreadable = false;
                if (vendor.historyNeeded()) {
                    if (seen == null) seen = history.get();
                    if (!seen.readable()) unreadable = true;
                    else {
                        Change change = seen.byRuleKey().get(PolicyDisabledRuleFacts.historyRuleKey(section, rule));
                        if (change != null && (changed == null || change.at().isAfter(changed))) {
                            changed = change.at();
                            addition = change.added();
                        }
                    }
                }
                out.put(rule.id(), new Dates(vendor.created(), vendor.createdOrEarlier(), changed, addition, unreadable));
            }
        }
        return out;
    }

    private static Vendor paloAlto(Rule rule, Map<String, Context> contexts) {
        var hits = rule.hitCounts();
        if (hits == null) return new Vendor(null, false, null, true);
        Instant created = null, changed = null;
        boolean orEarlier = false, stamped = false, dated = false;
        for (var f : hits.firewalls()) {
            Context context = context(contexts, f.deviceId(), f.context());
            Instant createdAt = instant(f.createdAt()), modifiedAt = instant(f.modifiedAt());
            if (createdAt != null) {
                boolean bulk = context.bulkCreation(createdAt);
                if (created == null || createdAt.isBefore(created)) { created = createdAt; orEarlier = bulk; }
                else if (!bulk && minute(createdAt).equals(minute(created))) orEarlier = false;
            }
            if (modifiedAt == null) continue;
            dated = true;
            if (createdAt != null && minute(createdAt).equals(minute(modifiedAt))) continue;
            if (context.stamp(modifiedAt)) stamped = true;
            else if (changed == null || modifiedAt.isAfter(changed)) changed = modifiedAt;
        }
        return new Vendor(created, orEarlier, changed, stamped || !dated);
    }

    private static Vendor checkPoint(Rule rule, Context context) {
        var hits = rule.hitCounts();
        Instant created = hits == null ? null : instant(hits.createdAt()), modified = lastModified(rule);
        boolean orEarlier = created != null && context.bulkCreation(created);
        boolean isCreation = created != null && modified != null && minute(created).equals(minute(modified));
        boolean stamped = modified != null && !isCreation && context.stamp(modified);
        return new Vendor(created, orEarlier, isCreation || stamped ? null : modified, stamped || modified == null);
    }

    private static Context context(Map<String, Context> contexts, String deviceId, String context) {
        return contexts.computeIfAbsent(deviceId + '\u0000' + context, k -> new Context());
    }

    private static Instant lastModified(Rule rule) {
        List<String> values = rule.extras().getOrDefault("last-modified", List.of());
        return values.size() == 1 ? instant(values.get(0)) : null;
    }

    private static Instant minute(Instant at) {
        return at.truncatedTo(ChronoUnit.MINUTES);
    }

    private static Instant instant(String value) {
        if (value == null) return null;
        try { return Instant.parse(value); } catch (RuntimeException unreadable) { return null; }
    }
}
