package com.securityexpert.nexus.ui2.service.policy;

import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.HitCounts;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Section;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.function.Supplier;

/**
 * PO 2026-12-25: the unused security rules of one stored package in three groups (never hit, no hit for 180 days and more, no
 * hit for 90 to 180 days), judged from the counter as {@link PolicyHygiene} judges it, plus the rules without a usable counter
 * (never called unused) and the rules added or changed in the last 30 days. Every age is counted back from the collection of
 * the counter. A rule added or changed within 90 days is marked and is not a removal candidate yet.
 */
public final class PolicyUnusedRules {
    public enum Group { NEVER, DAYS_180, DAYS_90, NO_COUNTER, USED }

    /** Why a listed rule is or is not a removal candidate. */
    public enum Candidacy { CANDIDATE, RECENT, HISTORY_UNREADABLE, AGE_UNKNOWN, NO_COUNTER, DISABLED }

    public record Row(int number, String name, String sectionName, Boolean enabled, Group group, String noCounterReason,
            Long hits, Instant lastHit, RuleReferenceDates.Dates dates, String mark, Candidacy candidacy) {}

    /**
     * @param listed             the three unused groups (enabled rules) and every rule without a usable counter, in that order
     * @param recent             every security rule added or changed within 30 days, newest first
     * @param securityRules      security rules of the package, enabled or not
     * @param disabledNotListed  disabled rules that have a counter: not judged here
     */
    public record Assessment(List<Row> listed, List<Row> recent, int securityRules, int enabledRules, int disabledNotListed,
            boolean historyUnreadable) {
        public long count(Group group) {
            return listed.stream().filter(r -> r.group() == group).count();
        }

        public long count(Candidacy candidacy) {
            return listed.stream().filter(r -> r.candidacy() == candidacy).count();
        }

        /** Listed unused rules that are marked as added or changed within 90 days. */
        public long marked() {
            return listed.stream().filter(r -> r.group() != Group.NO_COUNTER && r.mark() != null).count();
        }
    }

    private PolicyUnusedRules() {}

    public static Assessment assess(PolicySnapshot snapshot, Supplier<RuleReferenceDates.History> history) {
        Map<String, RuleReferenceDates.Dates> dates = RuleReferenceDates.of(snapshot, history);
        Instant collected = instant(snapshot.metadata().collectedAt());
        List<Row> listed = new ArrayList<>(), recent = new ArrayList<>();
        int security = 0, enabled = 0, disabledNotListed = 0;
        boolean unreadable = false;
        for (Section section : snapshot.sections()) {
            if (PolicySnapshot.outsideSecurityEvaluation(snapshot.metadata(), section)) continue;
            for (Rule rule : section.rules()) {
                security++;
                boolean disabled = Boolean.FALSE.equals(rule.enabled());
                if (!disabled) enabled++;
                HitCounts h = rule.hitCounts();
                RuleReferenceDates.Dates d = dates.getOrDefault(rule.id(), RuleReferenceDates.Dates.UNKNOWN);
                unreadable |= d.historyUnreadable();
                String gap = gap(snapshot, h);
                Instant counted = h == null ? null : instant(h.collectedAt());
                Instant lastHit = gap == null ? instant(h.lastHit()) : null;
                Group group = gap != null ? Group.NO_COUNTER : group(lastHit, counted);
                String mark = d.mark(counted != null ? counted : collected);
                Candidacy candidacy = group == Group.NO_COUNTER ? Candidacy.NO_COUNTER : disabled ? Candidacy.DISABLED
                        : mark != null ? Candidacy.RECENT : d.historyUnreadable() ? Candidacy.HISTORY_UNREADABLE
                        : group == Group.NEVER && d.at() == null ? Candidacy.AGE_UNKNOWN : Candidacy.CANDIDATE;
                Row row = new Row(rule.number(), rule.name(), section.name(), rule.enabled(), group, gap,
                        h == null ? null : h.hits(), lastHit, d, mark, candidacy);
                if (mark != null && mark.endsWith("_" + RuleReferenceDates.NEW_DAYS)) recent.add(row);
                if (group == Group.NO_COUNTER || !disabled && group != Group.USED) listed.add(row);
                else if (disabled) disabledNotListed++;
            }
        }
        listed.sort(Comparator.comparing(Row::group));
        recent.sort(Comparator.comparing((Row r) -> r.dates().at()).reversed());
        return new Assessment(List.copyOf(listed), List.copyOf(recent), security, enabled, disabledNotListed, unreadable);
    }

    /** Why the counter cannot say whether the rule is unused, or null when it can (the fail-closed cases of the hygiene verdict). */
    private static String gap(PolicySnapshot snapshot, HitCounts h) {
        if (h != null && HitCounts.NOT_ON_FIREWALL.equals(h.counterState())) return "Not listed by any firewall";
        if (h == null || h.hits() == null || h.hits() < 0) return "No hit counter returned";
        Instant at = instant(h.collectedAt());
        if (at == null) return "Counter collection time unreadable";
        if (PolicyHygiene.targetMissing(snapshot, h)) return "A target did not answer";
        if (h.lastHit() != null) {
            Instant last = instant(h.lastHit());
            if (last == null || last.isAfter(at)) return "Last-hit date unreadable";
        } else if (h.hits() > 0) return "Hits without a last-hit date";
        return null;
    }

    private static Group group(Instant lastHit, Instant counted) {
        if (lastHit == null) return Group.NEVER;
        if (!lastHit.isAfter(counted.minus(Duration.ofDays(180)))) return Group.DAYS_180;
        return lastHit.isAfter(counted.minus(Duration.ofDays(90))) ? Group.USED : Group.DAYS_90;
    }

    private static Instant instant(String value) {
        if (value == null) return null;
        try { return Instant.parse(value); } catch (RuntimeException unreadable) { return null; }
    }
}
