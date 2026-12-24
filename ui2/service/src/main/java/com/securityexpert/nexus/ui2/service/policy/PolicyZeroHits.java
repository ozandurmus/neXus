package com.securityexpert.nexus.ui2.service.policy;

import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import java.time.Instant;
import java.time.ZoneId;
import java.util.regex.Pattern;

/**
 * What a rule with zero hits and no last-hit date may say (PO 2026-12-24): the manager's counters hold nothing older than the
 * oldest first hit of the policy, so "zero" is not "never used". One policy-level fact, {@link #oldestFirstHit}, and one sentence,
 * {@link #sentence}, used by every server output; why the counters start on that day is not known and no cause is stated. The
 * screen's twin is {@code policyZeroHitWords.ts}. No rule's selection, gate or count reads this.
 */
public final class PolicyZeroHits {
    private PolicyZeroHits() {}

    /** The response field of the policy-level fact; absent when no rule of the policy carries a first hit. */
    public static final String FIELD = "oldestFirstHit";
    /** The zone of the printed calendar day: the product's display zone, so the day is the one the First hit column shows. */
    private static final ZoneId DISPLAY_ZONE = ZoneId.of("Europe/Istanbul");
    private static final String UNKNOWN_SINCE = PolicyHygiene.ZERO_HITS_NO_LAST_HIT + " Since when the counters count is not known.";
    private static final Pattern DATED = Pattern.compile(Pattern.quote(PolicyHygiene.ZERO_HITS_NO_LAST_HIT
        + " The oldest hit in this policy's counters is ") + "[0-9]{4}-[0-9]{2}-[0-9]{2}" + Pattern.quote("; use before that date is not visible here."));

    /** The oldest readable first hit over every rule of every section, as an ISO instant; null when no rule carries one. */
    public static String oldestFirstHit(PolicySnapshot snapshot) {
        Instant oldest = null;
        for (var section : snapshot.sections()) for (var rule : section.rules()) {
            var counts = rule.hitCounts();
            Instant first = counts == null ? null : instant(counts.firstHit());
            if (first != null && (oldest == null || first.isBefore(oldest))) oldest = first;
        }
        return oldest == null ? null : oldest.toString();
    }

    /** A returned count of exactly zero with no last-hit date; a missing count is not zero. */
    public static boolean applies(Object hits, Object lastHit) {
        return hits instanceof Number n && n.longValue() == 0 && (lastHit == null || "".equals(lastHit));
    }

    /** The one sentence of a zero-hit rule; {@code oldestFirstHit} is the policy fact (an ISO instant) or null. */
    public static String sentence(Object oldestFirstHit) {
        Instant at = instant(oldestFirstHit);
        if (at == null) return UNKNOWN_SINCE;
        return PolicyHygiene.ZERO_HITS_NO_LAST_HIT + " The oldest hit in this policy's counters is " + at.atZone(DISPLAY_ZONE).toLocalDate()
            + "; use before that date is not visible here.";
    }

    /** True for the two forms {@link #sentence} writes and nothing else (the AIView passthrough). */
    static boolean isSentence(String text) {
        return UNKNOWN_SINCE.equals(text) || DATED.matcher(text).matches();
    }

    private static Instant instant(Object value) {
        if (!(value instanceof String text)) return null;
        try { return Instant.parse(text); } catch (RuntimeException invalid) { return null; }
    }
}
