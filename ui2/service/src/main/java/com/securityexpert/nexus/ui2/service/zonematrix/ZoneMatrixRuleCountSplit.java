package com.securityexpert.nexus.ui2.service.zonematrix;

import java.util.Map;

/**
 * The rule counts of one policy by rulebase, as the Zone matrix screens show them (PO amendment 2026-12-09, section 9
 * item 4: screens count access/security rules and NAT rules apart). Read from the catalog view of the policy, which carries
 * {@code accessRuleCount}, {@code natRuleCount} and {@code otherRuleCount} once the policy was counted by rulebase.
 * A missing or non-numeric key is {@code null}, never 0: a policy that was not counted by rulebase is UNKNOWN, not empty.
 * Additive only; the mixed {@code rule_count} and everything that is stored or hashed stay as they are.
 */
public record ZoneMatrixRuleCountSplit(Integer access, Integer nat, Integer other) {

    static final ZoneMatrixRuleCountSplit UNKNOWN = new ZoneMatrixRuleCountSplit(null, null, null);

    /** The split of one catalog view; {@link #UNKNOWN} for a null item. */
    static ZoneMatrixRuleCountSplit of(Map<String, Object> item) {
        if (item == null) return UNKNOWN;
        return new ZoneMatrixRuleCountSplit(count(item.get("accessRuleCount")), count(item.get("natRuleCount")),
                count(item.get("otherRuleCount")));
    }

    private static Integer count(Object value) {
        if (!(value instanceof Number n)) return null;
        double d = n.doubleValue();
        if (Double.isNaN(d) || Double.isInfinite(d) || d < 0 || d != Math.rint(d) || d > Integer.MAX_VALUE) return null;
        return n.intValue();
    }

    /** Adds {@code access_rule_count}, {@code nat_rule_count} and {@code other_rule_count} (each an integer or null) to a row. */
    void putInto(Map<String, Object> row) {
        row.put("access_rule_count", access);
        row.put("nat_rule_count", nat);
        row.put("other_rule_count", other);
    }
}
