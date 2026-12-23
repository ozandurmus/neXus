package com.securityexpert.nexus.ui2.service.policy;

import java.util.List;

/**
 * What a zero hit count does and does not prove on a Check Point unused rule (I10). The two sentences are ratified word for word
 * (PO_DECISION_RECORD_2026_12_16_S7_HITCOUNT_AND_ACCOUNTS.md section 1.2, D2 with the D1 interim state); the screen carries the
 * same text ({@code policyInsightActions.ts}). Management hit-count retention is not collected (its gate row is measurement only),
 * so the "not known" sentence is the only retention sentence. Palo Alto answers never carry either.
 */
public final class PolicyCpUnusedCaveat {
    public static final String SILENT_ZERO = "Check Point hit counts total only supported gateways with Hit Count enabled; a zero means "
            + "no match on those gateways, and gateways with Hit Count disabled, unsupported gateways, or documented vendor hit-count "
            + "defects also report zero.";
    public static final String RETENTION_UNKNOWN = "Management hit-count retention is not known (Check Point default is 3 months); "
            + "hits older than the management retention period are not reported by the manager.";
    public static final List<String> SENTENCES = List.of(SILENT_ZERO, RETENTION_UNKNOWN);
    /** The answer field of the insight list and detail; the command-line tool prints the answer as received. */
    public static final String FIELD = "cpUnusedCaveat";

    private PolicyCpUnusedCaveat() {}

    public static boolean applies(String vendor) {
        return "CP".equals(vendor);
    }
}
