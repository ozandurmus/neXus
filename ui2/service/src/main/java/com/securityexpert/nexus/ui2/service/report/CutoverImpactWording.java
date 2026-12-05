package com.securityexpert.nexus.ui2.service.report;

import java.text.NumberFormat;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;

/**
 * The fixed words of the ACI-01 export: the same sentences the Cutover assessment screen shows
 * ({@code ui2/frontend/src/screens/cutover/cutoverWording.ts}; a test compares them), so the stored file never words a
 * verdict, a coverage item, a decision reason or a flag differently from the screen. No sentence says the cutover is
 * "safe", "ready", "pass", "healthy" or "symmetric" (ACI-1 of the ACI segmentation design); the best readiness verdict
 * is neutral and always travels with its coverage list.
 */
public final class CutoverImpactWording {
    private CutoverImpactWording() {
    }

    /** What a rule's identity reads as when the caller may not see it ({@code policy_read} missing). */
    public static final String RULE_WITHHELD = "Withheld: policy_read needed";

    private static final Map<String, String> READINESS = Map.of("BLOCKERS_FOUND", "Blockers found", "NOT_DECIDED", "Not decided",
            "NO_BLOCKERS_IN_EVALUATED_FLOWS", "No blockers in evaluated flows", "NO_EVIDENCE", "No evidence");
    private static final Map<String, String> DECISION = Map.of("WOULD_DROP", "Would drop", "NOT_DECIDED", "Not decided",
            "NOT_EVALUABLE", "Not evaluable", "WOULD_ALLOW", "Would allow");
    private static final Map<String, String> TARGET_SOURCE = Map.of("PATH", "Target: computed path",
            "OPERATOR_OVERRIDE", "Target: OPERATOR OVERRIDE");
    private static final Map<String, String> DIRECTION = Map.of("SEGMENT_TO_PEER", "Segment → peer",
            "PEER_TO_SEGMENT", "Peer → segment");
    private static final Map<String, String> STALE_REASON = Map.of(
            "SEGMENT_CHANGED", "the segment was edited after this assessment",
            "TARGET_POLICY_CHANGED", "a newer snapshot of the target policy is stored",
            "OLD_POLICY_CHANGED", "a newer snapshot of the old-path policy is stored",
            "POLICY_NOT_FOUND", "a policy this assessment cites is no longer stored",
            "TOPOLOGY_CHANGED", "the topology the paths were computed on is no longer the one held");

    /** The decision reasons that are bare codes; every other reason is already an English phrase. */
    static final Map<String, String> REASON_SENTENCE = Map.of(
            "VENDOR_POLICY_NOT_COLLECTED",
            "No evaluable policy is stored for the target firewall (policy not collected for its vendor yet), so this flow cannot be assessed",
            "VENDOR_POLICY_NOT_EVALUABLE",
            "A policy is stored for the target firewall, but the lookup does not evaluate policies of its vendor, so this flow cannot be assessed",
            "ASSESSMENT_TIME_LIMIT", "The assessment reached its time limit before this flow was decided",
            "FGT_VIP_PRIORITY_UNPROVEN",
            "VIP priority unproven: a later VIP policy may take precedence over an earlier ordinary rule",
            "FGT_MATCH_VIP_UNPROVEN",
            "VIP destination match unproven: a deny rule with match-vip could match the mapped destination",
            "FGT_VIP_EXTIP_MAPPED_AGREE",
            "VIP external and mapped address agree: the policy list gave the same verdict when a VIP destination was read as its external address and as its mapped address",
            "FGT_VIP_EXTIP_MAPPED_UNPROVEN",
            "VIP external and mapped address differ: the policy list gave different verdicts when a VIP destination was read as its external address and as its mapped address, so none is proven");

    /** The fixed limitation sentences printed in every export, in this order ("not proof" wording, ACI-1). */
    public static final List<String> LIMITS = List.of(
            "This file records what the stored target policy would decide for the flows logged in the uploaded period. "
                    + "It is not proof that a cutover will succeed or fail.",
            "A flow that was never logged cannot be assessed and is not counted anywhere; read the coverage items before "
                    + "relying on any count.",
            "A decision is taken from the stored policy as collected, not from the installed one; NAT and application "
                    + "constraints may change what a flow meets.",
            "Flows already dropped today are shown but are not counted as blockers.",
            "An absent blocker says nothing about flows that were not logged, not decided or not evaluable.",
            "Missing-rule groups are candidates for rules to add or to review, not rules to apply as they are.",
            "The fabric redirect (contracts, service graph / PBR) is not modelled yet: paths are today's routed paths, "
                    + "not the redirected ones.",
            "Evidence age is the age of the stored policy snapshots and of the logged period at generation time, not the age "
                    + "of this file.");

    public static String readiness(String code) {
        return READINESS.getOrDefault(code == null ? "" : code, "UNKNOWN");
    }

    public static String decision(String code) {
        return DECISION.getOrDefault(code == null ? "" : code, "UNKNOWN");
    }

    public static String targetSource(String code) {
        return TARGET_SOURCE.getOrDefault(code == null ? "" : code, "Target: UNKNOWN");
    }

    public static String direction(String code) {
        return DIRECTION.getOrDefault(code == null ? "" : code, code == null || code.isEmpty() ? "UNKNOWN" : code);
    }

    public static String staleReason(String code) {
        return STALE_REASON.getOrDefault(code == null ? "" : code, code == null ? "UNKNOWN" : code);
    }

    private static String count(Object value) {
        return value instanceof Number n ? NumberFormat.getIntegerInstance(Locale.US).format(n.longValue()) : "UNKNOWN";
    }

    private static String stamp(Object value) {
        return value instanceof String s && !s.isBlank() ? s : "UNKNOWN";
    }

    /** One sentence per coverage code; an unknown code is printed as the code itself, never dropped. */
    public static String coverage(Map<String, Object> item) {
        Object code = item.get("code");
        String c = code instanceof String s ? s : "";
        Object n = item.get("count");
        return switch (c) {
            case "LOG_PERIOD" -> "Log period " + stamp(item.get("periodStart")) + " – " + stamp(item.get("periodEnd"))
                    + ". Only flows logged in this period are assessed.";
            case "LOGGING_COMPLETENESS_UNKNOWN" -> "Whether every flow of the period was logged is unknown.";
            case "UNLOGGED_FLOWS_INVISIBLE" -> "A flow that was never logged cannot be assessed and is not counted anywhere.";
            case "INSTALL_STATE_NOT_VERIFIED" -> "The stored target policy is taken as the installed one; the install state is not verified.";
            case "NAT_NOT_EVALUATED" -> "The target policy holds NAT rules. NAT is not evaluated, so a translated flow may match a different rule.";
            case "TARGET_NOT_EVALUABLE" -> "No evaluable policy is stored for the target firewall (policy not collected for its vendor yet): every flow is not evaluable.";
            case "TARGET_SNAPSHOT_INCOMPLETE" -> "The stored target policy snapshot is incomplete: some of its parts failed to collect.";
            case "ZONE_PAIR_MISSING" -> "Target without both zones or interfaces (Palo Alto, Cisco ASA, FortiGate): every flow stays not decided.";
            case "IPV6_FLOWS_SET_ASIDE" -> count(n) + " IPv6 rows set aside; this step assesses IPv4 only.";
            case "INVALID_ROWS" -> count(n) + " rows could not be read.";
            case "OUT_OF_SCOPE_FLOWS" -> count(n) + " rows fall outside this segment's blocks and peers and were not assessed.";
            case "NON_TCP_UDP_FLOWS" -> count(n) + " flows are neither TCP nor UDP and stay not decided.";
            case "APPLICATIONS_NOT_EVALUATED" -> count(n) + " flows meet a rule with an application constraint, which is not evaluated.";
            case "ASSESSMENT_INCOMPLETE" -> "The assessment reached its time limit: " + count(n) + " flows were not decided.";
            case "ACTION_VALUES_UNRECOGNISED" -> count(n) + " rows carry an action value not read as a drop (read as a drop: block, blocked, denied, deny, drop, dropped, reject, rejected; read as an allow: accept, allow, allowed, permit).";
            case "TARGET_FROM_OPERATOR_OVERRIDE" -> "The target firewall was named by the operator (override); it was not computed from the path.";
            case "TARGET_FROM_ROUTED_PATH" -> "Each flow's target firewall comes from its computed path over the held topology.";
            case "LOG_RULE_COMPARISON" -> item.get("oldPath") instanceof Boolean b && !b
                    ? "A log rule column was mapped but no old-path policy was given: nothing was compared."
                    : "Log rule column compared with the old-path policy: " + count(item.get("agreeRows")) + " rows agree, "
                    + count(item.get("disagreeRows")) + " disagree, " + count(item.get("unknownRows"))
                    + " cannot be compared. This assumes the export comes from the old-path firewall.";
            case "FABRIC_REDIRECT_NOT_MODELLED" -> "The fabric redirect (contracts, service graph / PBR) is not modelled yet: paths are today's routed paths, not the redirected ones.";
            default -> c.isEmpty() ? "UNKNOWN" : c;
        };
    }

    /** The sentence of a coded reason; {@code null} for a reason that is already a phrase. */
    public static String reasonSentence(String reason) {
        return reason == null ? null : REASON_SENTENCE.get(reason);
    }

    /** The reason as the code and its sentence ("sentence (CODE)"); any other reason verbatim, an empty one UNKNOWN. */
    public static String reasonText(String reason) {
        String token = reason == null || reason.isBlank() ? "UNKNOWN" : reason;
        String sentence = REASON_SENTENCE.get(token);
        return sentence == null ? token : sentence + " (" + token + ")";
    }

    /**
     * One flag in words. {@code conditionalRule} is the already projected rule text of a CONDITIONAL_RULE flag (or the
     * {@link #RULE_WITHHELD} marker), {@code constraints} the dropped constraint kinds.
     */
    public static String flag(String flag, String conditionalRule, List<String> constraints) {
        Objects.requireNonNull(flag, "flag");
        return switch (flag) {
            case "ALREADY_DROPPED_TODAY" -> "Already dropped today: the log records this flow as dropped on the current path.";
            case "CONDITIONAL_RULE" -> "Rule " + (conditionalRule == null || conditionalRule.isBlank() ? "UNKNOWN" : conditionalRule)
                    + " could match only if " + (constraints == null || constraints.isEmpty() ? "its unevaluated constraints"
                            : String.join(", ", constraints)) + " hold; not decided.";
            case "OLD_PATH_ALLOWED" -> "Old path: allowed.";
            case "OLD_PATH_DROPPED" -> "Old path: dropped.";
            case "OLD_PATH_NOT_DECIDED" -> "Old path: not decided.";
            default -> flag;
        };
    }
}
