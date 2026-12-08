package com.securityexpert.nexus.ui2.service.policy;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;

import com.securityexpert.nexus.ui2.policy.PolicySnapshot;

/**
 * Seam between Policy Insights Part R (lane R-7, {@code POLICY_INSIGHTS_ACTIONABLE_DESIGN_2026_12_07.md} §2.6.3 and
 * §4.1 row R-7, FROZEN) and the future Rule Recertification workflow ({@code RULE_RECERTIFICATION_CONTRACT.md} §7).
 *
 * <p>Rule Recertification itself is not built in Part R: {@link #UNWIRED} reports {@code available = false} and emits
 * no rule badges so the screen never shows unbacked placeholder states. Once Rule Recertification ships and registers a
 * {@link PolicyRecertificationBridge} bean, {@link PolicyQueryService} and {@link PolicyProposalService} project each
 * rule's derived certification state, non-authoritative V208 manager-change actor hint ("last changed on manager by
 * &lt;actor&gt;"), and opaque navigation links without changing API contracts or AIView masking rules.</p>
 */
public interface PolicyRecertificationBridge {

    /** Closed certification states of {@code RULE_RECERTIFICATION_CONTRACT.md} §7; anything outside reads as {@code UNKNOWN}. */
    Set<String> STATES = Set.of(
            "CERTIFIED",
            "DUE",
            "OVERDUE",
            "INVALIDATED",
            "REMOVAL_REQUESTED",
            "MODIFICATION_REQUESTED",
            "CHANGED_REVIEW_PENDING",
            "CHANGE_OVERDUE",
            "NEVER_REVIEWED",
            "UNKNOWN");

    /** Closed campaign kinds of {@code RULE_RECERTIFICATION_CONTRACT.md} §3.1. */
    Set<String> CAMPAIGN_TYPES = Set.of("PERIODIC", "CLEANUP");

    Pattern REASON_TOKEN = Pattern.compile("[A-Za-z0-9_:.-]{1,64}");
    Pattern IPV4_LIKE = Pattern.compile("[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}");

    /** Default unwired bridge used until Rule Recertification registers a provider bean. */
    PolicyRecertificationBridge UNWIRED = new PolicyRecertificationBridge() {
        @Override
        public boolean campaignsAvailable() {
            return false;
        }

        @Override
        public Map<String, RuleBadge> badgesForSnapshot(PolicySnapshot snapshot) {
            return Map.of();
        }
    };

    /**
     * Derived certification badge and non-authoritative V208 manager-change hint for one rule.
     *
     * <p>Per {@code RULE_RECERTIFICATION_CONTRACT.md} §4.3 and {@code POLICY_INSIGHTS_ACTIONABLE_DESIGN_2026_12_07.md}
     * §2.6.3, {@code actorName} is strictly an advisory manager-change hint ("last changed on manager by ..."), never
     * an auto-assigned rule owner identity, and is omitted whenever {@code attributionState} is {@code AMBIGUOUS} or
     * {@code UNKNOWN}.</p>
     */
    record RuleBadge(
            String recertificationState,
            String recertificationReason,
            String attributionState,
            String actorName,
            String actorReason) {

        public RuleBadge {
            recertificationState = recertificationState != null && STATES.contains(recertificationState)
                    ? recertificationState
                    : "UNKNOWN";
            recertificationReason = validReasonToken(recertificationReason) ? recertificationReason : (recertificationReason == null ? null : "UNKNOWN");
            if (attributionState != null && !attributionState.isBlank()) {
                attributionState = PolicyChangesService.ATTRIBUTION_STATES.contains(attributionState)
                        ? attributionState
                        : "UNKNOWN";
                boolean named = "VENDOR_STAMPED".equals(attributionState) || "MATCHED".equals(attributionState);
                actorName = named && actorName != null && !actorName.isBlank() ? actorName.strip() : null;
                if (named && actorName == null) {
                    attributionState = "UNKNOWN";
                }
                if ("UNKNOWN".equals(attributionState)) {
                    actorReason = actorReason != null && PolicyChangesService.ACTOR_REASONS.contains(actorReason)
                            ? actorReason
                            : "UNCLASSIFIED";
                } else {
                    actorReason = null;
                }
            } else {
                attributionState = null;
                actorName = null;
                actorReason = null;
            }
        }

        public RuleBadge(String recertificationState, String recertificationReason) {
            this(recertificationState, recertificationReason, null, null, null);
        }

        public Map<String, Object> toView() {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("recertificationState", recertificationState);
            if (recertificationReason != null) out.put("recertificationReason", recertificationReason);
            if (attributionState != null) out.put("attributionState", attributionState);
            if (actorName != null) out.put("actorName", actorName);
            if (actorReason != null) out.put("actorReason", actorReason);
            return out;
        }
    }

    /** True once Rule Recertification campaigns and rule history routes are active. */
    boolean campaignsAvailable();

    /**
     * Derived badges for rules in {@code snapshot}, keyed by snapshot {@code ruleId} or V120 {@code ruleKey}. Must never
     * contact a network device.
     */
    Map<String, RuleBadge> badgesForSnapshot(PolicySnapshot snapshot);

    /** Looks up a rule's badge by {@code ruleId} first and then by V120 {@code ruleKey}. */
    default Optional<RuleBadge> badgeForRule(Map<String, RuleBadge> badges, String ruleId, String ruleKey) {
        if (badges == null || badges.isEmpty()) return Optional.empty();
        if (ruleId != null) {
            RuleBadge byId = badges.get(ruleId);
            if (byId != null) return Optional.of(byId);
        }
        if (ruleKey != null) {
            RuleBadge byKey = badges.get(ruleKey);
            if (byKey != null) return Optional.of(byKey);
        }
        return Optional.empty();
    }

    /** Closed seam descriptor projected on Insights and Proposal responses. */
    default Map<String, Object> seamView() {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("available", campaignsAvailable());
        return out;
    }

    static boolean validReasonToken(String token) {
        return token != null && REASON_TOKEN.matcher(token).matches() && !IPV4_LIKE.matcher(token).find();
    }

    /** Opaque deep link to a rule's Recertification history (never embeds rule names, hostnames, or addresses). */
    static String historyHref(String policyId, String ruleId) {
        return "/m/policy/recertification?from=policy&view=history&policy=" + encode(policyId) + "&rule=" + encode(ruleId);
    }

    /** Opaque deep link to enrol an undecided finding into a Recertification {@code CLEANUP} campaign. */
    static String cleanupCampaignHref(String policyId, String ruleId, String findingQueue) {
        String base = "/m/policy/recertification?from=policy&campaignType=CLEANUP&policy=" + encode(policyId) + "&rule=" + encode(ruleId);
        if (findingQueue != null && !findingQueue.isBlank()) {
            return base + "&queue=" + encode(findingQueue);
        }
        return base;
    }

    private static String encode(String value) {
        return URLEncoder.encode(value == null ? "" : value, StandardCharsets.UTF_8);
    }
}
