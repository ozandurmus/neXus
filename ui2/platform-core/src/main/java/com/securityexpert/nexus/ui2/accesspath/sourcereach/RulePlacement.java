package com.securityexpert.nexus.ui2.accesspath.sourcereach;

import java.util.List;
import java.util.Map;

import com.securityexpert.nexus.ui2.policy.PolicySnapshot;

/**
 * Whether a rule's install-on (Check Point) or target (Palo Alto) puts it on the firewall in question. The engine cannot
 * prove this from a policy alone beyond the trivial cases; a caller that knows the enrolled device passes the proof of
 * {@code HopPolicyEvaluator} here. {@code UNKNOWN} never passes: the affected traffic is UNKNOWN.
 */
@FunctionalInterface
public interface RulePlacement {

    enum Placement {
        APPLIES, SKIP, UNKNOWN
    }

    Placement of(PolicySnapshot snapshot, PolicySnapshot.Rule rule);

    /**
     * What the policy alone proves. Check Point: install-on "any" or "Policy Targets" (every package target) applies, every
     * other or an absent install-on is unknown. Palo Alto: a rule without a target (or only {@code negate=no}) applies,
     * a negate without a selected device applies to no firewall, any other target is unknown.
     */
    static RulePlacement policyLevel() {
        return (snapshot, rule) -> switch (snapshot.metadata().vendor()) {
            case "CP" -> installOn(snapshot, rule.extras().get("install-on"));
            case "PAN" -> panTarget(rule.extras());
            default -> Placement.APPLIES;
        };
    }

    private static Placement installOn(PolicySnapshot snapshot, List<String> refs) {
        if (refs == null) return Placement.UNKNOWN;
        for (String id : refs) {
            PolicySnapshot.PolicyObject object = snapshot.objects().get(id);
            if (object == null) continue;
            if (object.type().equals("any") && object.status().equals("RESOLVED")
                    || "Policy Targets".equals(object.name()) && object.values().contains("native-type: Global")) {
                return Placement.APPLIES;
            }
        }
        return Placement.UNKNOWN;
    }

    private static Placement panTarget(Map<String, List<String>> extras) {
        if (extras.containsKey("target-tags") || extras.containsKey("target-vsys") || extras.containsKey("target-unrecognized")
                || extras.containsKey("target-selectors")) {
            return Placement.UNKNOWN;
        }
        List<String> negate = extras.getOrDefault("target/negate", List.of("no"));
        if (negate.equals(List.of("no"))) return Placement.APPLIES;
        return negate.equals(List.of("yes")) ? Placement.SKIP : Placement.UNKNOWN;
    }
}
