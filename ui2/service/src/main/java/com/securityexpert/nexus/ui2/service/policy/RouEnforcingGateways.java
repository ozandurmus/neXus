package com.securityexpert.nexus.ui2.service.policy;

import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.PolicyObject;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Target;

/**
 * The enforcing gateways of one rule (amendment section 6.6): the policy's enrolled targets
 * ({@code PolicySnapshot.metadata().targets()}), narrowed for Check Point by the rule's {@code install-on} when it names
 * targets. Install state is not verified here ({@code INSTALL_STATE_NOT_VERIFIED} stays a property of every result).
 *
 * <p>Fail-closed: an {@code install-on} entry that is neither "Policy Targets"/any nor an enrolled target of this policy
 * cannot be resolved, so the rule is read against <em>all</em> targets (more gateways to cover, never fewer). A target with
 * an empty device id is not a gateway the log can be matched to and is left out of the set (the caller sees it as no
 * enforcing gateway only when none remains). Device ids are opaque and compared exactly.</p>
 */
final class RouEnforcingGateways {
    private RouEnforcingGateways() {}

    static Set<String> of(PolicySnapshot snapshot, Rule rule) {
        Set<String> all = new LinkedHashSet<>();
        for (Target target : snapshot.metadata().targets()) {
            if (target.deviceId() != null && !target.deviceId().isEmpty()) all.add(target.deviceId());
        }
        if (!"CP".equals(snapshot.metadata().vendor())) return all;
        List<String> refs = rule.extras().getOrDefault("install-on", List.of());
        if (refs.isEmpty()) return all;
        Set<String> narrowed = new LinkedHashSet<>();
        for (String ref : refs) {
            PolicyObject object = snapshot.objects().get(ref);
            if (object != null && ("any".equals(object.type()) && "RESOLVED".equals(object.status())
                    || HopPolicyEvaluator.policyTargets(object))) {
                return all;
            }
            if (all.contains(ref)) narrowed.add(ref);
            else return all; // an install-on entry that names no enrolled target of this policy: not resolvable
        }
        return narrowed.isEmpty() ? all : narrowed;
    }
}
