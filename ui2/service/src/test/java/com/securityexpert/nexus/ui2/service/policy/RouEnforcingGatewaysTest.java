package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Cell;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Metadata;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.PolicyObject;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Target;

/** Section 6.6: the enrolled targets, narrowed for Check Point by install-on; unresolvable install-on reads against all targets. */
class RouEnforcingGatewaysTest {
    private static final Cell NONE = new Cell(List.of(), false);

    private static PolicySnapshot snapshot(String vendor, Map<String, PolicyObject> objects) {
        var meta = new Metadata("policy-1", "src-1", "SRC", vendor, "c-1", "C", "POLICY-ALPHA", "2026-11-01T00:00:00Z", "a",
            List.of(new Target("dev-1", "FW-TANGO-04", "", "IN_SYNC"), new Target("dev-2", "FW-JULIET-06", "", "IN_SYNC"),
                new Target("", "opaque-ref", "", "UNKNOWN")));
        return new PolicySnapshot(meta, List.of(), objects, List.of());
    }

    private static Rule rule(Map<String, List<String>> extras) {
        return new Rule("r-1", "u-1", 1, "RULE-ALPHA", true, NONE, NONE, NONE, NONE, "Accept", "Log", "", extras);
    }

    @Test
    void withoutInstallOnEveryEnrolledTargetEnforcesAndATargetWithNoDeviceIdIsLeftOut() {
        assertEquals(Set.of("dev-1", "dev-2"), RouEnforcingGateways.of(snapshot("CP", Map.of()), rule(Map.of())));
        assertEquals(Set.of("dev-1", "dev-2"), RouEnforcingGateways.of(snapshot("PAN", Map.of()), rule(Map.of("install-on", List.of("dev-1")))),
            "only Check Point narrows by install-on");
    }

    @Test
    void checkPointInstallOnNarrowsToTheNamedEnrolledTargets() {
        assertEquals(Set.of("dev-2"), RouEnforcingGateways.of(snapshot("CP", Map.of()), rule(Map.of("install-on", List.of("dev-2")))));
    }

    @Test
    void policyTargetsOrAnyMeansAllTargets() {
        var objects = new LinkedHashMap<String, PolicyObject>();
        objects.put("pt", new PolicyObject("pt", "Policy Targets", "gateway", List.of(), List.of("native-type: Global"), "RESOLVED"));
        assertEquals(Set.of("dev-1", "dev-2"), RouEnforcingGateways.of(snapshot("CP", objects), rule(Map.of("install-on", List.of("dev-1", "pt")))));
    }

    @Test
    void anInstallOnEntryThatNamesNoEnrolledTargetIsUnresolvedAndReadsAgainstAllTargets() {
        assertEquals(Set.of("dev-1", "dev-2"), RouEnforcingGateways.of(snapshot("CP", Map.of()), rule(Map.of("install-on", List.of("dev-1", "unknown-uid")))));
        assertEquals(Set.of("dev-1", "dev-2"), RouEnforcingGateways.of(snapshot("CP", Map.of()), rule(Map.of("install-on", List.of("unknown-uid")))));
    }
}
