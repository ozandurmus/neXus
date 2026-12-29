package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.policy.PanPolicyInventoryRepository.ScopeNode;
import com.securityexpert.nexus.ui2.platform.policyedit.PanoramaObjects;

/** Which stored scopes a Palo Alto plan is made with, and when the groups below a group can be trusted to be known. */
class PanPlanObjectsTest {

    private static ScopeNode node(String ref, String kind, String parent, int depth, String attempt) {
        var at = OffsetDateTime.parse("2026-12-28T06:00:00Z");
        return new ScopeNode(ref, kind, parent, depth, "name-" + ref, at, at, attempt, "", 0, "1", "hash");
    }

    @Test
    void onlyTheLineAndTheGroupsBelowAreLoadedAndAnUnreadableScopeIsSaidSo() {
        var nodes = List.of(node("shared", "SHARED", null, 0, "RESOLVED"),
                node("alpha", "DEVICE_GROUP", "shared", 1, "RESOLVED"),
                node("child", "DEVICE_GROUP", "alpha", 2, "FAILED"),
                node("grandchild", "DEVICE_GROUP", "child", 3, "RESOLVED"),
                node("sibling", "DEVICE_GROUP", "shared", 1, "RESOLVED"));
        List<String> loaded = new ArrayList<>();

        PanoramaObjects objects = PanPlanObjects.of(nodes, "alpha", link -> {
            loaded.add(link.scopeRef());
            if (link.scopeRef().equals("grandchild")) throw new IllegalStateException("unreadable");
            return List.of();
        }, true);

        assertEquals(List.of("shared", "alpha"),
                objects.line("alpha").orElseThrow().stream().map(PanoramaObjects.Scope::ref).toList());
        assertEquals(List.of("child", "grandchild"),
                objects.below("alpha").stream().map(PanoramaObjects.Scope::ref).toList());
        assertFalse(loaded.contains("sibling"), loaded::toString);
        assertTrue(objects.line("alpha").orElseThrow().get(0).shared());
        assertFalse(objects.below("alpha").get(0).readOk());
        assertNull(objects.below("alpha").get(1).items());
    }

    @Test
    void onlyAReadWithNoGapButTheHitCountersKnowsEveryGroup() {
        assertTrue(PanPlanObjects.readWhole(Map.of("state", "COMPLETED", "unitFailureCodes", List.of())));
        assertTrue(PanPlanObjects.readWhole(
                Map.of("state", "COMPLETED", "unitFailureCodes", List.of("POLICY_HITS_UNAVAILABLE", "THROTTLED"))));
        assertFalse(PanPlanObjects.readWhole(
                Map.of("state", "COMPLETED", "unitFailureCodes", List.of("POLICY_SCOPE_UNREADABLE"))));
        assertFalse(PanPlanObjects.readWhole(Map.of("state", "FAILED", "unitFailureCodes", List.of())));
        assertFalse(PanPlanObjects.readWhole(Map.of()));
    }
}
