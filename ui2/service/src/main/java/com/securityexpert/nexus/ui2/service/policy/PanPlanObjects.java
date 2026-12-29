package com.securityexpert.nexus.ui2.service.policy;

import com.securityexpert.nexus.ui2.persistence.policy.PanPolicyInventoryRepository.ScopeNode;
import com.securityexpert.nexus.ui2.platform.policyedit.PanoramaObjects;
import com.securityexpert.nexus.ui2.policy.PanScopeItem;
import com.securityexpert.nexus.ui2.policy.PanScopeLink;

import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;
import java.util.stream.Collectors;
import java.util.stream.Stream;

/**
 * The stored object inventory of one Panorama as the Palo Alto write plan reads it ({@link PanoramaObjects}). Only the
 * definitions of the device group's own line and of the groups below it are loaded; a generation that cannot be read stays
 * without items, which the plan refuses in words, never an empty list.
 */
final class PanPlanObjects {

    /** Codes of a last read that leave every object definition and device group stored: they are about hit counters. */
    private static final Set<String> COUNTER_ONLY = Set.of("POLICY_HITS_UNAVAILABLE", "THROTTLED");

    private PanPlanObjects() {
    }

    static PanoramaObjects of(List<ScopeNode> nodes, String groupRef, Function<PanScopeLink, List<PanScopeItem>> items,
            boolean lastReadWhole) {
        var bare = new PanoramaObjects(nodes.stream().map(node -> scope(node, null)).toList(), lastReadWhole);
        Set<String> wanted = Stream.concat(bare.line(groupRef).orElse(List.of()).stream(), bare.below(groupRef).stream())
                .map(PanoramaObjects.Scope::ref).collect(Collectors.toSet());
        return new PanoramaObjects(nodes.stream()
                .map(node -> scope(node, wanted.contains(node.scopeRef()) ? read(node, items) : null)).toList(),
                lastReadWhole);
    }

    private static PanoramaObjects.Scope scope(ScopeNode node, List<PanScopeItem> items) {
        return new PanoramaObjects.Scope(node.scopeRef(), node.parentRef(), node.scopeName(),
                "SHARED".equals(node.scopeKind()),
                node.collectedAt() == null ? null : node.collectedAt().toInstant().toString(),
                "RESOLVED".equals(node.attemptStatus()), items);
    }

    private static List<PanScopeItem> read(ScopeNode node, Function<PanScopeLink, List<PanScopeItem>> items) {
        try {
            return items.apply(new PanScopeLink(node.depth(), node.scopeRef(), node.generation(), node.contentHash()));
        } catch (IllegalStateException unreadable) {
            return null;
        }
    }

    /** Whether a manager's last policy read, as its status says it, finished and left no definition or device group out. */
    static boolean readWhole(Map<String, Object> status) {
        return "COMPLETED".equals(status.get("state")) && status.get("unitFailureCodes") instanceof List<?> codes
                && COUNTER_ONLY.containsAll(codes);
    }
}
