package com.securityexpert.nexus.ui2.platform.policyedit;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import com.securityexpert.nexus.ui2.policy.PanScopeItem;

/**
 * The stored object definitions of one Panorama, scope by scope, as the Palo Alto planner reads them. A device group's
 * object map (the stored policy's) puts every name into one place and does not hold the groups below it, so it cannot say
 * where else a name stands.
 *
 * @param scopes        every stored scope of the manager: Shared and the device groups
 * @param lastReadWhole the manager's last policy read finished and left no part unread; only then is a device group that no
 *                      scope names known not to exist
 */
public record PanoramaObjects(List<Scope> scopes, boolean lastReadWhole) {

    /**
     * @param parentRef   the scope above; Shared for a top device group, null for Shared itself
     * @param collectedAt when the stored definitions were read; null when unknown
     * @param readOk      the last attempt to read this scope succeeded
     * @param items       the definitions; null when they were not loaded or cannot be read, never an empty list for that
     */
    public record Scope(String ref, String parentRef, String name, boolean shared, String collectedAt, boolean readOk,
            List<PanScopeItem> items) {
        public Scope {
            items = items == null ? null : List.copyOf(items);
        }
    }

    public PanoramaObjects {
        scopes = List.copyOf(scopes);
    }

    /**
     * Shared first, then every parent from the top down, then the group itself; empty when the group, one of its parents or
     * Shared is not stored.
     */
    public Optional<List<Scope>> line(String groupRef) {
        Map<String, Scope> byRef = byRef();
        List<Scope> line = new ArrayList<>();
        Scope scope = byRef.get(groupRef);
        while (scope != null && line.size() <= scopes.size()) {
            line.add(0, scope);
            if (scope.shared()) return Optional.of(List.copyOf(line));
            scope = byRef.get(scope.parentRef());
        }
        return Optional.empty();
    }

    /** Every stored device group below the group, at any depth; a cycle is walked once. */
    public List<Scope> below(String groupRef) {
        Map<String, List<Scope>> children = new LinkedHashMap<>();
        for (Scope scope : scopes) {
            if (scope.parentRef() != null) children.computeIfAbsent(scope.parentRef(), p -> new ArrayList<>()).add(scope);
        }
        Map<String, Scope> found = new LinkedHashMap<>();
        List<String> pending = new ArrayList<>(List.of(groupRef));
        for (int i = 0; i < pending.size(); i++) {
            for (Scope child : children.getOrDefault(pending.get(i), List.of())) {
                if (!child.ref().equals(groupRef) && found.putIfAbsent(child.ref(), child) == null) pending.add(child.ref());
            }
        }
        return List.copyOf(found.values());
    }

    private Map<String, Scope> byRef() {
        Map<String, Scope> byRef = new LinkedHashMap<>();
        scopes.forEach(scope -> byRef.put(scope.ref(), scope));
        return byRef;
    }
}
