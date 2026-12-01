package com.securityexpert.nexus.ui2.policy;

import java.util.List;

/**
 * One object definition of one Panorama scope (Shared or a device group), as the inventory stores it
 * (PAN_POLICY_OBJECT_INVENTORY_CONTRACT 3.2). {@code id} is {@code ref(sourceId, scopeRef, type, name)}: opaque,
 * scope-qualified, never equal across scopes. Members are <em>names</em> (their family is {@code family}); how a name
 * resolves depends on the referencing chain, so it is resolved only when a snapshot's object map is rebuilt.
 * {@code status} is {@code RESOLVED}, {@code DYNAMIC} or {@code UNKNOWN} (two definitions of one family and name in
 * one scope; such an item carries no members, values or schedule).
 */
public record PanScopeItem(String id, String name, String type, String family, List<String> members,
        List<String> values, String status, PolicySchedule schedule) {
    public PanScopeItem {
        members = members == null ? List.of() : List.copyOf(members);
        values = values == null ? List.of() : List.copyOf(values);
    }
}
