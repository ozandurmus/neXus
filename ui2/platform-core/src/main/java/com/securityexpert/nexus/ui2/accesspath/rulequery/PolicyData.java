package com.securityexpert.nexus.ui2.accesspath.rulequery;

import java.util.List;

/**
 * The rules and objects of one policy holder as the source named them, reduced to the fields the queries read. Field names
 * follow Tufin's own SDK (pytos2-ce, {@code securetrack/rule.py}, {@code network_object.py}, {@code service_object.py});
 * ids and uids stay opaque texts.
 */
public final class PolicyData {

    private PolicyData() {
    }

    /** A rule's reference to an object. */
    public record Ref(String id, String uid, String name) {
    }

    public record NetworkObject(String id, String uid, String name, String displayName, String type, String className,
            String ip, String netmask, String firstIp, String lastIp, List<Ref> members, List<Ref> exclusions) {
    }

    public record ServiceObject(String id, String uid, String name, String displayName, String type, String className,
            String protocol, String min, String max, boolean negated, List<Ref> members) {
    }

    /** Where a rule sits: a Check Point policy, or a Cisco access list with the interfaces it is bound to. */
    public record Binding(String policy, String subPolicy, String accessList, boolean global, List<String> interfaces,
            String direction, String displayName) {
    }

    /** {@code null} for a side list: the source did not give the field. */
    public record Rule(String id, String uid, String number, String name, String comment, String action, boolean disabled,
            String ruleType, List<Binding> bindings, List<String> sourceZones, List<String> destinationZones,
            List<Ref> sources, boolean sourceNegated, List<Ref> destinations, boolean destinationNegated, List<Ref> services,
            boolean serviceNegated, List<Ref> applications, List<Ref> urlCategories, List<Ref> users) {
    }
}
