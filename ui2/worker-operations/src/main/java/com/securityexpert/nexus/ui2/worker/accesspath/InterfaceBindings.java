package com.securityexpert.nexus.ui2.worker.accesspath;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

import com.securityexpert.nexus.ui2.accesspath.rulequery.FirewallContext;
import com.securityexpert.nexus.ui2.accesspath.rulequery.PolicyData;
import com.securityexpert.nexus.ui2.worker.accesspath.TufinRuleReader.InterfaceAcl;

/**
 * A Cisco ASA whose rule list names access lists but binds none of them to an interface: the device's interface list says
 * which interface uses which list, in which direction (PO 2026-12-24). A list is matched by its exact name. A global entry
 * binds it as a global list; a direction that is empty or not known is not guessed. A list no interface names stays unbound.
 */
final class InterfaceBindings {

    private InterfaceBindings() {
    }

    /** What the interface list says of one access list. */
    private static final class Use {
        boolean global;
        final Map<String, Set<String>> interfaces = new LinkedHashMap<>();
    }

    /** True only for an ASA whose rule list has access lists and binds none of them. */
    static boolean wanted(TufinDevice device, List<PolicyData.Rule> rules) {
        return TufinRuleQueryRunner.family(device) == FirewallContext.Family.CISCO && device.model() != null
                && device.model().toLowerCase(Locale.ROOT).contains("asa")
                && rules.stream().flatMap(r -> r.bindings().stream()).anyMatch(b -> b.accessList() != null)
                && rules.stream().flatMap(r -> r.bindings().stream()).noneMatch(b -> b.global() || !b.interfaces().isEmpty());
    }

    /** The rules with their lists bound as the interface list says; {@code rules} itself when it binds none of them. */
    static List<PolicyData.Rule> bind(List<PolicyData.Rule> rules, List<InterfaceAcl> interfaces) {
        Map<String, Use> uses = uses(interfaces);
        Set<String> used = new HashSet<>();
        List<PolicyData.Rule> out = new ArrayList<>(rules.size());
        for (PolicyData.Rule r : rules) {
            List<PolicyData.Binding> bindings = new ArrayList<>();
            for (PolicyData.Binding b : r.bindings()) {
                Use use = b.accessList() == null ? null : uses.get(b.accessList());
                if (use == null) {
                    bindings.add(b);
                    continue;
                }
                used.add(b.accessList());
                if (use.global) {
                    bindings.add(new PolicyData.Binding(b.policy(), b.subPolicy(), b.accessList(), true, List.of(), null,
                            b.displayName()));
                }
                use.interfaces.forEach((direction, names) -> bindings.add(new PolicyData.Binding(b.policy(), b.subPolicy(),
                        b.accessList(), false, List.copyOf(names), direction, b.displayName())));
            }
            out.add(new PolicyData.Rule(r.id(), r.uid(), r.number(), r.name(), r.comment(), r.action(), r.disabled(),
                    r.ruleType(), bindings, r.sourceZones(), r.destinationZones(), r.sources(), r.sourceNegated(),
                    r.destinations(), r.destinationNegated(), r.services(), r.serviceNegated(), r.applications(),
                    r.urlCategories(), r.users()));
        }
        return used.isEmpty() ? rules : out;
    }

    private static Map<String, Use> uses(List<InterfaceAcl> interfaces) {
        Map<String, Use> out = new LinkedHashMap<>();
        for (InterfaceAcl i : interfaces) {
            if (i.aclName() == null || i.aclName().isBlank()) continue;
            String direction = direction(i.direction());
            if (!i.global() && (direction == null || i.name() == null || i.name().isBlank())) continue;
            Use use = out.computeIfAbsent(i.aclName(), k -> new Use());
            if (i.global()) use.global = true;
            else use.interfaces.computeIfAbsent(direction, k -> new LinkedHashSet<>()).add(i.name());
        }
        return out;
    }

    /**
     * {@code inbound}, {@code outbound}, or {@code null} for anything else. The interface list writes {@code INSIDE} for a list
     * bound with {@code access-group ... in}. The meaning of {@code OUTSIDE} is not proven, so it is not a direction here.
     */
    private static String direction(String word) {
        return switch (word == null ? "" : word.strip().toLowerCase(Locale.ROOT)) {
            case "in", "inbound", "inside" -> "inbound";
            case "out", "outbound" -> "outbound";
            default -> null;
        };
    }
}
