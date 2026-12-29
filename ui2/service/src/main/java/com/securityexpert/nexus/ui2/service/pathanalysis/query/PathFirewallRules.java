package com.securityexpert.nexus.ui2.service.pathanalysis.query;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.function.Function;
import java.util.function.Supplier;

import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyGraph;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyInput;

/**
 * The vendor rule UIDs (Palo Alto: rule names, see {@code TufinFirewallTie}) of the policy a topology unit is bound to, read only and by the same target relation a path query
 * binds hops with ({@link PathPolicyBinder}): the path check needs the UID behind the rule id a hop reports. A unit that no
 * stored policy names as a target has no rules here, nor one that several name unless the installed one is known
 * ({@link InstalledPolicy}); a Check Point virtual system is tied by its name ({@link VirtualSystemTie}). NAT rules are
 * left out.
 */
public final class PathFirewallRules {

    private final PathPolicyCatalog catalog;

    public PathFirewallRules(PathPolicyCatalog catalog) {
        this.catalog = Objects.requireNonNull(catalog, "catalog");
    }

    /** For one run: rule id to vendor UID, for Palo Alto to the rule name; the catalogue and each policy are read once. */
    public Function<TopologyGraph.Node, Map<String, String>> forRun() {
        List<PolicySnapshot.Metadata> metadata = new ArrayList<>(catalog.catalog());
        Map<String, Map<String, String>> byPolicy = new HashMap<>();
        Supplier<Optional<VirtualSystemTie.Estate>> virtualSystems = once();
        InstalledPolicy.Lists lists = InstalledPolicy.onceEach(catalog);
        return node -> policyId(node, metadata, virtualSystems, lists)
                .map(id -> byPolicy.computeIfAbsent(id, this::rules)).orElse(Map.of());
    }

    /** The policy a node is bound to, and whether its manager reports the node's target out of sync. */
    public record BoundPolicy(String policyId, boolean outOfSync) {
    }

    /** For one run: the bound policy of a node, by the same relation as the rules above. */
    public Function<TopologyGraph.Node, Optional<BoundPolicy>> boundForRun() {
        List<PolicySnapshot.Metadata> metadata = new ArrayList<>(catalog.catalog());
        Supplier<Optional<VirtualSystemTie.Estate>> virtualSystems = once();
        InstalledPolicy.Lists lists = InstalledPolicy.onceEach(catalog);
        return node -> policyId(node, metadata, virtualSystems, lists)
                .map(id -> new BoundPolicy(id, outOfSync(node, id, metadata, virtualSystems, lists)));
    }

    private static boolean outOfSync(TopologyGraph.Node node, String policyId, List<PolicySnapshot.Metadata> metadata,
            Supplier<Optional<VirtualSystemTie.Estate>> virtualSystems, InstalledPolicy.Lists lists) {
        Set<List<String>> units = new LinkedHashSet<>();
        if (VirtualSystemTie.isVirtualSystem(node)) {
            virtualSystems.get().map(estate -> VirtualSystemTie.tie(node, metadata, estate, lists))
                    .filter(VirtualSystemTie.Tied.class::isInstance).map(VirtualSystemTie.Tied.class::cast)
                    .ifPresent(tied -> units.add(List.of(tied.deviceId(), tied.context())));
        } else {
            PathPolicyBinder.policyContext(node.vendor(), node.context()).ifPresent(context -> node.activeMemberDeviceId()
                    .ifPresent(device -> units.add(List.of(device, context))));
        }
        return metadata.stream().filter(m -> m.id().equals(policyId)).flatMap(m -> m.targets().stream())
                .anyMatch(t -> "OUT_OF_SYNC".equals(t.syncStatus()) && units.contains(List.of(
                        Objects.toString(t.deviceId(), ""), Objects.toString(t.context(), ""))));
    }

    /** The rule UIDs and rule names of one node's policy; empty sets when no single policy is bound to it. */
    public record Identifiers(Set<String> uids, Set<String> names) {
        public static final Identifiers NONE = new Identifiers(Set.of(), Set.of());
    }

    /** For one run: what names and identifies the rules of a node's policy; each policy is read once. */
    public Function<TopologyGraph.Node, Identifiers> identifiersForRun() {
        List<PolicySnapshot.Metadata> metadata = new ArrayList<>(catalog.catalog());
        Map<String, Identifiers> byPolicy = new HashMap<>();
        Supplier<Optional<VirtualSystemTie.Estate>> virtualSystems = once();
        InstalledPolicy.Lists lists = InstalledPolicy.onceEach(catalog);
        return node -> policyId(node, metadata, virtualSystems, lists)
                .map(id -> byPolicy.computeIfAbsent(id, this::identifiers)).orElse(Identifiers.NONE);
    }

    private Identifiers identifiers(String policyId) {
        Set<String> uids = new LinkedHashSet<>();
        Set<String> names = new LinkedHashSet<>();
        securityRules(policyId).forEach(rule -> {
            if (rule.uuid() != null && !rule.uuid().isBlank()) {
                uids.add(rule.uuid());
            }
            if (rule.name() != null && !rule.name().isBlank()) {
                names.add(rule.name());
            }
        });
        return new Identifiers(Set.copyOf(uids), Set.copyOf(names));
    }

    /** The inventory for one run, read at most once and only when a virtual system is met. */
    private Supplier<Optional<VirtualSystemTie.Estate>> once() {
        List<Optional<VirtualSystemTie.Estate>> held = new ArrayList<>(1);
        return () -> {
            if (held.isEmpty()) {
                held.add(catalog.virtualSystems());
            }
            return held.get(0);
        };
    }

    private static Optional<String> policyId(TopologyGraph.Node node, List<PolicySnapshot.Metadata> metadata,
            Supplier<Optional<VirtualSystemTie.Estate>> virtualSystems, InstalledPolicy.Lists lists) {
        String vendor = TopologyInput.VENDOR_CHECK_POINT.equals(node.vendor()) ? "CP"
                : TopologyInput.VENDOR_PALO_ALTO.equals(node.vendor()) ? "PAN"
                : TopologyInput.VENDOR_CISCO_ASA.equals(node.vendor()) ? "ASA"
                : TopologyInput.VENDOR_FORTINET.equals(node.vendor()) ? "FGT" : null;
        if (VirtualSystemTie.isVirtualSystem(node)) {
            return virtualSystems.get().map(estate -> VirtualSystemTie.tie(node, metadata, estate, lists))
                    .filter(VirtualSystemTie.Tied.class::isInstance)
                    .map(tied -> ((VirtualSystemTie.Tied) tied).policyId());
        }
        Optional<String> context = PathPolicyBinder.policyContext(node.vendor(), node.context());
        if (vendor == null || context.isEmpty()) {
            return Optional.empty();
        }
        List<String> devices = node.activeMemberDeviceId().map(List::of)
                .orElseGet(() -> node.members().stream().map(TopologyGraph.Member::deviceId).toList());
        Set<PolicySnapshot.Metadata> found = new LinkedHashSet<>();
        List<PolicySnapshot.Target> matched = new ArrayList<>();
        for (PolicySnapshot.Metadata m : metadata) {
            for (PolicySnapshot.Target t : m.targets()) {
                if (vendor.equals(m.vendor()) && devices.contains(t.deviceId()) && context.get().equals(t.context())) {
                    found.add(m);
                    matched.add(t);
                }
            }
        }
        return found.size() == 1 ? Optional.of(found.iterator().next().id())
                : InstalledPolicy.among(List.copyOf(found), matched, lists).map(InstalledPolicy.Chosen::policyId);
    }

    private Map<String, String> rules(String policyId) {
        Map<String, String> out = new HashMap<>();
        boolean paloAlto = catalog.find(policyId).map(s -> "PAN".equals(s.metadata().vendor())).orElse(false);
        securityRules(policyId).forEach(rule -> {
            String key = paloAlto ? rule.name() : rule.uuid();
            if (key != null && !key.isBlank()) {
                out.put(rule.id(), key);
            }
        });
        return Map.copyOf(out);
    }

    private List<PolicySnapshot.Rule> securityRules(String policyId) {
        List<PolicySnapshot.Rule> out = new ArrayList<>();
        catalog.find(policyId).ifPresent(snapshot -> {
            for (PolicySnapshot.Section section : snapshot.sections()) {
                if (PolicySnapshot.rulebaseKind(snapshot.metadata(), section) != PolicySnapshot.RulebaseKind.NAT) {
                    out.addAll(section.rules());
                }
            }
        });
        return out;
    }
}
