package com.securityexpert.nexus.ui2.service.pathanalysis.query;

import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.function.BiFunction;
import java.util.stream.Collectors;

import com.securityexpert.nexus.ui2.persistence.policy.PolicySnapshotRepository.InventoryLink;
import com.securityexpert.nexus.ui2.policy.CpObjectInventory;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;

/**
 * Of several Check Point policies that name one firewall, the one the management reports as installed on it (PO
 * 2026-12-28). The firewall's object is found in the stored {@code gateways-and-servers} list of the policies' own source
 * and domain by exact equality only: the uid of the inventory link, else the target's exact name. Anything that is not
 * exactly one object with exactly one installed policy among the candidates chooses nothing. No name is interpreted.
 */
final class InstalledPolicy {

    /** The stored list of one management source and domain; empty: none held. */
    @FunctionalInterface
    interface Lists extends BiFunction<String, String, Optional<PathPolicyCatalog.GatewayList>> {
    }

    /** The installed one of the assigned policies and when the list that says so was read (empty: not readable). */
    record Chosen(String policyId, Optional<Instant> listCollectedAt) {
    }

    private InstalledPolicy() {
    }

    /** The catalog's lists for one query or run: each source and domain is read at most once, and only when asked. */
    static Lists onceEach(PathPolicyCatalog catalog) {
        Map<List<String>, Optional<PathPolicyCatalog.GatewayList>> held = new HashMap<>();
        return (source, domain) -> held.computeIfAbsent(List.of(source, domain),
                key -> catalog.gatewayList(source, domain));
    }

    /**
     * @param policies the distinct policies that match the unit
     * @param targets  their targets that matched
     * @return empty for fewer than two policies, and whenever the list does not decide
     */
    static Optional<Chosen> among(List<PolicySnapshot.Metadata> policies, List<PolicySnapshot.Target> targets,
            Lists lists) {
        if (policies.size() < 2) {
            return Optional.empty();
        }
        PolicySnapshot.Metadata first = policies.get(0);
        if (first.sourceId() == null || first.containerId() == null || !policies.stream().allMatch(p -> "CP".equals(p.vendor())
                && first.sourceId().equals(p.sourceId()) && first.containerId().equals(p.containerId()))) {
            return Optional.empty();
        }
        Optional<PathPolicyCatalog.GatewayList> list = lists.apply(first.sourceId(), first.containerId());
        if (list.isEmpty()) {
            return Optional.empty();
        }
        List<CpObjectInventory.Item> objects = objects(list.get(), targets);
        if (objects.size() != 1) {
            return Optional.empty();
        }
        Set<String> installed = objects.get(0).policyInstallations().stream()
                .filter(i -> Boolean.TRUE.equals(i.installed()))
                .map(CpObjectInventory.Installation::policyName)
                .collect(Collectors.toSet());
        if (installed.size() != 1) {
            return Optional.empty();
        }
        String name = installed.iterator().next();
        List<PolicySnapshot.Metadata> named = policies.stream().filter(p -> name.equals(p.name())).toList();
        return named.size() == 1
                ? Optional.of(new Chosen(named.get(0).id(), instant(list.get().inventory().collectedAt())))
                : Optional.empty();
    }

    /** The objects of the targets: by the uid of their inventory links, else by their exact name on a complete list. */
    private static List<CpObjectInventory.Item> objects(PathPolicyCatalog.GatewayList list,
            List<PolicySnapshot.Target> targets) {
        Set<String> devices = targets.stream().map(PolicySnapshot.Target::deviceId).filter(Objects::nonNull)
                .collect(Collectors.toSet());
        Set<String> uids = list.links().stream()
                .filter(l -> !l.uid().isEmpty() && devices.contains(l.deviceId()))
                .map(InventoryLink::uid)
                .collect(Collectors.toSet());
        List<CpObjectInventory.Item> linked = list.inventory().objects().stream()
                .filter(o -> uids.contains(o.uid())).toList();
        // A name is one object's only where the whole list was read: a partial list cannot exclude a second one.
        if (!linked.isEmpty() || !"RESOLVED".equals(list.inventory().status())) {
            return linked;
        }
        Set<String> names = targets.stream().map(PolicySnapshot.Target::name).filter(n -> n != null && !n.isEmpty())
                .collect(Collectors.toSet());
        return list.inventory().objects().stream().filter(o -> names.contains(o.name())).toList();
    }

    private static Optional<Instant> instant(String text) {
        if (text == null || text.isBlank()) {
            return Optional.empty();
        }
        try {
            return Optional.of(Instant.parse(text));
        } catch (DateTimeParseException unreadable) {
            return Optional.empty();
        }
    }
}
