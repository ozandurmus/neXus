package com.securityexpert.nexus.ui2.service.pathanalysis.topology;

import java.util.Arrays;
import java.util.Collection;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/**
 * Which units stand at the passive site (PO record 2026-12-28). It is read from the members' names against the
 * configured name parts and from nothing else: the estate labels are not used, their record says a label is never
 * evidence. A statement of the Product Owner and not evidence, so every answer that rests on it says so.
 */
public final class PassiveSite {

    private static final Pattern BETWEEN_PARTS = Pattern.compile("[^\\p{L}\\p{N}]+");

    private PassiveSite() {
    }

    /** The comma-separated setting; empty switches the rule off. */
    public static Set<String> nameParts(String configured) {
        return configured == null ? Set.of() : Arrays.stream(configured.split(",")).map(String::strip)
                .filter(p -> !p.isEmpty()).map(p -> p.toLowerCase(Locale.ROOT)).collect(Collectors.toUnmodifiableSet());
    }

    /** The units whose EVERY member has one of the parts as a whole part of its name; an unnamed member never does. */
    static Set<String> nodesOf(Collection<TopologyGraph.Node> nodes, Set<String> nameParts) {
        Set<String> parts = nameParts.stream().map(p -> p.toLowerCase(Locale.ROOT)).collect(Collectors.toSet());
        return nodes.stream()
                .filter(n -> n.kind() != TopologyGraph.NodeKind.CLOUD && !n.members().isEmpty())
                .filter(n -> n.members().stream().allMatch(m -> m.hostname().filter(h -> named(h, parts)).isPresent()))
                .map(TopologyGraph.Node::nodeId).collect(Collectors.toUnmodifiableSet());
    }

    private static boolean named(String hostname, Set<String> parts) {
        return BETWEEN_PARTS.splitAsStream(hostname.toLowerCase(Locale.ROOT)).anyMatch(parts::contains);
    }
}
