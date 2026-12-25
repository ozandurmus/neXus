package com.securityexpert.nexus.ui2.service.pathanalysis.topology;

import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * Says which switch, router, fabric or load balancer stands between the firewalls of a held graph: the {@code middle}
 * object of the Network map. For the drawing only; nothing in it is an input to the path engine. The implementation
 * lives with the stored path records, so this package does not depend on them.
 */
public interface MapMiddleSource {

    /** No source: the map answer carries no {@code middle}. */
    MapMiddleSource NONE = (graph, masked) -> Optional.empty();

    /**
     * {@code body}: the {@code middle} object. {@code drawnNodeIds}: switch and fabric units of the graph that the object
     * draws as devices; the map leaves them out of its units.
     */
    record Middle(Map<String, Object> body, Set<String> drawnNodeIds) {
    }

    /** {@code masked}: the replay viewer's projection. Empty when it cannot be answered. */
    Optional<Middle> middle(TopologyGraph graph, boolean masked);
}
