package com.securityexpert.nexus.ui2.service.pathanalysis.topology;

import java.util.Map;
import java.util.Optional;

/**
 * Says which switch, router, fabric or load balancer stands between the firewalls of a held graph: the {@code middle}
 * object of the Network map. For the drawing only; nothing in it is an input to the path engine. The implementation
 * lives with the stored path records, so this package does not depend on them.
 */
public interface MapMiddleSource {

    /** No source: the map answer carries no {@code middle}. */
    MapMiddleSource NONE = (graph, masked) -> Optional.empty();

    /** {@code masked}: the replay viewer's projection. Empty when it cannot be answered. */
    Optional<Map<String, Object>> middle(TopologyGraph graph, boolean masked);
}
