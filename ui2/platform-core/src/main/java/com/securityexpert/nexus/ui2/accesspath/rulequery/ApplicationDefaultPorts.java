package com.securityexpert.nexus.ui2.accesspath.rulequery;

import java.util.Optional;

/**
 * The default ports of the vendor's own applications as Overwatch's stored Panorama snapshots carry them (PO 2026-12-24),
 * asked by exact application name. An empty answer: nothing is known, and the rule is judged as without it.
 */
public interface ApplicationDefaultPorts {

    /** {@code readAt}: the ISO instant of the oldest Panorama read the answer rests on. */
    record Known(PortSet ports, String readAt) {
    }

    ApplicationDefaultPorts NONE = application -> Optional.empty();

    Optional<Known> of(String application);
}
