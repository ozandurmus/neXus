package com.securityexpert.nexus.ui2.service.pathanalysis.topology;

import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * The load balancers a topology is built from (load balancer path hop contract section 1, DRAFT). Stored facts only; never
 * contacts a device. {@link #load()} and {@link #stamps()} cover the same units with the same stamp, so that the inventory
 * fingerprint of a build equals the live one.
 */
public interface LoadBalancerTopologySource {

    /** The server setting is off: no load balancer row is read and the topology says nothing about load balancers. */
    LoadBalancerTopologySource NONE = new LoadBalancerTopologySource() {
        @Override
        public Optional<List<TopologyInput.LoadBalancerFacts>> load() {
            return Optional.empty();
        }

        @Override
        public Map<String, String> stamps() {
            return Map.of();
        }
    };

    /** Every registered unit, entered or not; empty when the setting is off. */
    Optional<List<TopologyInput.LoadBalancerFacts>> load();

    /** Device id to the identity of the class reads, for every unit with one; reads no fact row. */
    Map<String, String> stamps();
}
