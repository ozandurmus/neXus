package com.securityexpert.nexus.ui2.service.pathanalysis.topology;

import java.util.List;
import java.util.Map;

/**
 * The switches a topology is built from (switch-nodes amendment 2026-12-24). Stored facts only; never contacts a device.
 * {@link #load()} and {@link #stamps()} cover the same switches with the same stamp, so that the inventory fingerprint of
 * a build equals the live one.
 */
public interface SwitchTopologySource {

    /** The server setting is off: no switch is read and the topology is the firewalls' alone. */
    SwitchTopologySource NONE = new SwitchTopologySource() {
        @Override
        public List<TopologyInput.SwitchFacts> load() {
            return List.of();
        }

        @Override
        public Map<String, String> stamps() {
            return Map.of();
        }
    };

    List<TopologyInput.SwitchFacts> load();

    /** Device id to the identity of the read runs used; reads no fact row. */
    Map<String, String> stamps();
}
