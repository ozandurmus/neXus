package com.securityexpert.nexus.ui2.service.pathanalysis.topology;

import java.util.List;
import java.util.Map;

/**
 * The ACI fabrics a topology is built from (ACI-nodes amendment 2026-12-24). Stored facts only; never contacts a device.
 * {@link #load()} and {@link #stamps()} cover the same fabrics with the same stamp, so that the inventory fingerprint of
 * a build equals the live one.
 */
public interface FabricTopologySource {

    /** The server setting is off: no APIC row is read and the topology is unchanged. */
    FabricTopologySource NONE = new FabricTopologySource() {
        @Override
        public List<FabricModel.Facts> load() {
            return List.of();
        }

        @Override
        public Map<String, String> stamps() {
            return Map.of();
        }
    };

    List<FabricModel.Facts> load();

    /** Device id to the identity of the class reads used; reads no fact row. */
    Map<String, String> stamps();
}
