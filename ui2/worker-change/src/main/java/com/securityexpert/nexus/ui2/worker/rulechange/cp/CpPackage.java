package com.securityexpert.nexus.ui2.worker.rulechange.cp;

import java.util.List;

/** The access layers a policy package holds; one layer may stand in several packages. */
public record CpPackage(String uid, String name, List<Layer> accessLayers) {

    public record Layer(String uid, String name) {
    }

    public CpPackage {
        accessLayers = List.copyOf(accessLayers);
    }

    public boolean holdsLayer(String layerUid) {
        return accessLayers.stream().anyMatch(layer -> layer.uid().equals(layerUid));
    }

    @Override
    public String toString() {
        return "CpPackage[layers=" + accessLayers.size() + "]";
    }
}
