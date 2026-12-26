package com.securityexpert.nexus.ui2.worker.rulechange.pan;

import java.util.List;
import java.util.Optional;

/**
 * The device groups with pending changes and, when the manager names them, the administrators who made them. An empty
 * {@code administrators} means the answer did not say: unknown, never "nobody".
 */
public record PanChangeSummary(List<String> deviceGroups, Optional<List<String>> administrators) {

    public PanChangeSummary {
        deviceGroups = List.copyOf(deviceGroups);
        administrators = administrators.map(List::copyOf);
    }

    @Override
    public String toString() {
        return "PanChangeSummary[deviceGroups=" + deviceGroups.size() + "]";
    }
}
