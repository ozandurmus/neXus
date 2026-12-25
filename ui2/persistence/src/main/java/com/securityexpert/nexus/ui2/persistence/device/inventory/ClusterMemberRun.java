package com.securityexpert.nexus.ui2.persistence.device.inventory;

import java.time.Instant;
import java.util.List;
import java.util.Objects;

/**
 * The IPv4 addresses of the latest inventory run of one enrolled Check Point device that reports a cluster virtual address.
 *
 * @param readsNotCollected the run says it left reads out ({@code not_collected}), so its addresses may not be all
 * @param contexts          per context (physical, or a VSID) the addresses as stored, with or without a mask length
 */
public record ClusterMemberRun(String deviceId, Instant collectedAt, boolean readsNotCollected, List<Context> contexts) {

    /** @param clusterVirtual the cluster virtual addresses; {@code all} holds them and the member's own */
    public record Context(String context, List<String> clusterVirtual, List<String> all) {
        public Context {
            Objects.requireNonNull(context, "context");
            clusterVirtual = List.copyOf(clusterVirtual);
            all = List.copyOf(all);
        }
    }

    public ClusterMemberRun {
        Objects.requireNonNull(deviceId, "deviceId");
        Objects.requireNonNull(collectedAt, "collectedAt");
        contexts = List.copyOf(contexts);
    }
}
