package com.securityexpert.nexus.ui2.worker.inventory;

import java.util.Locale;
import java.util.function.BooleanSupplier;
import java.util.regex.Pattern;

import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryRun;
import com.securityexpert.nexus.ui2.worker.inventory.cp.CheckPointHaStateParser;

/**
 * The kind of answer {@code cphaprob stat} gave, for the inventory read alone: whether a virtual system's interfaces
 * come from {@code fw getifs} (gate entry 24: standalone VSX gateway only), and the safe word stored when it ends
 * without any. {@link CheckPointHaStateParser} and the stored roles are not touched.
 *
 * <p>Sources (read 2026-12-30). Check Point support articles name {@code HA module not started} for a member whose
 * clustering does not run: sk88360 (membership not completely enabled), sk109755 (corrupted cluster configuration),
 * sk170176 (sync interface not detected). It is therefore never read as "no clustering". sk109755 words a machine that
 * belongs to no cluster as {@code This machine is not defined as a part of any Cluster} (printed there by
 * {@code cphastart}). No Check Point text giving the {@code cphaprob stat} answer of a gateway without clustering was
 * found, so anything else stays {@link #NOT_RECOGNISED}. The R81.20 ClusterXL guide ("Viewing Cluster State")
 * documents the member table.</p>
 */
enum CheckPointClusteringAnswer {
    NO_CLUSTERING,
    CLUSTERING_STOPPED,
    /** A member table or a cluster mode: the gateway answers as a cluster member. */
    CLUSTER_STATE,
    EMPTY,
    NOT_RECOGNISED;

    private static final Pattern STOPPED = Pattern.compile("(?i)HA\\s+module\\s+(is\\s+)?not\\s+started");
    private static final Pattern IN_NO_CLUSTER =
            Pattern.compile("(?i)not\\s+defined\\s+as\\s+(a\\s+)?part\\s+of\\s+any\\s+cluster");

    static CheckPointClusteringAnswer of(String answer) {
        if (answer == null || answer.isBlank()) {
            return EMPTY;
        }
        if (STOPPED.matcher(answer).find()) {
            return CLUSTERING_STOPPED;
        }
        CheckPointHaStateParser.HaState state = CheckPointHaStateParser.parse(answer);
        if ("STANDALONE".equals(state.role())) {
            return NO_CLUSTERING;
        }
        if (!"unknown".equals(state.role()) || state.clusterMode().isPresent() || !state.perVsidLocalRole().isEmpty()) {
            return CLUSTER_STATE;
        }
        return IN_NO_CLUSTER.matcher(answer).find() ? NO_CLUSTERING : NOT_RECOGNISED;
    }

    /**
     * All must hold, else the gateway keeps the cluster member read: the answer says there is no clustering, the
     * cluster interface read answered and listed no interface, and the product knows no cluster and no peer for the
     * device ({@code noStoredClusterOrPeer}, asked only when the rest holds).
     */
    boolean noClusteringHere(String clusterInterfaceAnswer, int clusterInterfaces, BooleanSupplier noStoredClusterOrPeer) {
        return this == NO_CLUSTERING && !clusterInterfaceAnswer.isBlank() && clusterInterfaces == 0
                && noStoredClusterOrPeer.getAsBoolean();
    }

    /** The {@code not_collected} token: a closed set of words, never the device's text. */
    String token() {
        return InventoryRun.CP_VS_WITHOUT_INTERFACES_PREFIX + name().toLowerCase(Locale.ROOT);
    }
}
