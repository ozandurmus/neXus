package com.securityexpert.nexus.ui2.persistence.label;

import java.time.Instant;
import java.util.List;

/**
 * The interface addresses of each device's latest usable inventory run, each with the IPAM networks that contain it at the
 * longest prefix (PO 2026-12-23). Stored data only: no device command, no collection, and routes are never read.
 * {@code toString} prints no address or network value.
 */
public interface ConnectedNetworkRepository {

    /** An IPAM network at the longest prefix; {@code rejectedLabelIds}: labels a person rejected for this network. */
    record NetworkMatch(String zone, String role, String environment, List<String> rejectedLabelIds) {
        public NetworkMatch {
            rejectedLabelIds = List.copyOf(rejectedLabelIds);
        }

        @Override
        public String toString() {
            return "NetworkMatch[redacted]";
        }
    }

    /**
     * One stored address. {@code context}: {@code physical} or a virtual system. {@code address} is the bare host address,
     * null when the stored text is no address. {@code matches} is empty when no network contains it, and holds more than
     * one only when several network views list the same longest block.
     */
    record ConnectedAddress(String deviceId, Instant collectedAt, String context, String interfaceName, String kind,
            String address, List<NetworkMatch> matches) {
        public ConnectedAddress {
            matches = List.copyOf(matches);
        }

        @Override
        public String toString() {
            return "ConnectedAddress[redacted]";
        }
    }

    /**
     * Of each device, only its newest run that holds an interface address. A device without such a run has no row. Missing
     * and disabled networks match nothing.
     */
    List<ConnectedAddress> connected(List<String> deviceIds);
}
