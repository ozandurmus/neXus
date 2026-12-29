package com.securityexpert.nexus.ui2.service.pathanalysis.topology;

import java.util.List;
import java.util.Objects;
import java.util.Set;

/**
 * The stored rows of one load balancer unit and routing context that the hop rules read (load balancer path hop contract
 * section 2). The engine never sees the persistence records. A null value is unknown. In memory only; never serialized.
 *
 * @param selfAddresses    the self or subnet addresses of the context
 * @param virtualAddresses the NetScaler virtual addresses of {@code N5}
 * @param backendsComplete NetScaler: every service and member class ({@code N12a} to {@code N12d}) has a complete read
 */
public record LoadBalancerRows(boolean f5, List<SelfAddress> selfAddresses, List<VirtualServer> virtualServers,
        List<Service> services, Set<String> virtualAddresses, List<Setting> settings, boolean backendsComplete) {
    public LoadBalancerRows {
        selfAddresses = List.copyOf(Objects.requireNonNull(selfAddresses, "selfAddresses"));
        virtualServers = List.copyOf(virtualServers);
        services = List.copyOf(services);
        virtualAddresses = Set.copyOf(virtualAddresses);
        settings = List.copyOf(settings);
    }

    public record SelfAddress(String host, Integer prefixLength, String vlanKey) {
    }

    /**
     * One virtual server. For a BIG-IP the {@code ...Any} word {@code yes} says the word any; the NetScaler has none of
     * those words. {@code vlanKeys} null: unknown; empty: none listed.
     */
    public record VirtualServer(String kind, String address, String ipPattern, String ipMask, Integer addressRange,
            Integer port, String serviceType, String sourceNetwork, String enabled, String vlanMode,
            List<String> vlanKeys, String sourceTranslation, String rulesPresent, String policiesPresent,
            String addressAny, String portAny, String sourceAny, String unmodelledSetting) {
        public VirtualServer {
            vlanKeys = vlanKeys == null ? null : List.copyOf(vlanKeys);
        }
    }

    /** A NetScaler service or service group member. */
    public record Service(String address, Integer port, String serviceType) {
    }

    /** The NetScaler forwarding modes: {@code yes}, {@code no}, {@code unknown} or null. */
    public record Setting(String useSourceIp, String layer3Mode) {
    }
}
