package com.securityexpert.nexus.ui2.persistence.topology;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Objects;

import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.Request;

/**
 * What the map and the path calculation need of the stored BIG-IP and NetScaler reads (load balancer path hop contract
 * sections 1 and 2, V439, V451 and V483): the class records, the addresses a unit holds on its networks, its routes, its
 * route domains and the cluster address setting; for the hop rules also the virtual servers, the services' member
 * addresses, the virtual addresses of a NetScaler and its forwarding settings. No name, pool membership of a virtual
 * server, binding or VLAN row is read.
 */
public interface LoadBalancerTopologyReads {

    /** A completely read class: which run, when, how many rows were stored and how many objects the answer held. */
    record ClassState(String runId, Instant readAt, int rowCount, Integer objectCount) {
        public ClassState {
            Objects.requireNonNull(runId, "runId");
            Objects.requireNonNull(readAt, "readAt");
        }
    }

    /**
     * A BIG-IP self address ({@code LB_SELF}) or a NetScaler subnet address ({@code LB_SNIP}).
     *
     * @param host         null when no address was stored (a self address without a proven prefix)
     * @param prefixLength null exactly when {@code host} is
     * @param td           the route or traffic domain; null when not stored, which is not 0
     * @param floating     BIG-IP only: {@code yes}, {@code no} or {@code unknown}; null on a NetScaler
     * @param vlanKey      BIG-IP only: the keyed hash of the address's VLAN; null when not stored
     */
    record OwnAddress(String host, Integer prefixLength, Integer td, String floating, String vlanKey) {
        public OwnAddress(String host, Integer prefixLength, Integer td, String floating) {
            this(host, prefixLength, td, floating, null);
        }
    }

    /**
     * One row of {@code S7}, {@code N9} or {@code N13a}. A null value is unknown, except that a BIG-IP {@code ...Any} word
     * {@code yes} says the word any. The BIG-IP columns are null on a NetScaler and the NetScaler ones on a BIG-IP.
     * {@code vlanKeys} null: unknown; empty: none listed.
     */
    record VirtualServerRow(Request request, String kind, Integer td, String address, String ipPattern, String ipMask,
            Integer addressRange, Integer port, String serviceType, String sourceNetwork, String enabled, String vlanMode,
            List<String> vlanKeys, String sourceTranslation, String rulesPresent, String policiesPresent,
            String addressAny, String portAny, String maskAny, String sourceAny, String unmodelledSetting) {
        public VirtualServerRow {
            Objects.requireNonNull(request, "request");
            vlanKeys = vlanKeys == null ? null : List.copyOf(vlanKeys);
        }
    }

    /**
     * A NetScaler service or service group member ({@code N12b}, {@code N12c}), with the address of its server object
     * ({@code N12d}) where the row has none. {@code address} null: not known.
     */
    record ServiceRow(Integer td, String address, Integer port, String serviceType) {
    }

    /** A NetScaler virtual address of {@code N5}. */
    record VirtualAddress(String host, Integer td) {
    }

    /** The N15 words ({@code yes}, {@code no}, {@code unknown} or null) a NetScaler hop asks for. */
    record ForwardingSetting(String useSourceIp, String layer3Mode) {
    }

    /** One row of {@code S5}, {@code S6} or {@code N7}. {@code destination} and {@code nextHop} may be null. */
    record RouteRow(Request request, String destination, String nextHopKind, String nextHop, Integer td) {
        public RouteRow {
            Objects.requireNonNull(request, "request");
        }
    }

    /**
     * One unit's stored facts.
     *
     * @param routes         {@code S6} and {@code N7}; {@code S5} only when {@code S6} was never read completely
     * @param clusterAddress the {@code cluster_address} words of {@code ts_lb_setting} that are not null
     * @param routeDomains   the ids of the {@code S3} route domains; a null id stays in the list
     * @param virtualServers {@code S7}, {@code N9} and {@code N13a}
     * @param services       {@code N12b} and {@code N12c} members
     */
    record Unit(Map<Request, ClassState> classes, List<OwnAddress> addresses, List<RouteRow> routes,
            List<String> clusterAddress, List<Integer> routeDomains, List<VirtualServerRow> virtualServers,
            List<ServiceRow> services, List<VirtualAddress> virtualAddresses, List<ForwardingSetting> settings) {
        public Unit {
            classes = Map.copyOf(classes);
            addresses = List.copyOf(addresses);
            routes = List.copyOf(routes);
            clusterAddress = List.copyOf(clusterAddress);
            routeDomains = java.util.Collections.unmodifiableList(new java.util.ArrayList<>(routeDomains));
            virtualServers = List.copyOf(virtualServers);
            services = List.copyOf(services);
            virtualAddresses = List.copyOf(virtualAddresses);
            settings = List.copyOf(settings);
        }

        /** A unit without the rows of the hop rules. */
        public Unit(Map<Request, ClassState> classes, List<OwnAddress> addresses, List<RouteRow> routes,
                List<String> clusterAddress, List<Integer> routeDomains) {
            this(classes, addresses, routes, clusterAddress, routeDomains, List.of(), List.of(), List.of(), List.of());
        }
    }

    /** The class records alone: no fact row is read. A device without any is not in the map. */
    Map<String, Map<Request, ClassState>> classes(List<String> deviceIds);

    /** The facts of each device that has a class record; a device without any is not in the map. */
    Map<String, Unit> read(List<String> deviceIds);
}
