package com.securityexpert.nexus.ui2.persistence.topology;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Objects;

import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.Request;

/**
 * What the map needs of the stored BIG-IP and NetScaler reads (load balancer path hop contract section 1, V439 and V451):
 * the class records, the addresses a unit holds on its networks, its routes, its route domains and the cluster address
 * setting. No virtual server, virtual address, pool, binding or VLAN row is read: a unit may hold thousands of them and
 * the map needs none.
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
     */
    record OwnAddress(String host, Integer prefixLength, Integer td, String floating) {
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
     */
    record Unit(Map<Request, ClassState> classes, List<OwnAddress> addresses, List<RouteRow> routes,
            List<String> clusterAddress, List<Integer> routeDomains) {
        public Unit {
            classes = Map.copyOf(classes);
            addresses = List.copyOf(addresses);
            routes = List.copyOf(routes);
            clusterAddress = List.copyOf(clusterAddress);
            routeDomains = java.util.Collections.unmodifiableList(new java.util.ArrayList<>(routeDomains));
        }
    }

    /** The class records alone: no fact row is read. A device without any is not in the map. */
    Map<String, Map<Request, ClassState>> classes(List<String> deviceIds);

    /** The facts of each device that has a class record; a device without any is not in the map. */
    Map<String, Unit> read(List<String> deviceIds);
}
