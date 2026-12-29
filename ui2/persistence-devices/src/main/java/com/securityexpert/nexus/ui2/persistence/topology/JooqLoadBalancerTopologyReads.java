package com.securityexpert.nexus.ui2.persistence.topology;

import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.Collections;
import java.util.EnumMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.TreeSet;

import org.jooq.DSLContext;
import org.jooq.Record;

import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.Request;

/**
 * {@link LoadBalancerTopologyReads} on PostgreSQL. {@link #classes} is one query over the class records. {@link #read}
 * is, in one transaction, that query plus one query each on {@code ts_address} (two roles), {@code ts_route} (three
 * requests), {@code ts_lb_setting} (rows with a cluster address word) and {@code ts_route_domain}, for all devices at
 * once.
 */
public final class JooqLoadBalancerTopologyReads implements LoadBalancerTopologyReads {

    private final TransactionBoundary transactions;

    public JooqLoadBalancerTopologyReads(TransactionBoundary transactions) {
        this.transactions = Objects.requireNonNull(transactions, "transactions");
    }

    @Override
    public Map<String, Map<Request, ClassState>> classes(List<String> deviceIds) {
        if (deviceIds.isEmpty()) {
            return Map.of();
        }
        return transactions.inTransaction(db -> classes(db, deviceIds));
    }

    @Override
    public Map<String, Unit> read(List<String> deviceIds) {
        if (deviceIds.isEmpty()) {
            return Map.of();
        }
        return transactions.inTransaction(db -> {
            // The shared form of the lock a finishing run takes: a run that ends meanwhile is read whole or not at all.
            for (String deviceId : new TreeSet<>(deviceIds)) {
                db.execute("select pg_advisory_xact_lock_shared(hashtextextended({0}, 0))", "topology-source:" + deviceId);
            }
            Map<String, Map<Request, ClassState>> classes = classes(db, deviceIds);
            Object[] ids = deviceIds.toArray();
            String in = "device_id in (" + String.join(",", Collections.nCopies(deviceIds.size(), "?")) + ")";

            Map<String, List<OwnAddress>> addresses = new LinkedHashMap<>();
            for (Record r : db.fetch("select device_id, host(address) as host, masklen(address) as prefix_length, td, floating "
                    + "from ts_address where role in ('LB_SELF', 'LB_SNIP') and " + in
                    + " order by device_id, request_id, row_no", ids)) {
                add(addresses, r, new OwnAddress(r.get("host", String.class), r.get("prefix_length", Integer.class),
                        r.get("td", Integer.class), r.get("floating", String.class)));
            }
            Map<String, List<RouteRow>> routes = new LinkedHashMap<>();
            for (Record r : db.fetch("select t.device_id, t.request_id, cast(t.destination as text) as destination, "
                    + "t.next_hop_kind, host(t.next_hop) as next_hop, t.td from ts_route t where t." + in
                    + " and (t.request_id in ('S6', 'N7') or (t.request_id = 'S5' and not exists (select 1 from "
                    + "topology_source_class_read c where c.device_id = t.device_id and c.request_id = 'S6'))) "
                    + "order by t.device_id, t.request_id, t.row_no", ids)) {
                add(routes, r, new RouteRow(Request.valueOf(r.get("request_id", String.class)),
                        r.get("destination", String.class), r.get("next_hop_kind", String.class),
                        r.get("next_hop", String.class), r.get("td", Integer.class)));
            }
            Map<String, List<String>> cluster = new LinkedHashMap<>();
            for (Record r : db.fetch("select device_id, cluster_address from ts_lb_setting where cluster_address is not null "
                    + "and " + in + " order by device_id, request_id, row_no", ids)) {
                add(cluster, r, r.get("cluster_address", String.class));
            }
            Map<String, List<Integer>> domains = new LinkedHashMap<>();
            for (Record r : db.fetch("select device_id, td from ts_route_domain where " + in
                    + " order by device_id, request_id, row_no", ids)) {
                add(domains, r, r.get("td", Integer.class));
            }

            Map<String, Unit> out = new LinkedHashMap<>();
            classes.forEach((deviceId, read) -> out.put(deviceId, new Unit(read,
                    addresses.getOrDefault(deviceId, List.of()), routes.getOrDefault(deviceId, List.of()),
                    cluster.getOrDefault(deviceId, List.of()), domains.getOrDefault(deviceId, List.of()))));
            return out;
        });
    }

    private static Map<String, Map<Request, ClassState>> classes(DSLContext db, List<String> deviceIds) {
        Map<String, Map<Request, ClassState>> out = new LinkedHashMap<>();
        for (Record r : db.fetch("select c.device_id, c.request_id, c.run_id, c.read_at, c.row_count, q.object_count "
                + "from topology_source_class_read c left join topology_source_read_request q "
                + "on q.run_id = c.run_id and q.request_id = c.request_id where c.device_id in ("
                + String.join(",", Collections.nCopies(deviceIds.size(), "?")) + ") order by c.device_id, c.request_id",
                deviceIds.toArray())) {
            out.computeIfAbsent(r.get("device_id", String.class), k -> new EnumMap<>(Request.class))
                    .put(Request.valueOf(r.get("request_id", String.class)),
                            new ClassState(r.get("run_id", String.class),
                                    r.get("read_at", OffsetDateTime.class).toInstant(),
                                    r.get("row_count", Integer.class), r.get("object_count", Integer.class)));
        }
        return out;
    }

    private static <T> void add(Map<String, List<T>> into, Record row, T value) {
        into.computeIfAbsent(row.get("device_id", String.class), k -> new ArrayList<>()).add(value);
    }
}
