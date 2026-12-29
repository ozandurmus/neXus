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
 * is, in one transaction, that query plus one query each on {@code ts_address} (three roles), {@code ts_route} (three
 * requests), {@code ts_lb_setting} (the cluster address word and the {@code N15} row), {@code ts_route_domain},
 * {@code ts_virtual_server} and {@code ts_backend}, for all devices at once.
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
            for (Record r : db.fetch("select device_id, host(address) as host, masklen(address) as prefix_length, td, floating, "
                    + "vlan_key from ts_address where role in ('LB_SELF', 'LB_SNIP') and " + in
                    + " order by device_id, request_id, row_no", ids)) {
                add(addresses, r, new OwnAddress(r.get("host", String.class), r.get("prefix_length", Integer.class),
                        r.get("td", Integer.class), r.get("floating", String.class), r.get("vlan_key", String.class)));
            }
            Map<String, List<VirtualAddress>> virtualAddresses = new LinkedHashMap<>();
            for (Record r : db.fetch("select device_id, host(address) as host, td from ts_address where role = 'LB_VIP' and "
                    + "address is not null and " + in + " order by device_id, request_id, row_no", ids)) {
                add(virtualAddresses, r, new VirtualAddress(r.get("host", String.class), r.get("td", Integer.class)));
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
            Map<String, List<ForwardingSetting>> settings = new LinkedHashMap<>();
            for (Record r : db.fetch("select device_id, use_source_ip, layer3_mode from ts_lb_setting where request_id = 'N15' "
                    + "and " + in + " order by device_id, request_id, row_no", ids)) {
                add(settings, r, new ForwardingSetting(r.get("use_source_ip", String.class),
                        r.get("layer3_mode", String.class)));
            }
            Map<String, List<VirtualServerRow>> servers = new LinkedHashMap<>();
            for (Record r : db.fetch("select device_id, request_id, kind, td, host(address) as address, "
                    + "host(ip_pattern) as ip_pattern, host(ip_mask) as ip_mask, address_range, port, service_type, "
                    + "cast(source_network as text) as source_network, enabled, vlan_mode, vlan_keys, source_translation, "
                    + "rules_present, policies_present, address_any, port_any, mask_any, source_any, unmodelled_setting "
                    + "from ts_virtual_server where " + in + " order by device_id, request_id, row_no", ids)) {
                String[] vlans = r.get("vlan_keys", String[].class);
                add(servers, r, new VirtualServerRow(Request.valueOf(r.get("request_id", String.class)),
                        r.get("kind", String.class), r.get("td", Integer.class), r.get("address", String.class),
                        r.get("ip_pattern", String.class), r.get("ip_mask", String.class),
                        r.get("address_range", Integer.class), r.get("port", Integer.class),
                        r.get("service_type", String.class), r.get("source_network", String.class),
                        r.get("enabled", String.class), r.get("vlan_mode", String.class),
                        vlans == null ? null : List.of(vlans), r.get("source_translation", String.class),
                        r.get("rules_present", String.class), r.get("policies_present", String.class),
                        r.get("address_any", String.class), r.get("port_any", String.class),
                        r.get("mask_any", String.class), r.get("source_any", String.class),
                        r.get("unmodelled_setting", String.class)));
            }
            // A member without an address takes its server object's; a server object without one leaves it unknown.
            Map<String, List<ServiceRow>> services = new LinkedHashMap<>();
            for (Record r : db.fetch("select m.device_id, host(coalesce(m.address, s.address)) as address, m.port, "
                    + "coalesce(m.td, g.td, s.td) as td, g.service_type from ts_backend m "
                    + "left join ts_backend_group g on g.device_id = m.device_id and g.group_key = m.group_key "
                    + "left join ts_backend s on s.device_id = m.device_id and s.entry_kind = 'SERVER' "
                    + "and s.real_server_key = m.real_server_key where m.entry_kind = 'MEMBER' "
                    + "and m.request_id in ('N12b', 'N12c') and m." + in
                    + " order by m.device_id, m.request_id, m.row_no", ids)) {
                add(services, r, new ServiceRow(r.get("td", Integer.class), r.get("address", String.class),
                        r.get("port", Integer.class), r.get("service_type", String.class)));
            }
            Map<String, List<Integer>> domains = new LinkedHashMap<>();
            for (Record r : db.fetch("select device_id, td from ts_route_domain where " + in
                    + " order by device_id, request_id, row_no", ids)) {
                add(domains, r, r.get("td", Integer.class));
            }

            Map<String, Unit> out = new LinkedHashMap<>();
            classes.forEach((deviceId, read) -> out.put(deviceId, new Unit(read,
                    addresses.getOrDefault(deviceId, List.of()), routes.getOrDefault(deviceId, List.of()),
                    cluster.getOrDefault(deviceId, List.of()), domains.getOrDefault(deviceId, List.of()),
                    servers.getOrDefault(deviceId, List.of()), services.getOrDefault(deviceId, List.of()),
                    virtualAddresses.getOrDefault(deviceId, List.of()), settings.getOrDefault(deviceId, List.of()))));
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
