package com.securityexpert.nexus.ui2.persistence.label;

import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

import org.jooq.Record;
import org.jooq.impl.DSL;

import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;

/**
 * {@link ConnectedNetworkRepository} on PostgreSQL: one statement per page of devices. The longest prefix is found by
 * looking up each of the 33 possible blocks of an address in the {@code (block, network_view)} index, so the network list is
 * never scanned per address. IPAM networks are IPv4 only, so an IPv6 address has no match.
 */
public final class JooqConnectedNetworkRepository implements ConnectedNetworkRepository {

    static final int DEVICES_PER_STATEMENT = 50;

    private static final String CONNECTED = """
            with latest as (
                select d.device_id, r.run_id, r.collected_at
                from unnest(cast({0} as text[])) as d(device_id)
                cross join lateral (
                    select x.run_id, x.collected_at from device_inventory_run x
                    where x.device_id = d.device_id and exists (select 1 from device_interface i
                        join device_interface_address a on a.interface_id = i.interface_id where i.run_id = x.run_id)
                    order by x.collected_at desc, x.run_id desc limit 1) r
            ), addresses as (
                select l.device_id, l.collected_at, a.address_id, i.context, i.name, i.kind, host(search_inet(a.address)) as ip
                from latest l
                join device_interface i on i.run_id = l.run_id
                join device_interface_address a on a.interface_id = i.interface_id
            ), found as (
                select h.ip, n.network_id, n.zone, n.role, n.environment, masklen(n.block) as len,
                    max(masklen(n.block)) over (partition by h.ip) as longest
                from (select distinct ip from addresses where ip is not null and position(':' in ip) = 0) h
                cross join generate_series(0, 32) as p(len)
                join ipam_network n on n.block = network(set_masklen(cast(h.ip as inet), p.len))
                where n.missing_since is null and not n.disabled
            )
            select a.device_id, a.collected_at, a.address_id, a.context, a.name, a.kind, a.ip, f.network_id, f.zone, f.role,
                f.environment, (select string_agg(x.label_id, ' ') from ipam_network_label x
                    where x.network_id = f.network_id and x.state = 'REJECTED') as rejected
            from addresses a
            left join found f on f.ip = a.ip and f.len = f.longest
            order by a.device_id, a.context, a.name, a.address_id, f.network_id
            """;

    private final TransactionBoundary transactions;

    public JooqConnectedNetworkRepository(TransactionBoundary transactions) {
        this.transactions = Objects.requireNonNull(transactions, "transactions");
    }

    @Override
    public List<ConnectedAddress> connected(List<String> deviceIds) {
        List<ConnectedAddress> out = new ArrayList<>();
        for (int from = 0; from < deviceIds.size(); from += DEVICES_PER_STATEMENT) {
            String[] page = deviceIds.subList(from, Math.min(from + DEVICES_PER_STATEMENT, deviceIds.size()))
                    .toArray(String[]::new);
            out.addAll(transactions.inTransaction(db -> read(db.fetch(CONNECTED, DSL.val(page)))));
        }
        return out;
    }

    private static List<ConnectedAddress> read(List<? extends Record> rows) {
        Map<String, Record> addresses = new LinkedHashMap<>();
        Map<String, List<NetworkMatch>> matches = new LinkedHashMap<>();
        for (Record row : rows) {
            String id = row.get("address_id", String.class);
            addresses.putIfAbsent(id, row);
            List<NetworkMatch> found = matches.computeIfAbsent(id, key -> new ArrayList<>());
            if (row.get("network_id", String.class) != null) {
                String rejected = row.get("rejected", String.class);
                found.add(new NetworkMatch(row.get("zone", String.class), row.get("role", String.class),
                        row.get("environment", String.class), rejected == null ? List.of() : List.of(rejected.split(" "))));
            }
        }
        List<ConnectedAddress> out = new ArrayList<>(addresses.size());
        addresses.forEach((id, row) -> out.add(new ConnectedAddress(row.get("device_id", String.class),
                row.get("collected_at", OffsetDateTime.class).toInstant(), row.get("context", String.class),
                row.get("name", String.class), row.get("kind", String.class), row.get("ip", String.class), matches.get(id))));
        return out;
    }
}
